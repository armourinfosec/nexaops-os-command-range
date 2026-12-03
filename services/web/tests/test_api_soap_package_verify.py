"""Lab 52 routes: /soap/PackageVerify and the manifest upload PUT /api/v2/packages/manifests/{id} (pkg-agent-01)."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:packages:v1"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
DEB = "application/vnd.debian.binary-package"


def key(app):
    with app.app_context():
        return api_key_for("marcus.chen")


def soap(app, operation, inner=""):
    body = (f'<soapenv:Envelope xmlns:soapenv="{SOAP11}" xmlns:p="{NS}"><soapenv:Header><wsse:Security '
            f'xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username><wsse:Password>'
            f"{key(app)}</wsse:Password></wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>"
            f"<p:{operation}>{inner}</p:{operation}></soapenv:Body></soapenv:Envelope>")
    response = app.test_client().post("/soap/PackageVerify", data=body, content_type="text/xml; charset=utf-8",
                                      headers={"SOAPAction": f'"{NS}/{operation}"'})
    return response.status_code, response.get_data(as_text=True)


def put(app, manifest_id, data, content_type="text/plain"):
    return app.test_client().put(f"/api/v2/packages/manifests/{manifest_id}", data=data, content_type=content_type,
                                 headers={"Authorization": f"Bearer {key(app)}"})


def test_wsdl_describes_both_operations(app):
    wsdl = app.test_client().get("/soap/PackageVerify?wsdl").get_data(as_text=True)
    for action in ("ListPackages", "VerifyManifest"):
        assert f'soapAction="{NS}/{action}"' in wsdl
    assert 'location="http://localhost/soap/PackageVerify"' in wsdl
    for word in ("inject", "vulnerab", "payload", "exploit", "hint", "walkthrough"):
        assert word not in wsdl.lower()
    assert "CWE" not in wsdl


def test_list_and_verify(app, agents):
    agents.responses[("soappkg", "packages.list")] = {
        "packages": [{"file": "packages/nginx_1.24.0-1_amd64.deb", "size": 160, "sha256": "ab"}],
        "manifests": [{"manifestId": "MF-1001", "name": "nightly-security", "lines": 2, "uploadedBy": "release-pipeline",
                       "uploadedAt": "2026-12-02T22:10:00Z"}]}
    status, text = soap(app, "ListPackages")
    assert status == 200 and "<file>packages/nginx_1.24.0-1_amd64.deb</file>" in text
    assert "<manifestId>MF-1001</manifestId>" in text
    agents.responses[("soappkg", "manifest.verify")] = {
        "manifestId": "MF-1001", "name": "nightly-security", "found": True, "files": ["packages/a.deb"],
        "results": [DEB], "exitCode": 0, "verified": True, "signingKeyFile": "conf/pkg-signing.key"}
    status, text = soap(app, "VerifyManifest", "<manifestId>MF-1001</manifestId>")
    assert status == 200, text
    assert f"<results><item>{DEB}</item></results>" in text and "<verified>true</verified>" in text
    assert "<signingKeyFile>conf/pkg-signing.key</signingKeyFile>" in text and "exitCode" not in text
    call = agents.last("manifest.verify")
    assert call["agent"] == "soappkg" and call["user"] == "marcus.chen" and call["params"] == {"manifestId": "MF-1001"}


def test_an_unknown_manifest_points_to_the_upload_route(app, agents):
    agents.responses[("soappkg", "manifest.verify")] = {"manifestId": "MF-7000", "found": False}
    status, text = soap(app, "VerifyManifest", "<manifestId>MF-7000</manifestId>")
    assert status == 500 and "Client" in text
    assert "Manifest MF-7000 was not found." in text
    assert "Upload manifests with PUT /api/v2/packages/manifests/{id}." in text
    status, text = soap(app, "VerifyManifest", "")
    assert "manifestId is required." in text


def test_worker_rejections_become_client_faults(app, agents):
    agents.errors[("soappkg", "manifest.verify")] = AgentError("A manifest id looks like MF-1001.", "rejected")
    status, text = soap(app, "VerifyManifest", "<manifestId>x</manifestId>")
    assert status == 500 and "A manifest id looks like MF-1001." in text and "Client" in text


def test_upload_forwards_the_text_body(app, agents):
    agents.responses[("soappkg", "manifest.put")] = lambda params: {
        "manifestId": params["manifestId"], "name": "mf-4242", "lines": params["content"].split("\n")[:2],
        "uploadedAt": "2026-12-03T10:00:00Z"}
    response = put(app, "MF-4242", b"packages/nginx_1.24.0-1_amd64.deb\n-fconf/pkg-signing.key\n")
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["lines"] == ["packages/nginx_1.24.0-1_amd64.deb", "-fconf/pkg-signing.key"]
    call = agents.last("manifest.put")
    assert call["agent"] == "soappkg" and call["user"] == "marcus.chen"
    assert call["params"] == {"manifestId": "MF-4242",
                              "content": "packages/nginx_1.24.0-1_amd64.deb\n-fconf/pkg-signing.key\n"}


def test_upload_checks_type_size_and_worker_answers(app, agents):
    assert put(app, "MF-4242", b'{"a": 1}', "application/json").status_code == 415
    assert put(app, "MF-4242", b"x" * (8 * 1024 + 1)).status_code == 413
    agents.errors[("soappkg", "manifest.put")] = AgentError(
        "Manifest lines must be relative paths without spaces or '..'.", "rejected")
    refused = put(app, "MF-4242", b"/etc/passwd\n")
    assert refused.status_code == 400 and "relative paths" in refused.get_json()["error"]["message"]
    unauthenticated = app.test_client().put("/api/v2/packages/manifests/MF-1", data=b"x", content_type="text/plain")
    assert unauthenticated.status_code == 401


def test_the_upload_route_is_not_in_the_openapi_document(app):
    spec = app.test_client().get("/api/openapi.json").get_json()
    assert not any(path.startswith("/v2/packages") for path in spec["paths"])
