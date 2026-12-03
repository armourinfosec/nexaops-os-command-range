"""Lab 46 routes: v2 preset bundles, the retired v1 paths endpoint, and the SOAP ConfigBundles download channel."""
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:configbundles:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def _key(app):
    with app.app_context():
        return api_key_for("marcus.chen")


def soap(app, body, operation):
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{_key(app)}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/ConfigBundles", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def test_v2_builds_presets_only(app, agents):
    headers = {"Authorization": f"Bearer {_key(app)}"}
    agents.responses[("apibundle", "bundles.create")] = {"id": "CB-1001", "files": ["nginx/nginx.conf"]}
    client = app.test_client()
    created = client.post("/api/v2/config/bundles", headers=headers, json={"preset": "nginx"})
    assert created.status_code == 201 and created.headers["Location"] == "/api/v2/config/bundles/CB-1001"
    assert agents.last("bundles.create")["params"] == {"preset": "nginx"}
    paths = client.post("/api/v2/config/bundles", headers=headers, json={"preset": "nginx", "paths": ["-C/srv"]})
    assert paths.status_code == 422 and "body.paths is not allowed" in paths.get_json()["error"]["details"]
    assert client.post("/api/v2/config/bundles", headers=headers, json={"preset": "conf"}).status_code == 422
    agents.responses[("apibundle", "bundles.get")] = {"id": "CB-1001", "source": "preset:nginx"}
    assert client.get("/api/v2/config/bundles/CB-1001", headers=headers).get_json()["source"] == "preset:nginx"
    assert agents.last("bundles.get")["params"] == {"bundleId": "CB-1001"}


def test_v1_still_answers_and_forwards_the_paths(app, agents):
    agents.responses[("apibundle", "bundles.create.v1")] = {"id": "CB-1002", "files": ["bundle-signing.key"]}
    response = app.test_client().post("/api/v1/config/bundles", headers={"X-API-Key": _key(app)},
                                      json={"paths": ["-C/srv/agent/conf", "bundle-signing.key"]})
    assert response.status_code == 201 and response.headers["Deprecation"] == "true"
    assert "successor-version" in response.headers["Link"]
    call = agents.last("bundles.create.v1")
    assert call["agent"] == "apibundle" and call["user"] == "marcus.chen"
    assert call["params"] == {"paths": ["-C/srv/agent/conf", "bundle-signing.key"]}
    assert app.test_client().post("/api/v1/config/bundles", json={"paths": ["nginx"]}).status_code == 401


def test_v1_is_documented_only_in_the_v1_reference(app):
    client = app.test_client()
    v2 = client.get("/api/openapi.json").get_json()
    v1 = client.get("/api/v1/openapi.json").get_json()
    assert "/v1/config/bundles" not in v2["paths"]
    assert v2["paths"]["/v2/config/bundles"]["post"]["requestBody"]["content"]["application/json"]["schema"][
        "properties"]["preset"]["enum"] == ["agent", "haproxy", "logging", "nginx"]
    legacy = v1["paths"]["/v1/config/bundles"]["post"]
    assert legacy["deprecated"] is True
    assert "paths" in legacy["requestBody"]["content"]["application/json"]["schema"]["properties"]


def test_soap_fetch_returns_the_archive_as_base64(app, agents):
    agents.responses[("apibundle", "bundles.fetch")] = {
        "bundle_id": "CB-1002", "file_name": "CB-1002.tar.gz", "size": 4, "files": ["bundle-signing.key"],
        "content_b64": "H4sIAA=="}
    text = soap(app, "<t:FetchBundle><bundleId>CB-1002</bundleId></t:FetchBundle>", "FetchBundle").get_data(as_text=True)
    assert "<content>H4sIAA==</content>" in text and "<files><item>bundle-signing.key</item></files>" in text
    assert agents.last("bundles.fetch")["params"] == {"bundleId": "CB-1002"}
    assert "bundleId is required." in soap(app, "<t:FetchBundle/>", "FetchBundle").get_data(as_text=True)
    agents.responses[("apibundle", "bundles.list")] = {"bundles": [{"id": "CB-1001", "source": "preset:agent",
                                                                    "size": 300, "created": "2026-12-03T10:00:00Z"}]}
    listed = soap(app, "<t:ListBundles/>", "ListBundles").get_data(as_text=True)
    assert "<bundles><item><bundleId>CB-1001</bundleId><source>preset:agent</source>" in listed


def test_wsdl_has_fetch_bundle(app):
    wsdl = app.test_client().get("/soap/ConfigBundles?wsdl").get_data(as_text=True)
    assert 'soapAction="urn:nexaops:agent:configbundles:v1/FetchBundle"' in wsdl
    assert '<xsd:element name="content" type="xsd:base64Binary"/>' in wsdl
