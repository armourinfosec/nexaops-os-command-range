"""The API frameworks: keys, the Developers page, REST, SOAP and GraphQL plumbing (features have their own tests)."""
from __future__ import annotations

import re

import pytest

from nexaops.apikeys import api_key_for


def key_for(app, username="marcus.chen"):
    with app.app_context():
        return api_key_for(username)


def bearer(app, username="marcus.chen"):
    return {"Authorization": f"Bearer {key_for(app, username)}"}


# ---------------------------------------------------------------- keys and pages
def test_account_and_developers_pages_show_the_users_key(app, operator):
    key = key_for(app)
    assert re.fullmatch(r"nxo_live_[0-9a-f]{32}", key)
    assert key != key_for(app, "dana.whitfield")
    assert key in operator.get("/account").get_data(as_text=True)
    page = operator.get("/developers").get_data(as_text=True)
    assert key in page and "/api/openapi.json" in page and "/graphql" in page
    assert "?wsdl" in page or "No SOAP services" in page


def test_api_paths_take_no_session_and_no_csrf(app, operator):
    # A signed-in browser session alone does not authenticate an API call.
    assert operator.client.get("/api/v2/me").status_code == 401
    assert app.test_client().post("/graphql", json={"query": "{ me { username } }"}).status_code == 401


# ---------------------------------------------------------------- REST
def test_rest_key_auth_errors_and_documents(app):
    client = app.test_client()
    denied = client.get("/api/v2/me")
    assert denied.status_code == 401 and denied.get_json()["error"]["code"] == "unauthorized"
    assert "Bearer" in denied.headers["WWW-Authenticate"]
    me = client.get("/api/v2/me", headers=bearer(app)).get_json()
    assert me["username"] == "marcus.chen" and me["role"] == "Operator"
    assert client.get("/api/v2/me", headers={"X-API-Key": key_for(app)}).status_code == 200
    assert client.get("/api/v2/me", headers={"Authorization": "Bearer nxo_live_" + "0" * 32}).status_code == 401
    hosts = client.get("/api/v2/hosts?site=fra1", headers=bearer(app)).get_json()
    assert hosts["count"] == len(hosts["items"]) > 0 and all(h["site"] == "FRA1" for h in hosts["items"])
    missing = client.get("/api/v2/nothing-here", headers=bearer(app))
    assert missing.status_code == 404 and missing.get_json()["error"]["code"] == "not_found"
    spec = client.get("/api/openapi.json").get_json()        # public, as API references are
    assert spec["openapi"].startswith("3.") and "/v2/me" in spec["paths"] and "/v2/hosts" in spec["paths"]
    assert client.get("/api/v1/openapi.json").get_json()["info"]["title"].endswith("retired)")


def test_rest_validation_and_method_override():
    from nexaops.api import rest

    schema = {"type": "object", "required": ["name"],
              "properties": {"name": {"type": "string", "pattern": "[a-z]+"}, "n": {"type": "integer"}}}
    assert rest.validate(schema, {"name": "abc", "n": 2}) == []
    assert rest.validate(schema, {"name": "a;b"}) == ["body.name does not match [a-z]+"]
    assert rest.validate(schema, {"n": "2"}) == ["body.name is required", "body.n must be of type integer"]
    assert rest.validate({"type": "array", "items": {"type": "string"}}, ["a", 1]) == ["body[1] must be of type string"]

    seen = {}

    def inner(environ, start_response):
        seen["method"], seen["wire"] = environ["REQUEST_METHOD"], environ.get("nexaops.wire_method")
        start_response("200 OK", [])
        return [b""]

    middleware = rest.MethodOverride(inner)
    middleware({"PATH_INFO": "/api/v2/x", "REQUEST_METHOD": "POST", "HTTP_X_HTTP_METHOD_OVERRIDE": "patch"},
               lambda *a: None)
    assert seen == {"method": "PATCH", "wire": "POST"}
    middleware({"PATH_INFO": "/dashboard", "REQUEST_METHOD": "POST", "HTTP_X_HTTP_METHOD_OVERRIDE": "DELETE"},
               lambda *a: None)
    assert seen == {"method": "POST", "wire": None}           # pages never honour the override
    middleware({"PATH_INFO": "/api/v2/x", "REQUEST_METHOD": "GET", "HTTP_X_HTTP_METHOD_OVERRIDE": "DELETE"},
               lambda *a: None)
    assert seen["method"] == "GET"                              # only POST can be overridden


# ---------------------------------------------------------------- SOAP
SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12_ENV = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def envelope(body: str, user="marcus.chen", password="", env=SOAP11_ENV) -> str:
    return (f'<soapenv:Envelope xmlns:soapenv="{env}" xmlns:t="urn:nexaops:test"><soapenv:Header>'
            f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>{user}</wsse:Username>'
            f"<wsse:Password>{password}</wsse:Password></wsse:UsernameToken></wsse:Security></soapenv:Header>"
            f"<soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>")


@pytest.fixture()
def echo_service(tmp_path, monkeypatch):
    from nexaops.api import soap

    (tmp_path / "EchoTest.wsdl").write_text('<definitions><service><port location="{address}"/></service></definitions>')
    monkeypatch.setattr(soap, "WSDL_DIR", tmp_path)
    service = soap.Service("EchoTest", "urn:nexaops:test", "Echo", "Test service", versions=("1.1", "1.2"))

    @service.operation("Echo")
    def _echo(call):
        if call.text("value") == "fail":
            raise soap.SoapFault("Client", "Echo failed", "detail text")
        return {"value": call.text("value"), "items": call.items("list"), "user": call.user["username"]}

    yield service
    soap.SERVICES.pop("EchoTest", None)


def test_soap_wsdl_envelopes_auth_and_faults(app, echo_service):
    client = app.test_client()
    key = key_for(app)
    wsdl = client.get("/soap/EchoTest?wsdl")
    assert wsdl.status_code == 200 and wsdl.mimetype == "text/xml"
    assert 'location="http://localhost/soap/EchoTest"' in wsdl.get_data(as_text=True)
    ok = client.post("/soap/EchoTest", data=envelope(
        "<t:Echo><t:value>a&#x3b;b<![CDATA[<c>]]></t:value><t:list><item>1</item><item>2</item></t:list></t:Echo>",
        password=key), content_type="text/xml; charset=utf-8", headers={"SOAPAction": '"urn:nexaops:test/Echo"'})
    text = ok.get_data(as_text=True)
    assert ok.status_code == 200, text
    assert "<value>a;b&lt;c&gt;</value>" in text and "<items><item>1</item><item>2</item></items>" in text
    assert "<user>marcus.chen</user>" in text
    denied = client.post("/soap/EchoTest", data=envelope("<t:Echo/>", password="wrong"), content_type="text/xml")
    assert denied.status_code == 500 and "Authentication failed" in denied.get_data(as_text=True)
    fault = client.post("/soap/EchoTest", data=envelope("<t:Echo><t:value>fail</t:value></t:Echo>", password=key),
                        content_type="text/xml")
    assert "<faultcode>soap:Client</faultcode>" in fault.get_data(as_text=True)
    assert "<detail><message>detail text</message></detail>" in fault.get_data(as_text=True)
    v12 = client.post("/soap/EchoTest", data=envelope("<t:Echo><t:value>x</t:value></t:Echo>", password=key,
                                                      env=SOAP12_ENV),
                      content_type='application/soap+xml; charset=utf-8; action="urn:nexaops:test/Echo"')
    assert v12.status_code == 200 and v12.mimetype == "application/soap+xml"
    mismatch = client.post("/soap/EchoTest", data=envelope("<t:Echo/>", password=key, env=SOAP12_ENV),
                           content_type="text/xml")
    assert "VersionMismatch" in mismatch.get_data(as_text=True)


def test_soap_refuses_dtds_and_entities(app, echo_service):
    client = app.test_client()
    evil = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
            + envelope("<t:Echo><t:value>&e;</t:value></t:Echo>", password=key_for(app)))
    response = client.post("/soap/EchoTest", data=evil, content_type="text/xml")
    assert response.status_code == 500 and "DTDs and entity declarations are not accepted" in response.get_data(as_text=True)
    assert "root:" not in response.get_data(as_text=True)


# ---------------------------------------------------------------- GraphQL
def gql(app, query, variables=None, path="/graphql", **kw):
    return app.test_client().post(path, json={"query": query, "variables": variables or {}}, headers=bearer(app), **kw)


def test_graphql_queries_batches_get_and_introspection(app):
    me = gql(app, "{ me { username role } }").get_json()
    assert me == {"data": {"me": {"username": "marcus.chen", "role": "Operator"}}}
    hosts = gql(app, 'query($s: String) { hosts(site: $s) { hostname site } }', {"s": "fra1"}).get_json()
    assert hosts["data"]["hosts"] and all(h["site"] == "FRA1" for h in hosts["data"]["hosts"])
    batch = app.test_client().post("/graphql", json=[{"query": "{ me { username } }"}, {"query": "{ sites { code } }"}],
                                   headers=bearer(app)).get_json()
    assert isinstance(batch, list) and batch[0]["data"]["me"]["username"] == "marcus.chen" and batch[1]["data"]["sites"]
    too_many = app.test_client().post("/graphql", json=[{"query": "{ me { username } }"}] * 11, headers=bearer(app))
    assert too_many.status_code == 400
    via_get = app.test_client().get("/graphql?query={me{username}}", headers=bearer(app)).get_json()
    assert via_get["data"]["me"]["username"] == "marcus.chen"
    schema = gql(app, "{ __schema { queryType { fields { name } } } }").get_json()
    assert "hosts" in [f["name"] for f in schema["data"]["__schema"]["queryType"]["fields"]]
    suggestion = gql(app, "{ hostz { hostname } }").get_json()
    assert "Did you mean 'host'" in suggestion["errors"][0]["message"] or "Did you mean 'hosts'" in suggestion["errors"][0]["message"]


def test_graphql_fleet_endpoint_has_introspection_off(app):
    blocked = gql(app, "{ __schema { types { name } } }", path="/graphql/fleet").get_json()
    assert "introspection" in blocked["errors"][0]["message"].lower()
    agents = gql(app, "{ fleetAgents { name enrolled } }", path="/graphql/fleet").get_json()
    assert {"name": "diag", "enrolled": True} in agents["data"]["fleetAgents"]


def test_graphql_multipart_requests_put_file_parts_into_variables(app):
    """GraphQL multipart request specification: `operations` (JSON), `map` (JSON: file part → variable paths)
    and the file parts. A mapped variable becomes {filename, content_type, content}; JSON requests are unchanged."""
    import io
    import json

    from graphql import GraphQLError

    from nexaops.api.graphql import Upload, _operations

    def multipart(operations, mapping, files):
        data = {"operations": json.dumps(operations), "map": json.dumps(mapping)}
        data.update({key: (io.BytesIO(content), name, "application/x-pem-file") for key, (name, content) in files.items()})
        return app.test_request_context("/graphql", method="POST", data=data, content_type="multipart/form-data")

    single = {"query": "mutation ($f: Upload!) { x(file: $f) }", "variables": {"f": None}}
    with multipart(single, {"0": ["variables.f"]}, {"0": ("edge cert's copy.pem", b"-----BEGIN")}):
        operations, batch = _operations()
    assert batch is False
    assert operations[0]["variables"]["f"] == {"filename": "edge cert's copy.pem", "content_type": "application/x-pem-file",
                                               "content": b"-----BEGIN"}
    batched = [{"query": "{ me { username } }"}, {"query": single["query"], "variables": {"files": [None, None]}}]
    with multipart(batched, {"a": ["1.variables.files.0"], "b": ["1.variables.files.1"]},
                   {"a": ("a.pem", b"A"), "b": ("b.pem", b"B")}):
        operations, batch = _operations()
    assert batch is True and [f["content"] for f in operations[1]["variables"]["files"]] == [b"A", b"B"]
    with multipart(single, {"0": ["variables.f"]}, {}):
        with pytest.raises(ValueError, match="file part"):
            _operations()
    with app.test_request_context("/graphql", method="POST", data={"operations": "{", "map": "{}"},
                                  content_type="multipart/form-data"):
        with pytest.raises(ValueError, match="operations"):
            _operations()
    assert Upload.parse_value({"filename": "a.pem", "content": b""})["filename"] == "a.pem"
    with pytest.raises(GraphQLError):
        Upload.parse_literal(None)
