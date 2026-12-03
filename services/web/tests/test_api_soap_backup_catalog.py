"""Lab 54 service: /soap/BackupCatalog (labels, the catalog and its out-of-date fault) and the administrators'
rebuild route in the Automation API."""
import pytest

from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NS = "urn:nexaops:agent:backupcatalog:v1"
REBUILD = "/api/v2/admin/backup-catalog/rebuild"
SET = {"id": "BS-1001", "name": "operations-shares", "schedule": "daily 02:00", "retention": "30 days",
       "label": "Operations file shares (files-01)"}


def post(app, body, operation, user="marcus.chen"):
    with app.app_context():
        key = api_key_for(user)
    envelope = (f'<s:Envelope xmlns:s="{SOAP11_ENV}" xmlns:t="{NS}"><s:Header>'
                f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>{user}</wsse:Username>'
                f"<wsse:Password>{key}</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header>"
                f"<s:Body>{body}</s:Body></s:Envelope>")
    return app.test_client().post("/soap/BackupCatalog", data=envelope, content_type="text/xml; charset=utf-8",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def bearer(app, user):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for(user)}"}


def test_wsdl(app):
    text = app.test_client().get("/soap/BackupCatalog?wsdl").get_data(as_text=True)
    assert f'soapAction="{NS}/AnnotateBackupSet"' in text and f'soapAction="{NS}/GetCatalog"' in text
    assert '<soap:address location="http://localhost/soap/BackupCatalog"/>' in text


def test_list_and_annotate(app, agents):
    agents.responses[("soapcatalog", "catalog.sets")] = {"agent": "catalog-agent-01", "sets": [SET]}
    listed = post(app, "<t:ListBackupSets/>", "ListBackupSets").get_data(as_text=True)
    assert "<sets><item><id>BS-1001</id><name>operations-shares</name>" in listed
    agents.responses[("soapcatalog", "catalog.annotate")] = lambda p: {
        "set": {**SET, "id": p["setId"].upper(), "label": p["label"], "labelledBy": "marcus.chen"},
        "catalogStale": True}
    label = "Ops shares $(cat conf/catalog.key)"
    noted = post(app, f"<t:AnnotateBackupSet><t:setId>bs-1001</t:setId><t:label>{label}</t:label>"
                      "</t:AnnotateBackupSet>", "AnnotateBackupSet")
    text = noted.get_data(as_text=True)
    assert noted.status_code == 200, text
    assert f"<label>{label}</label>" in text and "<catalogStale>true</catalogStale>" in text
    assert "<labelledBy>marcus.chen</labelledBy>" in text
    assert agents.last("catalog.annotate")["params"] == {"setId": "bs-1001", "label": label}


def test_annotate_refusals_are_client_faults(app, agents):
    agents.errors[("soapcatalog", "catalog.annotate")] = AgentError("label may not contain ; | & or line breaks.",
                                                                    "rejected")
    refused = post(app, "<t:AnnotateBackupSet><t:setId>BS-1001</t:setId><t:label>a;id</t:label>"
                        "</t:AnnotateBackupSet>", "AnnotateBackupSet")
    text = refused.get_data(as_text=True)
    assert refused.status_code == 500 and "<faultcode>soap:Client</faultcode>" in text and "may not contain" in text
    missing = post(app, "<t:AnnotateBackupSet><t:setId>BS-1001</t:setId></t:AnnotateBackupSet>", "AnnotateBackupSet")
    assert "label is required." in missing.get_data(as_text=True)


def test_stale_catalog_is_a_fault_naming_the_rebuild(app, agents):
    agents.responses[("soapcatalog", "catalog.get")] = {"agent": "catalog-agent-01", "stale": True,
                                                        "staleSince": "2026-12-03T10:00:00Z"}
    stale = post(app, "<t:GetCatalog/>", "GetCatalog")
    text = stale.get_data(as_text=True)
    assert stale.status_code == 500 and "<faultcode>soap:Server</faultcode>" in text
    assert "out of date" in text and "2026-12-03T10:00:00Z" in text
    assert ("<detail><message>The catalog is rebuilt nightly or by an administrator "
            "(POST /api/v2/admin/backup-catalog/rebuild).</message></detail>") in text


def test_current_catalog(app, agents):
    agents.responses[("soapcatalog", "catalog.get")] = {
        "agent": "catalog-agent-01", "stale": False,
        "lines": ["# NexaOps backup catalog - built 2026-12-03T10:05:00Z by catalog-agent-01",
                  "BS-1001  Ops shares bck-0123456789abcdef01234567"]}
    text = post(app, "<t:GetCatalog/>", "GetCatalog").get_data(as_text=True)
    assert "<item>BS-1001  Ops shares bck-0123456789abcdef01234567</item>" in text


def test_rebuild_is_for_administrators(app, agents):
    agents.responses[("soapcatalog", "catalog.rebuild")] = {"agent": "catalog-agent-01", "sets": 4,
                                                            "builtAt": "2026-12-03T10:05:00Z", "warnings": []}
    client = app.test_client()
    assert client.post(REBUILD).status_code == 401
    refused = client.post(REBUILD, headers=bearer(app, "marcus.chen"))
    assert refused.status_code == 403
    assert refused.get_json()["error"]["message"] == "Rebuilding the backup catalog is an administrator task."
    assert agents.last("catalog.rebuild") is None
    built = client.post(REBUILD, headers=bearer(app, "dana.whitfield"))
    assert built.status_code == 200, built.text
    assert built.get_json() == {"rebuilt": True, "agent": "catalog-agent-01", "sets": 4,
                                "builtAt": "2026-12-03T10:05:00Z", "warnings": []}
    assert agents.last("catalog.rebuild")["agent"] == "soapcatalog"


def test_rebuild_is_documented_under_administration(app):
    spec = app.test_client().get("/api/openapi.json").get_json()
    operation = spec["paths"]["/v2/admin/backup-catalog/rebuild"]["post"]
    assert operation["tags"] == ["Administration"] and "BackupCatalog" in operation["description"]
