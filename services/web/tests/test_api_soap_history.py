"""Lab 24 service: CheckHistory routes by SOAPAction to ExportHistory and GetExport on history-agent-01."""
import base64
from defusedxml import ElementTree as ET

from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:history:v1"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def envelope(body: str, password: str) -> str:
    return (f'<soapenv:Envelope xmlns:soapenv="{SOAP11}" xmlns:t="{NS}"><soapenv:Header>'
            f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username>'
            f'<wsse:Password Type="PasswordText">{password}</wsse:Password></wsse:UsernameToken></wsse:Security>'
            f"</soapenv:Header><soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>")


def post(app, body, action, password):
    headers = {} if action is None else {"SOAPAction": f'"{action}"'}
    return app.test_client().post("/soap/CheckHistory", data=envelope(body, password),
                                  content_type="text/xml; charset=utf-8", headers=headers)


def key(app):
    with app.app_context():
        return api_key_for("marcus.chen")


def test_wsdl_names_both_actions(app):
    response = app.test_client().get("/soap/CheckHistory?wsdl")
    assert response.status_code == 200
    root = ET.fromstring(response.get_data())
    assert root.get("targetNamespace") == NS
    text = response.get_data(as_text=True)
    for op in ("ExportHistory", "GetExport"):
        assert f'soapAction="{NS}/{op}"' in text


def test_the_soap_action_selects_the_operation(app, agents):
    agents.responses[("soaphistory", "history.export")] = {"hostName": "db-01.nexaops.internal",
                                                            "fileName": "a.txt", "entries": 28, "size": 900,
                                                            "exportedAt": "2026-12-03T08:00:00Z"}
    body = "<t:ExportHistory><hostName>db-01</hostName><fileName>a.txt\"; id >> \"exports/p.txt</fileName></t:ExportHistory>"
    no_action = post(app, body, None, key(app))
    assert no_action.status_code == 500 and "No operation is bound to SOAPAction" in no_action.get_data(as_text=True)
    wrong = post(app, body, f"{NS}/DeleteHistory", key(app))
    assert "No operation is bound to SOAPAction" in wrong.get_data(as_text=True)
    assert agents.last("history.export") is None
    ok = post(app, body, f"{NS}/ExportHistory", key(app))
    text = ok.get_data(as_text=True)
    assert ok.status_code == 200, text
    assert "<tns:ExportHistoryResponse" in text and "<entries>28</entries>" in text
    call = agents.last("history.export")
    assert call["agent"] == "soaphistory" and call["user"] == "marcus.chen"
    assert call["params"] == {"hostName": "db-01", "fileName": 'a.txt"; id >> "exports/p.txt'}


def test_get_export_returns_the_file_as_text(app, agents):
    data = b"2026-11-24T00:01:00Z  ok         3 ms\nuid=10001(svc-agent)\n"
    agents.responses[("soaphistory", "history.download")] = {
        "fileName": "p.txt", "size": len(data), "content_b64": base64.b64encode(data).decode()}
    # The action decides, whatever the body element is called.
    response = post(app, "<t:Anything><fileName>p.txt</fileName></t:Anything>", f"{NS}/GetExport", key(app))
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<tns:GetExportResponse" in text and "uid=10001(svc-agent)" in text
    assert agents.last("history.download")["params"] == {"fileName": "p.txt"}


def test_missing_export_is_a_client_fault(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("soaphistory", "history.download")] = AgentError("Export file not found.", "rejected")
    fault = post(app, "<t:GetExport><fileName>nope.txt</fileName></t:GetExport>", f"{NS}/GetExport", key(app))
    assert fault.status_code == 500 and "<faultstring>Export file not found.</faultstring>" in fault.get_data(as_text=True)
