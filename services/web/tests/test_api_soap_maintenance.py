"""Lab 27 service: /soap/MaintenanceWindows. The XML threat protection rule refuses raw shell characters in the
body, but character references and CDATA are decoded by the XML parser after it, and reach maint-agent-02."""
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:maintenance:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WINDOW = {"id": 1004, "host": "web-01.nexaops.internal", "start": "2026-12-12T22:00:00Z", "minutes": 60,
          "note": "", "status": "scheduled"}


def call(app, body, operation):
    with app.app_context():
        key = api_key_for("marcus.chen")
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/MaintenanceWindows", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def schedule(app, note):
    return call(app, "<t:ScheduleWindow><hostName>web-01.nexaops.internal</hostName><start>2026-12-12T22:00:00Z"
                     f"</start><minutes>60</minutes><note>{note}</note></t:ScheduleWindow>", "ScheduleWindow")


def test_schedule_list_and_run(app, agents):
    agents.responses[("soapmaint", "maintenance.schedule")] = lambda p: {**WINDOW, "note": p["note"]}
    agents.responses[("soapmaint", "maintenance.list")] = {"windows": [WINDOW]}
    agents.responses[("soapmaint", "maintenance.run")] = {"id": 1004, "host": WINDOW["host"], "status": "open",
                                                          "alerts_muted": True, "notification": ["line"]}
    ok = schedule(app, "Kernel patching (CHG-4502)")
    assert ok.status_code == 200 and "<id>1004</id>" in ok.get_data(as_text=True)
    assert agents.last("maintenance.schedule")["params"] == {
        "hostName": "web-01.nexaops.internal", "start": "2026-12-12T22:00:00Z", "minutes": "60",
        "note": "Kernel patching (CHG-4502)"}
    assert "<windows><item><id>1004</id>" in call(app, "<t:ListWindows/>", "ListWindows").get_data(as_text=True)
    ran = call(app, "<t:RunWindow><windowId>1004</windowId></t:RunWindow>", "RunWindow").get_data(as_text=True)
    assert "<status>open</status>" in ran and "<alertsMuted>true</alertsMuted>" in ran
    assert "<notification><item>line</item></notification>" in ran
    assert agents.last("maintenance.run")["params"] == {"windowId": "1004"}
    bad_id = call(app, "<t:RunWindow><windowId>x</windowId></t:RunWindow>", "RunWindow").get_data(as_text=True)
    assert "windowId is not valid." in bad_id


def test_threat_protection_refuses_raw_shell_characters(app, agents):
    for note in ('x";whoami;"', "x|whoami", "x`whoami`", "x$(whoami)", "x&&y"):
        response = schedule(app, note)
        text = response.get_data(as_text=True)
        assert response.status_code == 500 and "blocked by XML threat protection" in text, note
        assert "Rule 932-SHELL" in text
    assert agents.last("maintenance.schedule") is None


def test_character_references_and_cdata_reach_the_worker_decoded(app, agents):
    agents.responses[("soapmaint", "maintenance.schedule")] = lambda p: {**WINDOW, "note": p["note"]}
    assert schedule(app, 'x"&#x3b;whoami&#x3b;"').status_code == 200
    assert agents.last("maintenance.schedule")["params"]["note"] == 'x";whoami;"'
    assert schedule(app, "x&amp;&amp;whoami &#36;&#40;id) &#x60;id&#x60; &#124;").status_code == 200
    assert agents.last("maintenance.schedule")["params"]["note"] == "x&&whoami $(id) `id` |"
    assert schedule(app, 'x<![CDATA[";whoami;"]]>').status_code == 200
    assert agents.last("maintenance.schedule")["params"]["note"] == 'x";whoami;"'


def test_worker_refusal_is_a_client_fault(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("soapmaint", "maintenance.schedule")] = AgentError(
        "note may only contain letters, digits, spaces and . , : / ( ) # @ + _ -", "rejected")
    text = schedule(app, 'x"&#x3b;whoami&#x3b;"').get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in text and "note may only contain" in text


def test_wsdl(app):
    wsdl = app.test_client().get("/soap/MaintenanceWindows?wsdl").get_data(as_text=True)
    for operation in ("ScheduleWindow", "ListWindows", "RunWindow"):
        assert f'soapAction="urn:nexaops:agent:maintenance:v1/{operation}"' in wsdl
