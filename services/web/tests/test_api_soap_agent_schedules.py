"""Lab 49 service: /soap/AgentSchedules forwards schedules to cron-agent-01; a comment arrives exactly as sent."""
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:schedules:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def call(app, body, operation):
    with app.app_context():
        key = api_key_for("marcus.chen")
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/AgentSchedules", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def add(app, comment, name="disk-watch", check="disk-usage"):
    return call(app, f"<t:AddScheduledCheck><name>{name}</name><check>{check}</check><comment>{comment}</comment>"
                     "</t:AddScheduledCheck>", "AddScheduledCheck")


def test_lists_follow_the_wsdl_order(app, agents):
    # The agent's JSON arrives with its keys sorted; the reply keeps the WSDL's element order.
    agents.responses[("soapcron", "schedules.checks")] = {
        "checks": [{"description": "Use of the agent's work file system, in percent.", "name": "disk-usage"}]}
    checks = call(app, "<t:ListChecks/>", "ListChecks").get_data(as_text=True)
    assert "<checks><item><name>disk-usage</name><description>Use of the agent" in checks
    agents.responses[("soapcron", "schedules.list")] = {"schedules": [{"check": "load-average", "name": "loadwatch"}]}
    schedules = call(app, "<t:ListSchedules/>", "ListSchedules").get_data(as_text=True)
    assert "<schedules><item><name>loadwatch</name><check>load-average</check></item></schedules>" in schedules


def test_add_forwards_the_comment_as_sent(app, agents):
    agents.responses[("soapcron", "schedules.add")] = lambda p: {
        "name": p["name"], "check": p["check"], "agent": "cron-agent-01", "status": "scheduled", "lines": 4}
    response = add(app, "requested by ops\\nwhoami")
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<status>scheduled</status><lines>4</lines><agent>cron-agent-01</agent>" in text
    call_ = agents.last("schedules.add")
    assert call_["agent"] == "soapcron" and call_["user"] == "marcus.chen"
    assert call_["params"] == {"name": "disk-watch", "check": "disk-usage", "comment": "requested by ops\\nwhoami"}
    assert add(app, "", name="clock-drift", check="clock").status_code == 200
    assert agents.last("schedules.add")["params"]["comment"] == ""
    no_comment = call(app, "<t:AddScheduledCheck><name>c</name><check>clock</check></t:AddScheduledCheck>",
                      "AddScheduledCheck")
    assert no_comment.status_code == 200 and agents.last("schedules.add")["params"]["comment"] == ""


def test_preview_and_run(app, agents):
    agents.responses[("soapcron", "schedules.preview")] = {
        "name": "disk-watch", "lines": ["# NexaOps scheduled check", "# a\tb", "df -P ."]}
    preview = call(app, "<t:PreviewSchedule><name>disk-watch</name></t:PreviewSchedule>",
                   "PreviewSchedule").get_data(as_text=True)
    assert "<lines><item># NexaOps scheduled check</item><item># a\tb</item>" in preview
    agents.responses[("soapcron", "schedules.run")] = {
        "name": "disk-watch", "exitCode": 0, "agent": "cron-agent-01", "output": ["svc-agent", "disk-usage 41%"]}
    ran = call(app, "<t:RunScheduledCheck><name>disk-watch</name></t:RunScheduledCheck>",
               "RunScheduledCheck").get_data(as_text=True)
    assert "<exitCode>0</exitCode><agent>cron-agent-01</agent><output><item>svc-agent</item>" in ran
    assert agents.last("schedules.run")["params"] == {"name": "disk-watch"}


def test_missing_values_and_worker_refusals_are_client_faults(app, agents):
    from nexaops.agents import AgentError

    missing = call(app, "<t:RunScheduledCheck><name></name></t:RunScheduledCheck>", "RunScheduledCheck")
    assert "name is required." in missing.get_data(as_text=True) and agents.last("schedules.run") is None
    agents.errors[("soapcron", "schedules.add")] = AgentError(
        "comment may not contain ; | & $ ` ' \" < > or line breaks.", "rejected")
    refused = add(app, "x; whoami").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in refused and "comment may not contain" in refused


def test_wsdl(app):
    text = app.test_client().get("/soap/AgentSchedules?wsdl").get_data(as_text=True)
    assert f'targetNamespace="{NS}"' in text
    assert '<soap:address location="http://localhost/soap/AgentSchedules"/>' in text
    for operation in ("ListChecks", "ListSchedules", "AddScheduledCheck", "PreviewSchedule", "RunScheduledCheck"):
        assert f'soapAction="{NS}/{operation}"' in text
    assert "Windows paths are fine" in text
