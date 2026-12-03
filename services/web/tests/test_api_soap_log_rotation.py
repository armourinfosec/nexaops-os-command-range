"""Lab 47 service: /soap/LogRotation. The XML threat protection rule set reads the element values of the raw body;
the XML parser joins CDATA sections and comments into one value and resolves &gt; after it, for rotate-agent-01."""
import base64

from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:logrotation:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def call(app, body, operation):
    with app.app_context():
        key = api_key_for("marcus.chen")
    envelope = (f'<?xml version="1.0" encoding="utf-8"?>'
                f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/LogRotation", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def rotate(app, suffix, log="agent.log"):
    return call(app, f"<t:RotateLog><logName>{log}</logName><suffix>{suffix}</suffix></t:RotateLog>", "RotateLog")


def rotated(params):
    return {"logName": params["logName"], "archivedAs": f"{params['logName']}.{params['suffix']}",
            "status": "rotated", "size": 0, "agent": "rotate-agent-01"}


def test_list_rotate_and_fetch(app, agents):
    agents.responses[("soaprotate", "logs.list")] = {                  # sorted keys, as the agent's JSON
        "agent": "rotate-agent-01", "archived": [{"name": "syslog.20261202", "size": 151}],
        "logs": [{"name": "agent.log", "size": 310}]}
    listed = call(app, "<t:ListLogs/>", "ListLogs").get_data(as_text=True)
    assert "<agent>rotate-agent-01</agent><logs><item><name>agent.log</name><size>310</size></item></logs>" in listed
    assert "<archived><item><name>syslog.20261202</name>" in listed

    agents.responses[("soaprotate", "logs.rotate")] = rotated
    response = rotate(app, "2026-12-03", log="syslog")
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<archivedAs>syslog.2026-12-03</archivedAs><status>rotated</status>" in text
    call_ = agents.last("logs.rotate")
    assert call_["agent"] == "soaprotate" and call_["user"] == "marcus.chen"
    assert call_["params"] == {"logName": "syslog", "suffix": "2026-12-03"}

    agents.responses[("soaprotate", "logs.fetch")] = {
        "name": "syslog.2026-12-03", "size": 25, "content_b64": base64.b64encode(b"adjusting local clock <x>\n").decode()}
    fetched = call(app, "<t:FetchArchivedLog><name>syslog.2026-12-03</name></t:FetchArchivedLog>",
                   "FetchArchivedLog").get_data(as_text=True)
    assert "<content>adjusting local clock &lt;x&gt;\n</content>" in fetched
    assert agents.last("logs.fetch")["params"] == {"name": "syslog.2026-12-03"}


def test_threat_protection_refuses_shell_characters_in_values(app, agents):
    for suffix, rule in (("1;id", "932-SHELL"), ("1|id", "932-SHELL"), ("1`id`", "932-SHELL"), ("$(id)", "932-SHELL"),
                         ("1&amp;&amp;id", None), ("1 &gt;x", None), ("1&#59;id", "941-ENC"), ("&#x24;(id)", "941-ENC")):
        text = rotate(app, suffix).get_data(as_text=True)
        if rule is None:                                       # the raw filter does not decode &amp; or &gt;
            assert "blocked by XML threat protection" not in text, suffix
            continue
        assert "<faultcode>soap:Client</faultcode>" in text and "blocked by XML threat protection" in text, suffix
        assert f"Rule {rule}" in text, suffix
    assert [c["params"]["suffix"] for c in agents.calls if c["operation"] == "logs.rotate"] == ["1&&id", "1 >x"]


def test_raw_greater_than_in_a_value_is_refused(app, agents):
    # A literal > is well-formed XML in element content, but the rule set refuses it.
    text = rotate(app, "1 > archive/x").get_data(as_text=True)
    assert "Rule 932-SHELL" in text and agents.last("logs.rotate") is None


def test_cdata_and_comments_reach_the_worker_joined(app, agents):
    agents.responses[("soaprotate", "logs.rotate")] = rotated
    assert rotate(app, "1 $<![CDATA[(]]>id &gt; archive/id.txt)").status_code == 200
    assert agents.last("logs.rotate")["params"]["suffix"] == "1 $(id > archive/id.txt)"
    assert rotate(app, "1 $<!-- -->(id &gt; archive/id.txt)").status_code == 200
    assert agents.last("logs.rotate")["params"]["suffix"] == "1 $(id > archive/id.txt)"
    assert rotate(app, "1 <![CDATA[`id`]]>").status_code == 200
    assert agents.last("logs.rotate")["params"]["suffix"] == "1 `id`"


def test_missing_values_and_worker_refusals_are_client_faults(app, agents):
    from nexaops.agents import AgentError

    missing = rotate(app, "").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in missing and "suffix is required." in missing
    agents.errors[("soaprotate", "logs.rotate")] = AgentError("suffix may not contain ; | & or line breaks.",
                                                              "rejected")
    refused = rotate(app, "1 <![CDATA[&]]> id").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in refused and "suffix may not contain" in refused
    agents.errors[("soaprotate", "logs.fetch")] = AgentError(
        "No archived log has that name. ListLogs returns the archived copies.", "rejected")
    unknown = call(app, "<t:FetchArchivedLog><name>../logs/agent.log</name></t:FetchArchivedLog>",
                   "FetchArchivedLog").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in unknown and "No archived log has that name." in unknown


def test_wsdl(app):
    text = app.test_client().get("/soap/LogRotation?wsdl").get_data(as_text=True)
    assert f'targetNamespace="{NS}"' in text and '<soap:address location="http://localhost/soap/LogRotation"/>' in text
    for operation in ("ListLogs", "RotateLog", "FetchArchivedLog"):
        assert f'soapAction="{NS}/{operation}"' in text
    assert "XML threat protection" in text and '<xsd:element name="suffix" type="xsd:string">' in text
