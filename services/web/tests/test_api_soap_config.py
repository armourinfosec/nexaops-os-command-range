"""Lab 25 service: AgentConfig.UploadConfig forwards fileName and the base64Binary content to config-agent-01."""
import base64
from defusedxml import ElementTree as ET

from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:config:v1"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
CONFIG = base64.b64encode(b"interval=60\nretries=3\n").decode()


def envelope(body: str, password: str) -> str:
    return (f'<soapenv:Envelope xmlns:soapenv="{SOAP11}" xmlns:t="{NS}"><soapenv:Header>'
            f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username>'
            f'<wsse:Password Type="PasswordText">{password}</wsse:Password></wsse:UsernameToken></wsse:Security>'
            f"</soapenv:Header><soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>")


def post(app, body, op="UploadConfig"):
    with app.app_context():
        key = api_key_for("marcus.chen")
    return app.test_client().post("/soap/AgentConfig", data=envelope(body, key),
                                  content_type="text/xml; charset=utf-8", headers={"SOAPAction": f'"{NS}/{op}"'})


def test_wsdl_declares_base64_content(app):
    response = app.test_client().get("/soap/AgentConfig?wsdl")
    assert response.status_code == 200
    root = ET.fromstring(response.get_data())
    assert root.get("targetNamespace") == NS
    assert 'name="content" type="xsd:base64Binary"' in response.get_data(as_text=True)


def test_upload_forwards_name_and_base64_content(app, agents):
    agents.responses[("soapconfig", "config.upload")] = {
        "fileName": "x", "size": 22, "sha256": "ab" * 32, "settings": 2, "preview": ["interval=60", "retries=3"],
        "stagedBy": "config-agent-01", "stagedAt": "2026-12-03T08:00:00Z"}
    wrapped = CONFIG[:12] + "\n   " + CONFIG[12:]                 # base64Binary wrapped over two lines
    response = post(app, f'<t:UploadConfig><fileName>agent.conf";id;"</fileName><content>{wrapped}</content>'
                         "</t:UploadConfig>")
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<settings>2</settings>" in text and "<preview><item>interval=60</item><item>retries=3</item></preview>" in text
    call = agents.last("config.upload")
    assert call["agent"] == "soapconfig" and call["user"] == "marcus.chen"
    assert call["params"] == {"fileName": 'agent.conf";id;"', "content_b64": CONFIG}


def test_upload_needs_content_and_limits_its_size(app, agents):
    empty = post(app, "<t:UploadConfig><fileName>a.conf</fileName><content/></t:UploadConfig>")
    assert "content is required" in empty.get_data(as_text=True)
    big = post(app, f"<t:UploadConfig><fileName>a.conf</fileName><content>{'A' * (91 * 1024)}</content></t:UploadConfig>")
    assert "up to 64 KB" in big.get_data(as_text=True)
    assert agents.last("config.upload") is None


def test_list_configs(app, agents):
    agents.responses[("soapconfig", "config.list")] = {
        "files": [{"fileName": "agent-defaults.conf", "size": 120, "modified": "2026-12-03T08:00:00Z"}]}
    text = post(app, "<t:ListConfigs/>", "ListConfigs").get_data(as_text=True)
    assert "<files><item><fileName>agent-defaults.conf</fileName><size>120</size>" in text
