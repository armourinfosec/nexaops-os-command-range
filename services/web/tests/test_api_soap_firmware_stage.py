"""Lab 51 services: firmware tickets (REST) and /soap/FirmwareStaging with its two ports (fw-agent-01)."""
import base64

from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:firmware:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NAME = 'x";cat conf/firmware-signing.key>staging/k.bin.sha256;#.bin'
IMAGE = base64.b64encode(b"NXFW\x01test").decode()


def key(app):
    with app.app_context():
        return api_key_for("marcus.chen")


def call(app, body, operation):
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key(app)}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/FirmwareStaging", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def stage(app, ticket="<ticket>FWT-0123456789ab</ticket>", name=NAME, image=IMAGE):
    return call(app, f"<t:StageFirmware>{ticket}<fileName>{name.replace('&', '&amp;').replace('<', '&lt;')}"
                     f"</fileName><image>{image}</image></t:StageFirmware>", "StageFirmware")


def test_ticket_route_issues_through_the_worker(app, agents):
    agents.responses[("soapfw", "tickets.issue")] = {"ticket": "FWT-0123456789ab", "expiresAt": "2026-12-03T20:00:00Z",
                                                     "validFor": "StageFirmware", "reason": "CHG-5120"}
    client = app.test_client()
    auth = {"Authorization": f"Bearer {key(app)}"}
    response = client.post("/api/v2/maintenance/firmware-tickets", headers=auth, json={"reason": "CHG-5120"})
    assert response.status_code == 201 and response.get_json()["ticket"] == "FWT-0123456789ab"
    sent = agents.last("tickets.issue")
    assert sent["agent"] == "soapfw" and sent["params"] == {"reason": "CHG-5120"} and sent["user"] == "marcus.chen"
    assert client.post("/api/v2/maintenance/firmware-tickets", headers=auth).status_code == 201   # body optional
    assert agents.last("tickets.issue")["params"] == {"reason": ""}
    assert client.post("/api/v2/maintenance/firmware-tickets", headers=auth, json={"x": 1}).status_code == 422
    assert client.post("/api/v2/maintenance/firmware-tickets").status_code == 401
    spec = client.get("/api/openapi.json").get_json()
    assert "post" in spec["paths"]["/v2/maintenance/firmware-tickets"]


def test_stage_forwards_the_file_name_and_image(app, agents):
    agents.responses[("soapfw", "firmware.stage")] = {"status": "staged", "fileName": NAME, "size": 9}
    text = stage(app, image=IMAGE[:4] + "\n  " + IMAGE[4:]).get_data(as_text=True)
    assert "<status>staged</status>" in text and "<size>9</size>" in text
    sent = agents.last("firmware.stage")
    assert sent["params"] == {"ticket": "FWT-0123456789ab", "fileName": NAME, "image_b64": IMAGE}


def test_stage_without_a_ticket_points_to_the_automation_api(app, agents):
    for ticket in ("", "<ticket> </ticket>"):
        text = stage(app, ticket=ticket).get_data(as_text=True)
        assert "<faultcode>soap:Client</faultcode>" in text
        assert ("StageFirmware needs a firmware change ticket (Automation API: "
                "POST /api/v2/maintenance/firmware-tickets).") in text
    assert "image is required" in stage(app, image="").get_data(as_text=True)
    assert "up to 1 MB" in stage(app, image="A" * (1400 * 1024 + 4)).get_data(as_text=True)
    assert agents.last("firmware.stage") is None


def test_checksum_and_list(app, agents):
    agents.responses[("soapfw", "firmware.checksum")] = {"fileName": "k.bin", "checksum": "fsk-0011\n"}
    text = call(app, "<t:GetFirmwareChecksum><fileName>k.bin</fileName></t:GetFirmwareChecksum>",
                "GetFirmwareChecksum").get_data(as_text=True)
    assert "<checksum>fsk-0011\n</checksum>" in text
    assert agents.last("firmware.checksum")["params"] == {"fileName": "k.bin"}
    agents.responses[("soapfw", "firmware.list")] = {"images": [{"fileName": "edge-gw-2026.11.bin", "size": 4128}]}
    listed = call(app, "<t:ListImages/>", "ListImages").get_data(as_text=True)
    assert "<images><item><fileName>edge-gw-2026.11.bin</fileName>" in listed


def test_worker_refusal_is_a_client_fault(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("soapfw", "firmware.checksum")] = AgentError("No checksum file for 'a.bin'.", "rejected")
    text = call(app, "<t:GetFirmwareChecksum><fileName>a.bin</fileName></t:GetFirmwareChecksum>",
                "GetFirmwareChecksum").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in text and "No checksum file" in text


def test_wsdl_has_two_ports_and_the_service_text_only_names_the_first(app):
    client = app.test_client()
    wsdl = client.get("/soap/FirmwareStaging?wsdl").get_data(as_text=True)
    assert '<wsdl:port name="FirmwareStagingPort" binding="tns:FirmwareStagingSoap11">' in wsdl
    assert '<wsdl:port name="FirmwareAdminPort" binding="tns:FirmwareAdminSoap11">' in wsdl
    assert 'soapAction="urn:nexaops:agent:firmware:v1/StageFirmware"' in wsdl
    assert wsdl.count('location="http://localhost/soap/FirmwareStaging"') == 2
    assert "StageFirmware" not in wsdl.split("<wsdl:types>")[0]          # not in the service documentation
    assert "StageFirmware" not in client.get("/soap/FirmwareStaging").get_data(as_text=True)
    lowered = wsdl.lower()
    assert not any(word in lowered for word in ("inject", "vulnerab", "payload", "exploit", "hint", "cwe"))
