"""Lab 45 routes: zone imports need a ticket from /soap/ZoneTickets; the TSIG check (zone-api-01)."""
import base64
import io

from nexaops.apikeys import api_key_for

NS = "urn:nexaops:dns:zonetickets:v1"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
ZONE = "fra1.nexaops.internal"
NAME = 'x.zone";case $(cd conf&&cut -c1 tsig.key) in [01234567]) exit 0;; *) exit 1;; esac;#.zone'


def key(app):
    with app.app_context():
        return api_key_for("marcus.chen")


def headers(app, **extra):
    return {"Authorization": f"Bearer {key(app)}", **extra}


def upload(app, name="fra1.zone", ticket="ZT-1", data=b"$ORIGIN fra1.nexaops.internal.\n"):
    extra = {"X-Zone-Ticket": ticket} if ticket is not None else {}
    return app.test_client().post(f"/api/v2/dns/zones/{ZONE}/imports", headers=headers(app, **extra),
                                  data={"zonefile": (io.BytesIO(data), name)}, content_type="multipart/form-data")


def test_import_without_a_ticket_points_to_the_soap_service(app, agents):
    response = upload(app, ticket=None)
    assert response.status_code == 428
    assert response.get_json()["error"] == {
        "code": "ticket_required",
        "message": "Zone imports need an X-Zone-Ticket from the legacy ZoneTickets service (/soap/ZoneTickets)."}
    assert agents.last("zones.import") is None


def test_import_forwards_the_client_file_name_and_hides_the_ticket_flag(app, agents):
    agents.responses[("apizone", "zones.import")] = {"zone": ZONE, "fileName": NAME, "ticketValid": True,
                                                     "valid": False}
    data = b"$ORIGIN fra1.nexaops.internal.\n"
    # As curl and requests send it: a quote in the file name is escaped (%22); NexaOps gets the name as typed.
    raw = (b'--B\r\nContent-Disposition: form-data; name="zonefile"; filename="' + NAME.replace('"', "%22").encode()
           + b'"\r\nContent-Type: text/plain\r\n\r\n' + data + b"\r\n--B--\r\n")
    response = app.test_client().post(f"/api/v2/dns/zones/{ZONE}/imports", data=raw,
                                      headers=headers(app, **{"X-Zone-Ticket": "ZT-1"}),
                                      content_type="multipart/form-data; boundary=B")
    assert response.status_code == 200 and response.get_json() == {"zone": ZONE, "fileName": NAME, "valid": False}
    call = agents.last("zones.import")
    assert call["agent"] == "apizone" and call["user"] == "marcus.chen"
    assert call["params"] == {"zone": ZONE, "ticket": "ZT-1", "fileName": NAME,
                              "content_b64": base64.b64encode(data).decode()}


def test_an_invalid_ticket_is_a_428_too(app, agents):
    agents.responses[("apizone", "zones.import")] = {"zone": ZONE, "ticketValid": False}
    response = upload(app, ticket="ZT-0")
    assert response.status_code == 428 and "not valid for fra1.nexaops.internal" in response.get_json()["error"]["message"]
    missing = app.test_client().post(f"/api/v2/dns/zones/{ZONE}/imports", headers=headers(app, **{"X-Zone-Ticket": "t"}),
                                     data={"other": "x"}, content_type="multipart/form-data")
    assert missing.status_code == 400 and missing.get_json()["error"]["code"] == "missing_file"
    assert upload(app, data=b"x" * (256 * 1024 + 1)).status_code == 413


def test_zones_and_tsig_check(app, agents):
    agents.responses[("apizone", "zones.list")] = {"zones": [{"zone": ZONE, "serial": "1"}]}
    agents.responses[("apizone", "tsig.verify")] = {"zone": ZONE, "valid": True}
    client = app.test_client()
    assert client.get("/api/v2/dns/zones", headers=headers(app)).get_json()["zones"][0]["zone"] == ZONE
    verified = client.post(f"/api/v2/dns/zones/{ZONE}/tsig/verify", json={"key": "0123456789ab"}, headers=headers(app))
    assert verified.status_code == 200 and verified.get_json() == {"zone": ZONE, "valid": True}
    assert agents.last("tsig.verify")["params"] == {"zone": ZONE, "key": "0123456789ab"}
    assert client.post(f"/api/v2/dns/zones/{ZONE}/tsig/verify", json={"secret": "x"},
                       headers=headers(app)).status_code == 422
    spec = client.get("/api/openapi.json").get_json()["paths"]
    imports = spec["/v2/dns/zones/{zone}/imports"]["post"]
    assert any(p["name"] == "X-Zone-Ticket" and p["in"] == "header" for p in imports["parameters"])
    assert "conf/tsig.key" in spec["/v2/dns/zones/{zone}/tsig/verify"]["post"]["description"]


def test_soap_service_issues_tickets(app, agents):
    agents.responses[("apizone", "tickets.issue")] = {"ticket": "ZT-abc", "zone": ZONE, "expiresAt": "2026-12-03T10:15:00Z"}
    client = app.test_client()
    wsdl = client.get("/soap/ZoneTickets?wsdl").get_data(as_text=True)
    assert 'soapAction="urn:nexaops:dns:zonetickets:v1/IssueImportTicket"' in wsdl and "X-Zone-Ticket" in wsdl
    body = (f'<soapenv:Envelope xmlns:soapenv="{SOAP11}" xmlns:t="{NS}"><soapenv:Header><wsse:Security '
            f'xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username><wsse:Password>'
            f"{key(app)}</wsse:Password></wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>"
            f"<t:IssueImportTicket><zone>{ZONE}</zone></t:IssueImportTicket></soapenv:Body></soapenv:Envelope>")
    response = client.post("/soap/ZoneTickets", data=body, content_type="text/xml; charset=utf-8",
                           headers={"SOAPAction": f'"{NS}/IssueImportTicket"'})
    text = response.get_data(as_text=True)
    assert response.status_code == 200 and "<ticket>ZT-abc</ticket>" in text, text
    assert agents.last("tickets.issue")["params"] == {"zone": ZONE}
