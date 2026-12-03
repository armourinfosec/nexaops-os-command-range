"""Lab 45 rest-zone-import-ticket-chain, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, follows the way in (the 428 names /soap/ZoneTickets), takes a ticket from the
legacy SOAP service and imports a zone file, then runs the walkthrough's solution script (labs/<id>/solve.py): the
whole chain, 48 yes/no questions through the uploaded file's name and the TSIG check. Then it runs the script
against the secure build (it must fail without solving the lab), checks that ticketed imports still work and
leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "rest-zone-import-ticket-chain"
ZONE = "fra1.nexaops.internal"
NS = "urn:nexaops:dns:zonetickets:v1"
ZONE_FILE = (f"$ORIGIN {ZONE}.\n$TTL 3600\n@ IN SOA ns1.nexaops.internal. hostmaster.nexaops.internal. "
             "2026120301 3600 600 604800 300\n@ IN NS ns1.nexaops.internal.\napp-02 IN A 172.30.40.34\n")


def ticket(api) -> str:
    reply = api.soap("ZoneTickets", NS, f"<t:IssueImportTicket><zone>{ZONE}</zone></t:IssueImportTicket>",
                     action=f"{NS}/IssueImportTicket")
    assert reply.status_code == 200, reply.text
    return re.search(r"<ticket>(ZT-[0-9a-f]{16})</ticket>", reply.text).group(1)


def upload(api, tk=None, name="fra1-2026-12-03.zone", data=ZONE_FILE):
    headers = {"X-Zone-Ticket": tk} if tk else {}
    return api.post(f"/api/v2/dns/zones/{ZONE}/imports", headers=headers,
                    files={"zonefile": (name, data.encode(), "text/plain")})


def test_lab45_rest_zone_import_ticket_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    assert ZONE in [z["zone"] for z in api.get("/api/v2/dns/zones").json()["zones"]]
    refused = upload(api)
    assert refused.status_code == 428 and "/soap/ZoneTickets" in refused.json()["error"]["message"]
    wsdl = api.get("/soap/ZoneTickets?wsdl", auth=False)
    assert wsdl.status_code == 200 and f'soapAction="{NS}/IssueImportTicket"' in wsdl.text
    tk = ticket(api)
    ok = upload(api, tk)
    assert ok.status_code == 200 and ok.json() == {"zone": ZONE, "fileName": "fra1-2026-12-03.zone", "valid": True,
                                                   "records": 3}, ok.text
    assert upload(api, tk, data="not a zone\n").json()["valid"] is False
    assert upload(api, "ZT-0000000000000000").status_code == 428
    # requests sends a quote in a file name as %22, as browsers do; the shell then sees the quote.
    assert upload(api, tk, name='x.zone";exit 0;#.zone', data="junk\n").json()["valid"] is True
    assert upload(api, tk, name='x.zone";exit 1;#.zone').json()["valid"] is False
    wrong = api.post(f"/api/v2/dns/zones/{ZONE}/tsig/verify", json={"key": "0" * 12})
    assert wrong.status_code == 200 and wrong.json()["valid"] is False
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"TSIG key of zone-api-01: [0-9a-f]{12} \(accepted", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0, blocked.stdout
        assert "may only contain letters, digits" in blocked.stdout and "TSIG key of" not in blocked.stdout

    def still_works():
        good = upload(api, ticket(api))
        assert good.status_code == 200 and good.json()["valid"] is True

    secure_then_restore(academy, LAB, replay, still_works=still_works)
