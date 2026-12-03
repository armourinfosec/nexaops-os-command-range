"""Monitoring-agent SOAP service: ZoneTickets (worker: zone-api-01).

The DNS team's legacy integration issues the import tickets that zone imports through the Automation API need.
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="ZoneTickets",
    namespace="urn:nexaops:dns:zonetickets:v1",
    title="NexaOps DNS Zone Tickets service (SOAP 1.1)",
    description=("Issues import tickets for DNS zones. A ticket is valid for one zone for 15 minutes and goes in "
                 "the X-Zone-Ticket header of a zone import (POST /api/v2/dns/zones/{zone}/imports)."),
)


@service.operation("IssueImportTicket")
def issue_import_ticket(call: Call) -> dict:
    zone = required(call, "zone")
    result = call_worker("apizone", "tickets.issue", {"zone": zone}, user=call.user)
    record("soap.zonetickets.issue", zone[:120])
    return {"ticket": result.get("ticket", ""), "zone": result.get("zone", zone),
            "expiresAt": result.get("expiresAt", "")}
