"""Monitoring-agent SOAP service: InventorySync (worker: sync-agent-01).

The agents ask this legacy service whether a host's package and service inventory matches what they expect. A sync
needs a ticket for the host; the ops console issues them (GraphQL ``Host.syncTicket``).
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault

TICKET_MESSAGE = "A valid sync ticket is required; the ops console issues sync tickets per host."
TICKET_DETAIL = "Sync tickets come from the ops console (POST /graphql), one per host, and are valid for 15 minutes."

service = Service(
    name="InventorySync",
    namespace="urn:nexaops:agent:inventory:v1",
    title="NexaOps Inventory Sync service (SOAP 1.1)",
    description=("Tells the monitoring agents whether a host's inventory matches: SyncInventory looks for the "
                 "filters in the host's inventory and answers inSync true or false. ConfirmSync closes a sync with "
                 "the agent's sync signature. Every call needs a sync ticket for the host from the ops console."),
)


def _ticket(call: Call) -> str:
    ticket = call.text("ticket").strip()
    if not ticket:
        raise SoapFault("Client", TICKET_MESSAGE, TICKET_DETAIL)
    return ticket[:64]


@service.operation("SyncInventory")
def sync_inventory(call: Call) -> dict:
    ticket = _ticket(call)
    filters = call.items("filters")
    result = call_worker("soapsync", "sync.run", {"ticket": ticket, "filters": filters}, user=call.user)
    record("soap.inventory.sync", result.get("host", ""), f"filters={len(filters)} inSync={result.get('inSync')}")
    return {"inSync": bool(result.get("inSync"))}


@service.operation("ConfirmSync")
def confirm_sync(call: Call) -> dict:
    ticket = _ticket(call)
    result = call_worker("soapsync", "sync.confirm", {"ticket": ticket, "signature": call.text("signature")[:64]},
                         user=call.user)
    record("soap.inventory.confirm", result.get("host", ""), f"confirmed={result.get('confirmed')}")
    if not result.get("confirmed"):
        raise SoapFault("Client", "The signature does not match the sync signing key of sync-agent-01.",
                        f"The signature is the content of {result.get('keyFile', 'conf/sync-signing.key')} on the "
                        "agent (12 hexadecimal characters).")
    return {"host": result.get("host"), "confirmed": True}
