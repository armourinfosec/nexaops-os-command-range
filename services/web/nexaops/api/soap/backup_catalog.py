"""Monitoring-agent SOAP service: BackupCatalog (worker: catalog-agent-01).

Partner backup tools read the signed backup catalog here, and operators annotate backup sets with a short label.
The catalog is rebuilt from the sets and their labels nightly, or when an administrator asks for it through the
Automation API (``POST /api/v2/admin/backup-catalog/rebuild``); until then an annotated catalog is out of date and
is not served.
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

NAMESPACE = "urn:nexaops:agent:backupcatalog:v1"
REBUILD_ROUTE = "POST /api/v2/admin/backup-catalog/rebuild"

service = Service(
    name="BackupCatalog",
    namespace=NAMESPACE,
    title="NexaOps Backup Catalog service (SOAP 1.1)",
    description=("The backup catalog partner backup tools read: the backup sets, their schedules and the labels "
                 "operators give them. AnnotateBackupSet labels a set; the catalog shows the new label once it "
                 "has been rebuilt (nightly, or by an administrator)."),
)


def _set(entry: dict) -> dict:
    return {key: entry.get(key, "") for key in ("id", "name", "schedule", "retention", "label")}


@service.operation("ListBackupSets")
def list_backup_sets(call: Call) -> dict:
    result = call_worker("soapcatalog", "catalog.sets", {}, user=call.user)
    return {"agent": result.get("agent", ""), "sets": [_set(entry) for entry in result.get("sets", [])]}


@service.operation("AnnotateBackupSet")
def annotate_backup_set(call: Call) -> dict:
    set_id = required(call, "setId")
    label = required(call, "label")
    result = call_worker("soapcatalog", "catalog.annotate", {"setId": set_id, "label": label}, user=call.user)
    entry = result.get("set") or {}
    record("soap.backupcatalog.annotate", entry.get("id", set_id)[:16], label[:200])
    return {"set": _set(entry), "labelledBy": entry.get("labelledBy", ""),
            "catalogStale": bool(result.get("catalogStale"))}


@service.operation("GetCatalog")
def get_catalog(call: Call) -> dict:
    result = call_worker("soapcatalog", "catalog.get", {}, user=call.user)
    if result.get("stale"):
        raise SoapFault("Server", f"The backup catalog is out of date: a backup set was annotated at "
                                  f"{result.get('staleSince', '')} and the catalog has not been rebuilt since.",
                        detail=f"The catalog is rebuilt nightly or by an administrator ({REBUILD_ROUTE}).")
    record("soap.backupcatalog.get", "catalog")
    return {"agent": result.get("agent", ""), "lines": result.get("lines", [])}
