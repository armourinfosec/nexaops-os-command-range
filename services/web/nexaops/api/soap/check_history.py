"""Monitoring-agent SOAP service: CheckHistory (worker: history-agent-01).

The agents' original toolkit routed requests by their SOAPAction, not by the body element, and the service still
does: the action header names the operation.
"""
from __future__ import annotations

import base64

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="CheckHistory",
    namespace="urn:nexaops:agent:history:v1",
    title="NexaOps Check History service (SOAP 1.1)",
    description=("Availability-check history of the monitored hosts. ExportHistory writes a host's last week of "
                 "checks into the export folder; GetExport returns an exported file. Requests are routed by "
                 "their SOAPAction header."),
    dispatch="action",
)


@service.operation("ExportHistory")
def export_history(call: Call) -> dict:
    host = required(call, "hostName")
    name = required(call, "fileName")
    result = call_worker("soaphistory", "history.export", {"hostName": host, "fileName": name}, user=call.user)
    record("soap.history.export", host, name)
    fields = {"hostName": result.get("hostName", host), "fileName": result.get("fileName", name)}
    for key in ("entries", "size", "exportedAt"):
        if key in result:
            fields[key] = result[key]
    return fields


@service.operation("GetExport")
def get_export(call: Call) -> dict:
    name = required(call, "fileName")
    result = call_worker("soaphistory", "history.download", {"fileName": name}, user=call.user)
    record("soap.history.download", name)
    data = base64.b64decode(result.get("content_b64") or "")
    return {"fileName": result.get("fileName", name), "size": result.get("size", len(data)),
            "content": data.decode("utf-8", errors="replace")}
