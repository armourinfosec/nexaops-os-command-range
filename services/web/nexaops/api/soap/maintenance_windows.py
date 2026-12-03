"""Monitoring-agent SOAP service: MaintenanceWindows (worker: maint-agent-02).

Change-management tools book maintenance windows here and open them when the change starts. Requests pass the
gateway's XML threat protection rule first.
"""
from __future__ import annotations

import re

from ..common import call_worker, record
from . import Call, Service, required

# XML threat protection, rule 932-SHELL: shell metacharacters in a SOAP body. Escaped content - entity and
# character references, CDATA sections - is skipped so that escaped markup does not raise false alarms.
ESCAPED = re.compile(rb"&#?[A-Za-z0-9]+;|<!\[CDATA\[.*?\]\]>", re.S)
SHELL_CHARACTERS = re.compile(rb"[;|`]|&&|\$\(")


def threat_protection(raw: bytes) -> str | None:
    match = SHELL_CHARACTERS.search(ESCAPED.sub(b"", raw))
    if match:
        return f"Rule 932-SHELL: shell metacharacter {match.group(0).decode(errors='replace')!r} in the request body."
    return None


service = Service(
    name="MaintenanceWindows",
    namespace="urn:nexaops:agent:maintenance:v1",
    title="NexaOps Maintenance Windows service (SOAP 1.1)",
    description=("Books maintenance windows for monitored hosts and opens them when the change starts: alerts "
                 "for the host are muted and the window's note is sent to the on-call pager. Requests pass the "
                 "XML threat protection rule set."),
    request_filter=threat_protection,
)


@service.operation("ScheduleWindow")
def schedule_window(call: Call) -> dict:
    params = {"hostName": required(call, "hostName"), "start": required(call, "start"),
              "minutes": call.text("minutes", "60").strip(), "note": call.text("note")}
    window = call_worker("soapmaint", "maintenance.schedule", params, user=call.user)
    record("soap.maintenance.schedule", params["hostName"], f"window {window.get('id')} at {params['start']}")
    return {"window": window}


@service.operation("ListWindows")
def list_windows(call: Call) -> dict:
    return {"windows": call_worker("soapmaint", "maintenance.list", {}, user=call.user).get("windows", [])}


@service.operation("RunWindow")
def run_window(call: Call) -> dict:
    window_id = required(call, "windowId", r"\d{1,7}")
    result = call_worker("soapmaint", "maintenance.run", {"windowId": window_id}, user=call.user)
    record("soap.maintenance.run", window_id, result.get("host", ""))
    return {"windowId": result.get("id"), "hostName": result.get("host"), "status": result.get("status"),
            "alertsMuted": result.get("alerts_muted"), "notification": result.get("notification", [])}
