"""Monitoring-agent SOAP service: AgentSchedules (worker: cron-agent-01).

Partner tools schedule recurring checks on the agent: a schedule is a small file with a comment for the operators
and the check's command, run by the agent's cron. PreviewSchedule shows the file as the agent wrote it.
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="AgentSchedules",
    namespace="urn:nexaops:agent:schedules:v1",
    title="NexaOps Agent Schedules service (SOAP 1.1)",
    description=("Scheduled checks of a monitoring agent: list the available checks, add a schedule with a "
                 "comment for the operators, preview the schedule file and run it once."),
)


@service.operation("ListChecks")
def list_checks(call: Call) -> dict:
    checks = call_worker("soapcron", "schedules.checks", {}, user=call.user).get("checks", [])
    return {"checks": [{"name": c.get("name", ""), "description": c.get("description", "")} for c in checks]}


@service.operation("ListSchedules")
def list_schedules(call: Call) -> dict:
    schedules = call_worker("soapcron", "schedules.list", {}, user=call.user).get("schedules", [])
    return {"schedules": [{"name": s.get("name", ""), "check": s.get("check", "")} for s in schedules]}


@service.operation("AddScheduledCheck")
def add_scheduled_check(call: Call) -> dict:
    params = {"name": required(call, "name"), "check": required(call, "check"), "comment": call.text("comment")}
    result = call_worker("soapcron", "schedules.add", params, user=call.user)
    record("soap.schedules.add", params["name"][:64], f"check={params['check'][:32]}")
    return {"name": result.get("name", params["name"]), "check": result.get("check", params["check"]),
            "status": result.get("status", ""), "lines": result.get("lines", 0), "agent": result.get("agent", "")}


@service.operation("PreviewSchedule")
def preview_schedule(call: Call) -> dict:
    name = required(call, "name")
    result = call_worker("soapcron", "schedules.preview", {"name": name}, user=call.user)
    return {"name": result.get("name", name), "lines": result.get("lines", [])}


@service.operation("RunScheduledCheck")
def run_scheduled_check(call: Call) -> dict:
    name = required(call, "name")
    result = call_worker("soapcron", "schedules.run", {"name": name}, user=call.user)
    record("soap.schedules.run", name[:64])
    return {"name": result.get("name", name), "exitCode": result.get("exitCode", 0),
            "agent": result.get("agent", ""), "output": result.get("output", [])}
