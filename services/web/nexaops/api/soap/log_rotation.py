"""Monitoring-agent SOAP service: LogRotation (worker: rotate-agent-01).

Log management tools rotate the agents' logs here and fetch archived copies. Requests pass the XML threat
protection rule set first: it reads the element values of the raw request body, before the XML is parsed.
"""
from __future__ import annotations

import base64
import re

from ..common import call_worker, record
from . import Call, Service, required

# XML threat protection, rules 932-SHELL and 941-ENC. They read every element value of the raw body (the text
# between a > and the next <), so markup itself never raises an alarm, and skip XML's own escapes (&lt; &gt; &amp;
# &quot; &apos;) so that escaped text does not either. Numeric character references are refused outright.
ELEMENT_VALUES = re.compile(rb">([^<]*)<")
NAMED_REFERENCE = re.compile(rb"&(?:lt|gt|amp|quot|apos);")
NUMERIC_REFERENCE = re.compile(rb"&#")
SHELL_CHARACTERS = re.compile(rb"[;|`>]|&&|\$\(")


def threat_protection(raw: bytes) -> str | None:
    for value in ELEMENT_VALUES.findall(raw):
        if NUMERIC_REFERENCE.search(value):
            return "Rule 941-ENC: numeric character reference in an element value."
        match = SHELL_CHARACTERS.search(NAMED_REFERENCE.sub(b"", value))
        if match:
            return (f"Rule 932-SHELL: shell metacharacter {match.group(0).decode(errors='replace')!r} in an "
                    "element value.")
    return None


service = Service(
    name="LogRotation",
    namespace="urn:nexaops:agent:logrotation:v1",
    title="NexaOps Log Rotation service (SOAP 1.1)",
    description=("Rotates the logs of a monitoring agent into its archive folder and returns archived copies. "
                 "Requests pass the XML threat protection rule set."),
    request_filter=threat_protection,
)


@service.operation("ListLogs")
def list_logs(call: Call) -> dict:
    result = call_worker("soaprotate", "logs.list", {}, user=call.user)

    def files(key):
        return [{"name": f.get("name", ""), "size": f.get("size", 0)} for f in result.get(key, [])]
    return {"agent": result.get("agent", ""), "logs": files("logs"), "archived": files("archived")}


@service.operation("RotateLog")
def rotate_log(call: Call) -> dict:
    log = required(call, "logName")
    suffix = required(call, "suffix")
    result = call_worker("soaprotate", "logs.rotate", {"logName": log, "suffix": suffix}, user=call.user)
    record("soap.logrotation.rotate", log[:120], f"suffix={suffix[:120]}")
    return {"logName": result.get("logName", log), "archivedAs": result.get("archivedAs", ""),
            "status": result.get("status", ""), "size": result.get("size", 0), "agent": result.get("agent", "")}


@service.operation("FetchArchivedLog")
def fetch_archived_log(call: Call) -> dict:
    name = required(call, "name")
    result = call_worker("soaprotate", "logs.fetch", {"name": name}, user=call.user)
    record("soap.logrotation.fetch", name[:120])
    data = base64.b64decode(result.get("content_b64") or "")
    return {"name": result.get("name", name), "size": result.get("size", len(data)),
            "content": data.decode("utf-8", errors="replace")}
