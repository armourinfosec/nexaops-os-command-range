"""Log search (log-search-01, Debian, /bin/sh = dash).

NexaOps "Log search" finds a keyword in the central log files and shows the
matching lines. The worker also ships logs to the archive service, so it runs
with the log shipper's configuration in its environment.
"""
from __future__ import annotations

import re
import secrets as _secrets

from .. import seeddata
from ..core import int_param, str_param
from ..errors import UserError

LAB_ID = "env-linux-log-search"

OPERATIONS = {"logs.search": ("vulnerable_search", "secure_search")}

SOURCES = seeddata.LOG_SOURCES
BLOCKED_TERMS = re.compile(r"(?i)\b(cat|env|printenv|set|export|declare|python3?|perl|bash|sh)\b|/proc")


def _inputs(params):
    keyword = str_param(params, "keyword").strip()
    if not keyword:
        raise UserError("Enter a keyword.")
    if len(keyword) > 120:
        raise UserError("Keyword must be 120 characters or fewer.")
    source = str_param(params, "source") or "application"
    if source not in SOURCES:
        raise UserError("Unknown log source.")
    limit = int_param(params, "limit", 50, 10, 200, "Result limit must be between 10 and 200.")
    return keyword, source, limit


def _service_environment(ctx):
    """Configuration of the log shipper running on this node."""
    return {
        "LOG_SHIPPER_URL": "https://archive.nexaops.internal:8443/v1/ingest",
        "LOG_SHIPPER_TOKEN": ctx.secrets.get("shipper_token", ""),
        "LOG_SHIPPER_BATCH": "500",
        "NXO_SERVICE": "log-search",
        "NXO_ENVIRONMENT": "production",
    }


def vulnerable_search(params, ctx):
    keyword, source, limit = _inputs(params)
    if re.search(r"\s", keyword):
        raise UserError("Keyword must be a single word.")
    if BLOCKED_TERMS.search(keyword):
        raise UserError("Keyword contains a blocked term.")
    logfile = ctx.path("logs", f"{source}.log")
    # SINK: the keyword is pasted unquoted into a command line for /bin/sh, and
    # the child inherits the service's secrets through its environment.
    command = f"grep -i -n -m {limit} {keyword} {logfile}"
    res = ctx.shell(command, timeout=10, env_extra=_service_environment(ctx), merge_stderr=True)
    matches = sum(1 for line in res.stdout.splitlines() if re.match(r"\d+:", line))
    return {"output": res.output, "exit_code": res.returncode, "matches": matches}


def secure_search(params, ctx):
    keyword, source, limit = _inputs(params)
    # Native search: no program, no shell, and no secrets handed to anything.
    needle = keyword.lower()
    lines = []
    with open(ctx.path("logs", f"{source}.log"), encoding="utf-8", errors="replace") as fh:
        for number, line in enumerate(fh, start=1):
            if needle in line.lower():
                lines.append(f"{number}:{line.rstrip()}")
                if len(lines) >= limit:
                    break
    output = "\n".join(lines) + ("\n" if lines else "")
    return {"output": output, "exit_code": 0 if lines else 1, "matches": len(lines)}


def seed(ws):
    seeddata.write_logs(ws / "logs")
    return {"shipper_token": "lst-" + _secrets.token_hex(8)}


def evaluate(record, ev):
    token = ev.secrets.get("shipper_token")
    output = (record.get("result") or {}).get("output") or ""
    if record["operation"] == "logs.search" and token and token in output:
        return "The log shipper token was returned in a log search response"
    return None
