"""Monitoring-agent SOAP service: configuration upload (config-agent-01, Debian, /bin/sh = dash).

``POST /soap/AgentConfig`` takes ``UploadConfig(fileName, content)``, where ``content`` is the file as
``xsd:base64Binary``. NexaOps forwards both elements to this service, which stages the file under its name and runs
the staging checks (number of settings and a preview of the first lines) before the fleet rollout picks it up.
"""
from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-config-upload-base64"

OPERATIONS = {
    "config.upload": ("vulnerable_upload", "secure_upload"),
    "config.list": ("list_staging", "list_staging"),
}

MAX_CONFIG = 64 * 1024
SETTINGS_RE = re.compile(r"^\s*settings=(\d+)\s*$")
SETTING_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\s*=")
# Secure build: a plain configuration file name.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(?:conf|cfg|ini|properties|yaml|yml|json)")
NAME_RULE = ("fileName may only contain letters, digits, dots, dashes and underscores, and end in .conf, .cfg, "
             ".ini, .properties, .yaml, .yml or .json.")


def _inputs(params):
    name = str_param(params, "fileName").strip()
    if not name or len(name) > 128 or "/" in name or "\x00" in name or name in (".", ".."):
        raise UserError("fileName is not a valid file name.")
    try:
        data = base64.b64decode(str_param(params, "content_b64"), validate=True)
    except (ValueError, TypeError):
        raise UserError("content must be base64 (xsd:base64Binary).") from None
    if not data:
        raise UserError("content is empty.")
    if len(data) > MAX_CONFIG:
        raise UserError("content must be base64 (xsd:base64Binary) of at most 64 KB.")
    return name, data


def _result(name, data, settings, preview, ctx):
    return {"fileName": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "settings": settings,
            "preview": preview, "stagedBy": ctx.agent_name,
            "stagedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def vulnerable_upload(params, ctx):
    name, data = _inputs(params)
    (ctx.path("staging") / name).write_bytes(data)          # staged under the name from the envelope
    # SINK: fileName sits between double quotes in the staging checks' command line for /bin/sh. A quote in the
    # name ends them and ; starts a new command; $( ) runs one even inside the quotes.
    res = ctx.shell(f'echo "settings=$(grep -c "^[A-Za-z_][A-Za-z0-9_.]*[[:space:]]*=" "staging/{name}")"; head -n 5 "staging/{name}"',
                    timeout=15, merge_stderr=True)
    lines = res.output.splitlines()
    settings = next((int(m.group(1)) for m in map(SETTINGS_RE.match, lines) if m), 0)
    preview = [line for line in lines if not SETTINGS_RE.match(line)]
    return _result(name, data, settings, preview, ctx)


def secure_upload(params, ctx):
    name, data = _inputs(params)
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    (ctx.path("staging") / name).write_bytes(data)
    # The checks in Python: the name is never part of a command line.
    text = data.decode("utf-8", errors="replace")
    settings = sum(1 for line in text.splitlines() if SETTING_LINE.match(line))
    return _result(name, data, settings, text.splitlines()[:5], ctx)


def list_staging(params, ctx):
    files = []
    for item in sorted(ctx.path("staging").iterdir()):
        if item.is_file():
            stat = item.stat()
            files.append({"fileName": item.name, "size": stat.st_size,
                          "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ")})
    return {"files": files}


def seed(ws):
    staging = ws / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    (staging / "agent-defaults.conf").write_text(
        "# NexaOps monitoring agent defaults (fleet rollout 2026-11)\n"
        "interval=60\nretries=3\nreport_url=https://nexaops.internal/agent/report\nlog_level=info\n")
    (staging / "fra1-overrides.conf").write_text("# FRA1 core\ninterval=30\nproxy=proxy-fra1.nexaops.internal:3128\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "config.upload" and any(e.command == "id" for e in ev.audit):
        return f"id executed on {ev.agent.name} inside an UploadConfig call to the AgentConfig SOAP service"
    return None
