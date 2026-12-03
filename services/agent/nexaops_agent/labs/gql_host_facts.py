"""Host facts import (facts-gql-01, Debian, /bin/sh = dash).

Provisioning scripts describe a new host in a small facts file (``key=value`` lines: hostname, role, site, …) and
upload it with the Automation API (``POST /api/v2/facts/uploads``). The ops console then imports the upload with
the GraphQL mutation ``importFacts(uploadId)``: the importer checks that the host answers a ping from the
facts gateway and adds it to the fleet inventory, signed with the site's fleet enrolment key.

The first importer, ``importHostFacts``, is still in the schema for old provisioning scripts. It is deprecated, so
default introspection no longer lists it, but it answers — and it is older than the host name check.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "graphql-deprecated-facts-chain"

OPERATIONS = {
    "facts.upload": ("store_upload", "store_upload"),
    "facts.import": ("import_facts", "import_facts"),                          # importFacts (current)
    "facts.import.legacy": ("vulnerable_import_legacy", "secure_import_legacy"),  # importHostFacts (deprecated)
}

MAX_UPLOAD = 4096           # bytes of a facts file
MAX_LINES = 40              # key=value lines per facts file
MAX_VALUE = 200             # characters per value
MAX_UPLOADS = 30            # uploads kept on the gateway
UPLOADS_FILE = "state/uploads.json"
IMPORTS_FILE = "state/imports.json"
KEY_FILE = "conf/fleet-enrolment.key"
KEY_RE = re.compile(r"fek-[0-9a-f]{24}")
FACT_KEY_RE = re.compile(r"[a-z_]{1,32}")
UPLOAD_ID_RE = re.compile(r"FU-[0-9a-f]{8}")
HOSTNAME_RULE = "hostname must be a host name or IP address (the hostname= line of the facts file)."

SAMPLE = ("# NexaOps host facts\nhostname=db-02.nexaops.internal\nrole=database\nsite=FRA1\n"
          "os=Debian 13\nowner=platform-team\n")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load(ctx, name: str) -> list[dict]:
    return json.loads(ctx.path(name).read_text("utf-8"))


def _save(ctx, name: str, items: list[dict]) -> None:
    ctx.path(name).write_text(json.dumps(items, indent=1), "utf-8")


def parse_facts(text: str) -> list[list[str]]:
    """``key=value`` lines; blank lines and ``#`` comments are skipped. Values are free text (one line each)."""
    if len(text.encode("utf-8")) > MAX_UPLOAD:
        raise UserError("A facts file may be 4 KB at most.")
    facts: list[list[str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not FACT_KEY_RE.fullmatch(key):
            raise UserError(f"Line {number}: write facts as key=value, with a key of lower-case letters and _.")
        if len(value) > MAX_VALUE or any(ord(c) < 32 and c != "\t" for c in value):
            raise UserError(f"Line {number}: a value is one line of 200 characters at most.")
        facts.append([key, value])
    if not facts:
        raise UserError("The facts file is empty.")
    if len(facts) > MAX_LINES:
        raise UserError("A facts file may hold 40 facts at most.")
    if "hostname" not in {key for key, _ in facts}:
        raise UserError("The facts file needs a hostname= line.")
    return facts


def store_upload(params, ctx):
    facts = parse_facts(str_param(params, "content"))
    upload_id = "FU-" + _secrets.token_hex(4)
    ctx.path("uploads", f"{upload_id}.facts").write_text(
        "".join(f"{key}={value}\n" for key, value in facts), "utf-8")
    uploads = _load(ctx, UPLOADS_FILE)
    uploads.append({"uploadId": upload_id, "by": ctx.user, "at": _now(), "keys": [key for key, _ in facts]})
    for old in uploads[:-MAX_UPLOADS]:
        ctx.path("uploads", f"{old['uploadId']}.facts").unlink(missing_ok=True)
    _save(ctx, UPLOADS_FILE, uploads[-MAX_UPLOADS:])
    return {"uploadId": upload_id, "hostname": dict(facts)["hostname"], "keys": [key for key, _ in facts],
            "uploadedAt": uploads[-1]["at"]}


def _upload(params, ctx) -> tuple[str, list[list[str]]]:
    upload_id = str_param(params, "uploadId").strip()
    path = ctx.path("uploads", f"{upload_id}.facts")
    if not UPLOAD_ID_RE.fullmatch(upload_id) or not path.is_file():
        raise UserError("Unknown facts upload.")
    facts = [line.split("=", 1) for line in path.read_text("utf-8").splitlines() if "=" in line]
    return upload_id, facts


def _finish(ctx, upload_id: str, facts, hostname: str, res, via: str) -> dict:
    imports = _load(ctx, IMPORTS_FILE)
    reachable = res.returncode == 0 and not res.timed_out
    imports.append({"uploadId": upload_id, "hostname": hostname, "reachable": reachable, "via": via,
                    "by": ctx.user, "at": _now()})
    _save(ctx, IMPORTS_FILE, imports[-50:])
    return {"uploadId": upload_id, "hostname": hostname, "reachable": reachable,
            "facts": [{"key": key, "value": value} for key, value in facts],
            "output": res.output.splitlines(), "importedAt": imports[-1]["at"]}


def _checked_import(params, ctx, via: str) -> dict:
    upload_id, facts = _upload(params, ctx)
    hostname = require_host(dict(facts).get("hostname", ""), HOSTNAME_RULE)
    # Argument vector, and `--` before the host name: no shell, no options.
    res = ctx.run(["ping", "-c", "1", "-W", "1", "--", hostname], timeout=10, merge_stderr=True)
    return _finish(ctx, upload_id, facts, hostname, res, via)


def import_facts(params, ctx):
    return _checked_import(params, ctx, "importFacts")


def vulnerable_import_legacy(params, ctx):
    upload_id, facts = _upload(params, ctx)
    hostname = dict(facts).get("hostname", "").strip()
    if not hostname:
        raise UserError(HOSTNAME_RULE)
    # SINK: the hostname= value of a stored facts file is pasted into a command line for /bin/sh (dash). The
    # value was accepted as free text by the upload; the deprecated importer never checks it.
    res = ctx.shell(f"ping -c 1 -W 1 {hostname}", timeout=10, merge_stderr=True)
    return _finish(ctx, upload_id, facts, hostname, res, "importHostFacts")


def secure_import_legacy(params, ctx):
    # The deprecated importer validates exactly like importFacts.
    return _checked_import(params, ctx, "importHostFacts")


def seed(ws):
    for folder in ("state", "uploads", "conf"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    (ws / "uploads" / "FU-0c41d2e7.facts").write_text(SAMPLE.split("\n", 1)[1], "utf-8")
    (ws / UPLOADS_FILE).write_text(json.dumps([
        {"uploadId": "FU-0c41d2e7", "by": "provisioning", "at": "2026-12-01T09:12:44Z",
         "keys": ["hostname", "role", "site", "os", "owner"]}], indent=1), "utf-8")
    (ws / IMPORTS_FILE).write_text(json.dumps([
        {"uploadId": "FU-0c41d2e7", "hostname": "db-02.nexaops.internal", "reachable": True, "via": "importFacts",
         "by": "provisioning", "at": "2026-12-01T09:12:51Z"}], indent=1), "utf-8")
    key = "fek-" + _secrets.token_hex(12)
    (ws / KEY_FILE).write_text(key + "\n", "utf-8")
    (ws / "conf" / "importer.conf").write_text(
        "# NexaOps host facts importer\nsite=FRA1\nreachability=ping -c 1 -W 1\n"
        "inventory_signing=hmac-sha256\nenrolment_key_file=conf/fleet-enrolment.key\n", "utf-8")
    return {"enrolment_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("enrolment_key")
    if not key or not record["operation"].startswith("facts.import"):
        return None
    if key in json.dumps(record.get("result") or {}):
        return "The fleet enrolment key came back in a host facts import reply"
    return None
