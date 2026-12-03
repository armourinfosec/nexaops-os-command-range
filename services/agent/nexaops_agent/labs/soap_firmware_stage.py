"""Firmware staging agent (fw-agent-01, Debian, /bin/sh = dash) behind ``/soap/FirmwareStaging``.

Appliance firmware images are staged on the agent before a maintenance window. The integration lists the staged
images and returns the SHA-256 checksum file of each (``GetFirmwareChecksum``). Staging itself
(``StageFirmware``, on the WSDL's administration port) needs a firmware change ticket from the Automation API
(``POST /api/v2/maintenance/firmware-tickets``). The agent keeps the image under a generated name and writes
``staging/<file name>.sha256`` with the checksum line rewritten to the name the client gave. Images are signed
with a key kept in ``conf/``, which nothing returns.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets as _secrets
import time
from datetime import datetime, timezone

from ..core import b64decode_param, str_param
from ..errors import UserError

LAB_ID = "soap-firmware-stage-filename-chain"

OPERATIONS = {
    "tickets.issue": ("issue_ticket", "issue_ticket"),
    "firmware.list": ("list_images", "list_images"),
    "firmware.stage": ("vulnerable_stage", "secure_stage"),
    "firmware.checksum": ("vulnerable_checksum", "secure_checksum"),
}

TICKET_TTL_S = 1800
MAX_IMAGE = 1024 * 1024
MAX_NAME = 120
MAX_STAGED = 40
SUFFIXES = (".bin", ".img", ".fw")
TICKET_RE = re.compile(r"FWT-[0-9a-f]{12}")
TICKET_HELP = ("StageFirmware needs a firmware change ticket (Automation API: "
               "POST /api/v2/maintenance/firmware-tickets).")
NAME_RULE = ("The file name must end with .bin, .img or .fw (at most 120 characters, no absolute path and "
             "no '..').")
SAFE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(bin|img|fw)")
SAFE_NAME_RULE = ("The file name may only contain letters, digits, dots, dashes and underscores and must end with "
                  ".bin, .img or .fw.")

SEED_IMAGES = {
    "edge-gw-2026.11.bin": (b"NXFW\x01edge-gw 2026.11 build 4471\n" + bytes(range(256)) * 16, "dana.whitfield"),
    "ups-ctrl-4.2.1.img": (b"NXFW\x01ups-ctrl 4.2.1\n" + bytes(range(255, -1, -1)) * 8, "marcus.chen"),
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load(ctx, name: str) -> dict:
    try:
        return json.loads(ctx.path("state", name).read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def _store(ctx, name: str, value: dict) -> None:
    ctx.path("state", name).write_text(json.dumps(value, indent=1) + "\n", "utf-8")


def issue_ticket(params, ctx):
    reason = str_param(params, "reason").strip()[:200] or "firmware staging"
    tickets = {t: v for t, v in _load(ctx, "tickets.json").items() if v["expires"] > time.time()}
    ticket = "FWT-" + _secrets.token_hex(6)
    tickets[ticket] = {"expires": time.time() + TICKET_TTL_S, "user": ctx.user, "reason": reason}
    _store(ctx, "tickets.json", tickets)
    expires = datetime.fromtimestamp(tickets[ticket]["expires"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"ticket": ticket, "expiresAt": expires, "validFor": "StageFirmware", "reason": reason}


def list_images(params, ctx):
    index = _load(ctx, "index.json")
    return {"images": [{"fileName": name, "size": entry["size"], "sha256": entry["sha256"],
                        "stagedAt": entry["staged_at"], "stagedBy": entry["staged_by"]}
                       for name, entry in index.items()]}


def _ticket(params, ctx) -> None:
    ticket = str_param(params, "ticket").strip()
    entry = _load(ctx, "tickets.json").get(ticket) if TICKET_RE.fullmatch(ticket) else None
    if not entry or entry["expires"] <= time.time():
        raise UserError(TICKET_HELP)


def _loose_name(params) -> str:
    """The first version's file-name rule: a firmware suffix, no absolute path, no parent directory."""
    name = str_param(params, "fileName").strip()
    if (not name or len(name) > MAX_NAME or name.startswith("/") or ".." in name
            or not name.lower().endswith(SUFFIXES)):
        raise UserError(NAME_RULE)
    return name


def _safe_name(params) -> str:
    name = str_param(params, "fileName").strip()
    if not SAFE_NAME_RE.fullmatch(name):
        raise UserError(SAFE_NAME_RULE)
    return name


def _keep(ctx, data: bytes) -> str:
    """Save the image under a generated name; returns the path relative to the workspace."""
    index = _load(ctx, "index.json")
    if len(index) >= MAX_STAGED:
        raise UserError(f"At most {MAX_STAGED} images can be staged. Reset the lab environment to clear them.")
    images = ctx.path("staging", "images")
    stored = f"FW-{1001 + len(list(images.iterdir()))}.bin"
    (images / stored).write_bytes(data)
    return f"staging/images/{stored}"


def _index(ctx, name: str, data: bytes) -> None:
    index = _load(ctx, "index.json")
    index[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "staged_at": _now(),
                   "staged_by": ctx.user}
    _store(ctx, "index.json", index)


def vulnerable_stage(params, ctx):
    _ticket(params, ctx)
    name = _loose_name(params)
    data = b64decode_param(params, "image_b64", MAX_IMAGE)
    stored = _keep(ctx, data)
    # SINK: the client's file name is pasted between double quotes, twice, into a dash command line that writes
    # the checksum file next to the image.
    ctx.shell(f'sha256sum {stored} | sed "s|{stored}|{name}|" > "staging/{name}.sha256"', timeout=10)
    _index(ctx, name, data)
    return {"status": "staged", "fileName": name, "size": len(data)}


def secure_stage(params, ctx):
    _ticket(params, ctx)
    name = _safe_name(params)
    data = b64decode_param(params, "image_b64", MAX_IMAGE)
    stored = _keep(ctx, data)
    res = ctx.run(["sha256sum", "--", stored], timeout=10)
    digest = res.stdout.split(" ", 1)[0] if res.returncode == 0 else hashlib.sha256(data).hexdigest()
    ctx.path("staging", f"{name}.sha256").write_text(f"{digest}  {name}\n", "utf-8")
    _index(ctx, name, data)
    return {"status": "staged", "fileName": name, "size": len(data)}


def _read_checksum(ctx, name: str) -> dict:
    path = ctx.path("staging", f"{name}.sha256")
    if not path.is_file():
        raise UserError(f"No checksum file for {name[:120]!r}. ListImages lists the staged images.")
    return {"fileName": name, "checksum": path.read_text("utf-8", "replace")[:4096]}


def vulnerable_checksum(params, ctx):
    return _read_checksum(ctx, _loose_name(params))


def secure_checksum(params, ctx):
    name = _safe_name(params)
    if name not in _load(ctx, "index.json"):
        raise UserError(f"No checksum file for {name!r}. ListImages lists the staged images.")
    return _read_checksum(ctx, name)


def seed(ws):
    (ws / "staging" / "images").mkdir(parents=True, exist_ok=True)
    state = ws / "state"
    state.mkdir(parents=True, exist_ok=True)
    index = {}
    for number, (name, (data, user)) in enumerate(SEED_IMAGES.items(), 1001):
        (ws / "staging" / "images" / f"FW-{number}.bin").write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        (ws / "staging" / f"{name}.sha256").write_text(f"{digest}  {name}\n")
        index[name] = {"size": len(data), "sha256": digest, "staged_at": "2026-12-01T09:14:02Z", "staged_by": user}
    (state / "index.json").write_text(json.dumps(index, indent=1) + "\n")
    (state / "tickets.json").write_text("{}\n")
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "fsk-" + _secrets.token_hex(12)
    (conf / "firmware-signing.key").write_text(key + "\n")
    (conf / "staging.conf").write_text("# NexaOps firmware staging\nstaging_dir=/srv/agent/staging\n"
                                       "checksum=sha256\nsigning=hmac-sha256\n"
                                       "signing_key_file=/srv/agent/conf/firmware-signing.key\n")
    return {"signing_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("signing_key")
    result = record.get("result") or {}
    if (record["operation"] == "firmware.checksum" and key and isinstance(result, dict)
            and key in str(result.get("checksum", ""))):
        return (f"The firmware signing key of {ev.agent.name} was returned by GetFirmwareChecksum "
                f"(checksum file of {str(result.get('fileName', ''))[:80]!r})")
    return None
