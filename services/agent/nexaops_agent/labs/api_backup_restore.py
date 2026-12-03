"""Automation API backup restores (restore-api-01, Debian, GNU tar, no shell).

``POST /api/v2/backups/{set}/restores`` restores a configuration backup (a ``.tar.gz`` archive) into the restore
area so an engineer can compare it with the live files. Callers may pass a few extra tar options, for example
``--strip-components=1`` or ``--wildcards``. tar runs from an argument vector: no shell is involved.

After a 2025 incident with ``--to-command``, a restore policy was added: long options only, a denylist of the
options that run programs or change paths, a character set for values and at most four options.
"""
from __future__ import annotations

import io
import re
import shutil
import tarfile
import uuid
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "rest-restore-options-abbrev"

OPERATIONS = {
    "backups.archives": ("list_archives", "list_archives"),
    "restore.run": ("vulnerable_restore", "secure_restore"),
}

MAX_OPTIONS = 4
KEEP_RESTORES = 5
SET_RE = re.compile(r"[a-z]{1,32}")

# The restore policy (vulnerable build): the shape of an option, then a denylist of option *names*.
OPTION_RE = re.compile(r"--([a-z][a-z-]{0,39})(?:=([A-Za-z0-9._/*=+-]{1,64}))?")
DENIED = frozenset({
    "to-command", "checkpoint", "checkpoint-action", "use-compress-program", "info-script", "new-volume-script",
    "rsh-command", "rmt-command", "files-from", "exclude-from", "directory", "file", "absolute-names",
    "transform", "xform", "index-file", "volno-file",
})
POLICY_SHAPE = ("Restore policy: options must be long options (--name or --name=value) whose values use only "
                "letters, digits and . _ / * = + -.")

# Secure build: an exact allowlist.
STRIP_RE = re.compile(r"--strip-components=[0-3]")
EXCLUDE_RE = re.compile(r"--exclude=[A-Za-z0-9._*/-]{1,64}")
FLAG_OPTIONS = ("--wildcards", "--keep-old-files")
ALLOWED_TEXT = "--strip-components=0-3, --exclude=GLOB, --wildcards, --keep-old-files"

BACKUPS = {
    "operations": {
        "ops-config-20261128.tar.gz": {
            "ops-config/nginx/portal.conf": "server {\n  listen 443 ssl;\n  server_name portal.nexaops.internal;\n}\n",
            "ops-config/haproxy/haproxy.cfg": "frontend api\n  bind :8443\n  default_backend api-pool\n",
            "ops-config/cron/nexaops-backup": "15 2 * * * svc-backup /opt/nexaops/bin/backup --set operations\n",
        },
        "ops-config-20261129.tar.gz": {
            "ops-config/nginx/portal.conf": "server {\n  listen 443 ssl http2;\n  server_name portal.nexaops.internal;\n}\n",
            "ops-config/haproxy/haproxy.cfg": "frontend api\n  bind :8443\n  default_backend api-pool-v2\n",
            "ops-config/cron/nexaops-backup": "15 2 * * * svc-backup /opt/nexaops/bin/backup --set operations\n",
        },
    },
    "network": {
        "edge-routers-20261129.tar.gz": {
            "edge-routers/fra1-edge-01.cfg": "hostname fra1-edge-01\ninterface ge-0/0/1\n description uplink\n",
            "edge-routers/ams1-edge-01.cfg": "hostname ams1-edge-01\ninterface ge-0/0/1\n description uplink\n",
        },
    },
}


def _stamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _set(ctx, params) -> str:
    name = str_param(params, "set").strip()
    if not SET_RE.fullmatch(name) or not ctx.path("backups", name).is_dir():
        raise UserError("Unknown backup set. GET /api/v2/backups/{set}/archives works for: "
                        + ", ".join(sorted(BACKUPS)) + ".")
    return name


def _archive(ctx, backup_set: str, params) -> str:
    name = str_param(params, "archive").strip()
    if name not in {p.name for p in ctx.path("backups", backup_set).iterdir() if p.is_file()}:
        raise UserError(f"Unknown archive. GET /api/v2/backups/{backup_set}/archives lists the archives of the set.")
    return name


def _options(params) -> list[str]:
    options = params.get("options")
    if options in (None, ""):
        return []
    if not isinstance(options, list) or len(options) > MAX_OPTIONS:
        raise UserError(f"options must be a list of at most {MAX_OPTIONS} tar options.")
    return [str(o).strip() for o in options if str(o).strip()]


def _restore(ctx, backup_set: str, archive: str, options: list[str]) -> dict:
    restores = ctx.path("restore")
    restores.mkdir(parents=True, exist_ok=True)
    for old in sorted(restores.iterdir(), key=lambda p: p.stat().st_mtime)[:-(KEEP_RESTORES - 1) or None]:
        shutil.rmtree(old, ignore_errors=True)
    restore_id = "RST-" + uuid.uuid4().hex[:8].upper()
    target = restores / restore_id
    target.mkdir()
    argv = ["tar", "-xzf", f"backups/{backup_set}/{archive}", "-C", f"restore/{restore_id}", *options]
    # SINK: the caller's options are appended to tar's argument vector. No shell parses them, but tar has options
    # that run programs — and GNU getopt accepts any unambiguous abbreviation of a long option name.
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    files = sorted(str(p.relative_to(target)) for p in target.rglob("*") if p.is_file())
    if res.returncode != 0 and not files:
        shutil.rmtree(target, ignore_errors=True)
        raise UserError(f"The restore failed: {res.output.strip()[:400] or 'tar failed'}")
    return {"restore_id": restore_id, "set": backup_set, "archive": archive, "options": options,
            "restored_to": f"/srv/agent/restore/{restore_id}", "files": files, "exit_code": res.returncode,
            "output": res.output.splitlines()[:50], "agent": ctx.agent_name}


def list_archives(params, ctx):
    backup_set = _set(ctx, params)
    items = []
    for path in sorted(ctx.path("backups", backup_set).iterdir()):
        if path.is_file():
            with tarfile.open(path) as tar:
                members = [m.name for m in tar.getmembers() if m.isfile()]
            items.append({"archive": path.name, "size": path.stat().st_size, "files": len(members),
                          "created": _stamp(path.stat().st_mtime)})
    return {"set": backup_set, "archives": items}


def vulnerable_restore(params, ctx):
    backup_set = _set(ctx, params)
    archive = _archive(ctx, backup_set, params)
    options = _options(params)
    for option in options:
        match = OPTION_RE.fullmatch(option)
        if not match:
            raise UserError(POLICY_SHAPE)
        # The denylist compares the full option name, as written in the tar manual.
        if match.group(1) in DENIED:
            raise UserError(f"Restore policy: --{match.group(1)} is not allowed (it runs programs or changes paths).")
    return _restore(ctx, backup_set, archive, options)


def secure_restore(params, ctx):
    backup_set = _set(ctx, params)
    archive = _archive(ctx, backup_set, params)
    options = _options(params)
    for option in options:
        # Exact spellings only: an abbreviation of any option is not on the list, whatever tar would make of it.
        if not (STRIP_RE.fullmatch(option) or EXCLUDE_RE.fullmatch(option) or option in FLAG_OPTIONS):
            raise UserError(f"Unsupported option {option[:40]!r}. Allowed: {ALLOWED_TEXT}.")
    return _restore(ctx, backup_set, archive, options)


def seed(ws):
    (ws / "restore").mkdir(parents=True, exist_ok=True)
    for backup_set, archives in BACKUPS.items():
        folder = ws / "backups" / backup_set
        folder.mkdir(parents=True, exist_ok=True)
        for index, (name, files) in enumerate(archives.items()):
            stamp = int(datetime(2026, 11, 28 + index, 2, 15, tzinfo=timezone.utc).timestamp())
            with tarfile.open(folder / name, "w:gz") as tar:
                for member, text in files.items():
                    data = text.encode()
                    info = tarfile.TarInfo(member)
                    info.size, info.mtime, info.mode = len(data), stamp, 0o644
                    tar.addfile(info, io.BytesIO(data))
    return {}


def evaluate(record, ev):
    if record["operation"] == "restore.run" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed by tar on {ev.agent.name} while a configuration backup was restored"
    return None
