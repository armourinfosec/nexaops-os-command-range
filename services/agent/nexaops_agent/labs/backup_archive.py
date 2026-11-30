"""Backup management (backup-agent-01, Debian, GNU tar).

NexaOps "Backups" archives a document-library folder: the business app sends
the folder's files, the agent stages them under their library names and packs
the staging folder with tar. No shell is used.
"""
from __future__ import annotations

import io
import os
import re
import shutil
import tarfile
import uuid
from datetime import datetime, timezone

from ..core import b64, str_param
from ..errors import UserError

LAB_ID = "argument-backup-filenames"

OPERATIONS = {
    "backup.run": ("vulnerable_backup", "secure_backup"),
    "backup.list": ("list_archives", "list_archives"),
    "backup.download": ("download_archive", "download_archive"),
}

MAX_FILES = 200


def _slug(value):
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:40] or "backup"


def _files(params):
    files = params.get("files")
    if not isinstance(files, list) or not files:
        raise UserError("The backup set has no files.")
    if len(files) > MAX_FILES:
        raise UserError(f"A backup run can contain at most {MAX_FILES} files.")
    staged = []
    import base64

    for item in files:
        if not isinstance(item, dict):
            raise UserError("The file list is not valid.")
        name = str(item.get("name") or "").strip()
        if not name or name in (".", "..") or "/" in name or "\x00" in name or len(name) > 255:
            raise UserError(f"The file name '{name[:60]}' cannot be backed up.")
        try:
            data = base64.b64decode(str(item.get("content_b64") or ""), validate=True)
        except ValueError:
            raise UserError("The file content could not be read.") from None
        staged.append((name, data))
    return staged


def _paths(ctx, params):
    set_name = _slug(str_param(params, "set_name") or str_param(params, "folder") or "backup")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    archives = ctx.path("backup", "archives")
    staging = ctx.path("backup", "staging", uuid.uuid4().hex[:12])
    staging.mkdir(parents=True)
    return archives / f"{set_name}-{stamp}.tar.gz", staging


def _report(archive, file_count, log, exit_code):
    if exit_code != 0 or not archive.is_file():
        raise UserError(f"The backup run failed: {(log or 'tar exited with status %d' % exit_code).strip()[:300]}")
    return {"archive_name": archive.name, "size": archive.stat().st_size,
            "file_count": file_count, "log": log, "exit_code": exit_code}


def vulnerable_backup(params, ctx):
    files = _files(params)
    archive, staging = _paths(ctx, params)
    try:
        for name, data in files:
            (staging / name).write_bytes(data)
        # Equivalent of `tar -czf archive *` - every staged file name becomes an
        # argument. SINK: a file name that starts with "-" is read by tar as an
        # option (e.g. --checkpoint-action=exec=...), even without any shell.
        names = sorted(os.listdir(staging))
        res = ctx.run(["tar", "-czf", str(archive), *names], cwd=staging, timeout=20, merge_stderr=True)
        return _report(archive, len(names), res.output, res.returncode)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def secure_backup(params, ctx):
    files = _files(params)
    # Policy: names that look like command-line options are refused outright.
    rejected = [name for name, _ in files if name.startswith("-")]
    if rejected:
        raise UserError("These file names are not allowed in a backup: " + ", ".join(rejected[:5]))
    archive, staging = _paths(ctx, params)
    shutil.rmtree(staging, ignore_errors=True)
    # Native tarfile module: file names are data in the archive, never arguments.
    # (With the tar program the equivalent is `tar -czf out -- ./name ...`.)
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in files:
            info = tarfile.TarInfo(f"./{name}")
            info.size = len(data)
            info.mtime = int(datetime.now(timezone.utc).timestamp())
            info.mode = 0o640
            tar.addfile(info, io.BytesIO(data))
    return _report(archive, len(files), "", 0)


def _archive_path(ctx, name):
    archives = ctx.path("backup", "archives").resolve()
    if not name or "/" in name or "\x00" in name:
        raise UserError("Backup archive not found.")
    path = (archives / name).resolve()
    if path.parent != archives or not path.is_file():
        raise UserError("Backup archive not found.")
    return path


def list_archives(params, ctx):
    items = []
    for item in sorted(ctx.path("backup", "archives").iterdir(), reverse=True):
        if item.is_file():
            stat = item.stat()
            items.append({"archive_name": item.name, "size": stat.st_size,
                          "created": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ")})
    return {"archives": items}


def download_archive(params, ctx):
    path = _archive_path(ctx, str_param(params, "archive_name").strip())
    data = path.read_bytes()
    return {"archive_name": path.name, "content_b64": b64(data), "size": len(data)}


def seed(ws):
    archives = ws / "backup" / "archives"
    archives.mkdir(parents=True, exist_ok=True)
    (ws / "backup" / "staging").mkdir(parents=True, exist_ok=True)
    samples = {
        "Runbook - core switch replacement.md": b"# Core switch replacement\n1. Drain traffic...\n",
        "On-call rota December.csv": b"week,primary,secondary\n49,marcus.chen,priya.nair\n",
        "Firewall change log.txt": b"2026-11-21 CHG-4471 allow 10.20.8.0/24 -> db-01:5432\n",
    }
    for name, day in (("operations-share", "20261127"), ("operations-share", "20261128"),
                      ("operations-share", "20261129")):
        path = archives / f"{name}-{day}-020000.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            for fname, data in samples.items():
                info = tarfile.TarInfo(fname)
                info.size = len(data)
                info.mtime = int(datetime.strptime(day, "%Y%m%d").timestamp())
                tar.addfile(info, io.BytesIO(data))
        stamp = datetime.strptime(day + "0200", "%Y%m%d%H%M").replace(tzinfo=timezone.utc).timestamp()
        os.utime(path, (stamp, stamp))
    return {}


def evaluate(record, ev):
    if record["operation"] == "backup.run" and any(e.command == "hostname" for e in ev.audit):
        return "hostname executed by tar during a backup run (file names parsed as options)"
    return None
