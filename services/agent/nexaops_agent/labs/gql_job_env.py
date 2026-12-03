"""Ops console job runner (jobs-gql-01, Debian, bash; /bin/sh = dash).

The ops console GraphQL lists the runner's jobs (``jobs``), keeps an operator's notes with each job
(``saveJobNotes``) and runs a job on demand (``runJob``). A run may override the job's settings for that run only:
the overrides are environment variables, as the jobs read their settings (``NXO_JOB_DEPTH``, ``NXO_JOB_DAYS``, …)
from the environment. The runner starts every job with ``bash bin/nxo-job JOB``.

After a 2025 review the runner checks every override: a variable name, a denylist of the variables that change how
programs are found or how the shell runs, and a character set for values.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-job-env-bash-env"

OPERATIONS = {
    "jobs.list": ("list_jobs", "list_jobs"),
    "jobs.notes": ("save_notes", "save_notes"),
    "jobs.run": ("vulnerable_run", "secure_run"),
}

MAX_OVERRIDES = 8
MAX_VALUE = 128
MAX_NOTES = 2000
RUN_TIMEOUT_S = 20

JOBS = {
    "disk-report": ("Disk usage report",
                    "Sizes of the data directories, largest first.",
                    {"NXO_JOB_DEPTH": "1", "NXO_JOB_FORMAT": "text"}),
    "cert-expiry": ("Certificate expiry",
                    "Certificates in the store that expire within the window.",
                    {"NXO_JOB_DAYS": "30"}),
    "log-digest": ("Log digest",
                   "Error and warning counts of an application log.",
                   {"NXO_JOB_SOURCE": "logs/app.log"}),
}
JOB_MESSAGE = "job must be one of: " + ", ".join(JOBS) + "."

# The override policy (vulnerable build): a name, a denylist of names, a character set for values.
NAME_RE = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
VALUE_RE = re.compile(r"[A-Za-z0-9._/:=,+@%-]{0,128}")
DENIED = frozenset({"PATH", "IFS", "ENV", "PS4", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND"})
DENIED_PREFIXES = ("LD_",)
RESERVED_PREFIXES = ("LAB_",)              # set by the runner itself for every process it starts
OVERRIDES_MESSAGE = f"env must be a list of at most {MAX_OVERRIDES} overrides, each with a name and a value."
NAME_MESSAGE = "An override name uses capital letters, digits and _ and does not start with a digit."
DENIED_MESSAGE = ("Overrides may not change PATH, LD_*, IFS, ENV, PS4, SHELLOPTS, BASHOPTS or PROMPT_COMMAND: "
                  "they change how the job finds and runs programs.")
RESERVED_MESSAGE = "Variables starting with LAB_ are reserved for the job runner."
VALUE_MESSAGE = (f"Override values are up to {MAX_VALUE} letters, digits and . _ / : = , + @ % - "
                 "(no spaces or quotes).")

# Secure build: the settings each job documents, with strict values.
ALLOWED = {
    "NXO_JOB_DEPTH": re.compile(r"[1-3]"),
    "NXO_JOB_FORMAT": re.compile(r"text|csv"),
    "NXO_JOB_DAYS": re.compile(r"[0-9]{1,3}"),
    "NXO_JOB_SOURCE": re.compile(r"logs/[a-z0-9][a-z0-9._-]{0,40}\.log"),
}
ALLOWED_MESSAGE = ("Only the job settings may be overridden: NXO_JOB_DEPTH (1-3), NXO_JOB_FORMAT (text or csv), "
                   "NXO_JOB_DAYS (0-999) and NXO_JOB_SOURCE (logs/NAME.log).")

RUNNER = r"""#!/bin/bash
# nxo-job JOB - run one of the ops console's jobs on this job runner.
# A job reads its settings from the environment (NXO_JOB_*); the console may override them for one run.
set -u
job="${1:?usage: nxo-job JOB}"
dir="jobs/$job"
[ -f "$dir/job.conf" ] || { echo "nxo-job: unknown job: $job" >&2; exit 64; }
title=$(sed -n 's/^title=//p' "$dir/job.conf")
echo "== $title =="
case "$job" in
  disk-report)
    depth="${NXO_JOB_DEPTH:-1}"
    format="${NXO_JOB_FORMAT:-text}"
    du -k --max-depth="$depth" data | sort -rn | head -n 10 | while read -r size path; do
      if [ "$format" = csv ]; then echo "$path,$size"; else printf '%8s KB  %s\n' "$size" "$path"; fi
    done
    ;;
  cert-expiry)
    days="${NXO_JOB_DAYS:-30}"
    now=$(date +%s)
    while read -r name not_after; do
      left=$(( ( $(date -d "$not_after" +%s) - now ) / 86400 ))
      if [ "$left" -le "$days" ]; then echo "$name expires $not_after ($left days)"; fi
    done < certs/inventory.txt
    echo "certificates checked: $(wc -l < certs/inventory.txt), window: $days days"
    ;;
  log-digest)
    source="${NXO_JOB_SOURCE:-logs/app.log}"
    errors=$(grep -c ' ERROR ' < "$source")
    warnings=$(grep -c ' WARN ' < "$source")
    echo "$source: ${errors:-0} errors, ${warnings:-0} warnings"
    ;;
esac
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _job(params) -> str:
    job = str_param(params, "job").strip()
    if job not in JOBS:
        raise UserError(JOB_MESSAGE)
    return job


def _overrides(params) -> list[tuple[str, str]]:
    env = params.get("env")
    if env in (None, ""):
        return []
    if not isinstance(env, list) or len(env) > MAX_OVERRIDES:
        raise UserError(OVERRIDES_MESSAGE)
    out = []
    for item in env:
        if not isinstance(item, dict) or "name" not in item:
            raise UserError(OVERRIDES_MESSAGE)
        out.append((str_param(item, "name").strip(), str_param(item, "value")))
    return out


def _notes_path(ctx, job: str):
    return ctx.path("jobs", job, "notes.txt")


def _last_run(ctx, job: str):
    try:
        return json.loads(ctx.path("jobs", job, "last-run.json").read_text("utf-8"))
    except (OSError, ValueError):
        return None


def list_jobs(params, ctx):
    items = []
    for job, (name, description, settings) in JOBS.items():
        try:
            notes = _notes_path(ctx, job).read_text("utf-8")
        except OSError:
            notes = ""
        items.append({"id": job, "name": name, "description": description,
                      "settings": [f"{key}={value}" for key, value in settings.items()],
                      "notes": notes, "last_run": _last_run(ctx, job)})
    return {"runner": ctx.agent_name, "jobs": items}


def save_notes(params, ctx):
    job = _job(params)
    notes = params.get("notes")
    if not isinstance(notes, str) or len(notes) > MAX_NOTES:
        raise UserError(f"notes must be text of at most {MAX_NOTES} characters.")
    path = _notes_path(ctx, job)
    path.write_text(notes, "utf-8")
    return {"job": job, "saved": True, "path": f"jobs/{job}/notes.txt", "size": len(notes.encode()),
            "updated_at": _now(), "updated_by": ctx.user}


def _run(ctx, job: str, env: dict[str, str]) -> dict:
    started = _now()
    # SINK: the job is started by bash with the caller's overrides in its environment. A non-interactive bash
    # reads and runs the file named by BASH_ENV before anything else - and the denylist does not name it.
    res = ctx.run(["bash", "bin/nxo-job", job], timeout=RUN_TIMEOUT_S, env_extra=env, merge_stderr=True)
    run = {"job": job, "started_at": started, "exit_code": res.returncode, "duration_ms": res.duration_ms,
           "overrides": sorted(env), "started_by": ctx.user}
    ctx.path("jobs", job, "last-run.json").write_text(json.dumps(run), "utf-8")
    return {**run, "output": res.output.splitlines()[:100], "runner": ctx.agent_name}


def vulnerable_run(params, ctx):
    job = _job(params)
    env = {}
    for name, value in _overrides(params):
        if not NAME_RE.fullmatch(name):
            raise UserError(NAME_MESSAGE)
        if name.startswith(RESERVED_PREFIXES):
            raise UserError(RESERVED_MESSAGE)
        if name in DENIED or name.startswith(DENIED_PREFIXES):
            raise UserError(DENIED_MESSAGE)
        if not VALUE_RE.fullmatch(value):
            raise UserError(VALUE_MESSAGE)
        env[name] = value
    return _run(ctx, job, env)


def secure_run(params, ctx):
    job = _job(params)
    env = {}
    for name, value in _overrides(params):
        rule = ALLOWED.get(name)
        if rule is None or not rule.fullmatch(value):
            raise UserError(ALLOWED_MESSAGE)
        env[name] = value
    # Only documented settings reach the job: BASH_ENV, ENV and every other variable bash acts on cannot be set.
    return _run(ctx, job, env)


def seed(ws):
    (ws / "bin").mkdir(parents=True, exist_ok=True)
    (ws / "bin" / "nxo-job").write_text(RUNNER, "utf-8")
    for job, (name, description, settings) in JOBS.items():
        folder = ws / "jobs" / job
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "job.conf").write_text(
            f"title={name}\ndescription={description}\n" + "".join(f"{k}={v}\n" for k, v in settings.items()),
            "utf-8")
    (ws / "jobs" / "disk-report" / "notes.txt").write_text(
        "Run before the monthly capacity review. data/backups grows fastest.\n", "utf-8")
    for folder, files in {"backups": 6, "exports": 3, "reports": 4}.items():
        path = ws / "data" / folder
        path.mkdir(parents=True, exist_ok=True)
        for i in range(files):
            (path / f"{folder}-{i:02d}.dat").write_bytes(b"\0" * 1024 * (i + 1) * (8 if folder == "backups" else 2))
    (ws / "certs").mkdir(parents=True, exist_ok=True)
    (ws / "certs" / "inventory.txt").write_text(
        "portal.nexaops.internal 2027-01-04\napi.nexaops.internal 2027-06-30\n"
        "vpn-fra1.nexaops.internal 2026-12-19\nmail.nexaops.internal 2027-03-12\n", "utf-8")
    (ws / "logs").mkdir(parents=True, exist_ok=True)
    (ws / "logs" / "app.log").write_text(
        "2026-12-02T08:00:01Z INFO scheduler started\n"
        "2026-12-02T08:04:12Z WARN queue depth 120 above 100\n"
        "2026-12-02T08:05:40Z ERROR upstream api-pool timed out after 30s\n"
        "2026-12-02T08:06:02Z INFO upstream api-pool recovered\n"
        "2026-12-02T09:12:51Z WARN certificate vpn-fra1 expires in 17 days\n", "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] == "jobs.run" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} while bash started a job: a BASH_ENV override made bash run "
                "a file before the job")
    return None
