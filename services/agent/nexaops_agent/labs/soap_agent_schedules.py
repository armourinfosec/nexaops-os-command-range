"""Monitoring-agent SOAP service: scheduled checks (cron-agent-01, Debian, /bin/sh = dash) behind ``/soap/AgentSchedules``.

Partner tools add scheduled checks to the agent: ``AddScheduledCheck(name, check, comment)`` writes a small schedule
file (a comment line saying who asked for the check and why, then the check's command), ``PreviewSchedule(name)``
shows the file and ``RunScheduledCheck(name)`` runs it once with ``sh``, as cron does. Comments are free text for the
operators who read the files later, so they may hold Windows paths.
"""
from __future__ import annotations

import re

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-schedule-comment-dash-echo"

OPERATIONS = {
    "schedules.checks": ("list_checks", "list_checks"),
    "schedules.list": ("list_schedules", "list_schedules"),
    "schedules.add": ("vulnerable_add", "secure_add"),
    "schedules.preview": ("preview", "preview"),
    "schedules.run": ("run_schedule", "run_schedule"),
}

CHECKS = {
    "disk-usage": ("Use of the agent's work file system, in percent.", "df -P . | awk 'NR==2 {print \"disk-usage \" $5}'"),
    "load-average": ("1, 5 and 15 minute load averages.", "echo \"load-average $(cut -d' ' -f1-3 /proc/loadavg)\""),
    "clock": ("The agent's clock (UTC), to spot drift.", "date -u '+clock %Y-%m-%dT%H:%M:%SZ'"),
}
NAME_RE = re.compile(r"[a-z0-9-]{1,32}")
NAME_RULE = "name may contain lower-case letters, digits and dashes (up to 32)."
MAX_COMMENT = 120
# Characters a comment may not contain: no quotes, no shell syntax, one line. Backslashes are fine - operators
# write Windows paths into comments (C:\ProgramData\NexaOps\agent.conf).
COMMENT_FORBIDDEN = re.compile(r"[;|&$`'\"<>\r\n]")
COMMENT_RULE = "comment may not contain ; | & $ ` ' \" < > or line breaks."
HEADER = "# NexaOps scheduled check - written by cron-agent-01 for {user}\n"
SEEDED = {
    "nightly-disk": ("disk-usage", "Nightly disk check for the shared runners (ticket OPS-2291)"),
    "loadwatch": ("load-average", "Requested by the Windows team for C:\\ProgramData\\NexaOps sync windows"),
}


def _schedules(ctx):
    return ctx.path("schedules")


def _name(params) -> str:
    name = str_param(params, "name").strip()
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    return name


def _check(params) -> str:
    check = str_param(params, "check").strip()
    if check not in CHECKS:
        raise UserError(f"check must be one of: {', '.join(CHECKS)}.")
    return check


def _comment(params) -> str:
    comment = str_param(params, "comment").strip()
    if len(comment) > MAX_COMMENT:
        raise UserError(f"comment is longer than {MAX_COMMENT} characters.")
    if COMMENT_FORBIDDEN.search(comment):
        raise UserError(COMMENT_RULE)
    return comment


def _existing(params, ctx):
    name = _name(params)
    path = _schedules(ctx) / name
    if not path.is_file():
        raise UserError(f"There is no scheduled check named {name}. ListSchedules returns them.")
    return name, path


def list_checks(params, ctx):
    return {"checks": [{"name": name, "description": description} for name, (description, _) in CHECKS.items()]}


def list_schedules(params, ctx):
    items = []
    for path in sorted(_schedules(ctx).iterdir()):
        if path.is_file():
            check = next((c for c, (_, command) in CHECKS.items() if command in path.read_text()), "")
            items.append({"name": path.name, "check": check})
    return {"schedules": items}


def _added(ctx, name, check):
    return {"name": name, "check": check, "agent": ctx.agent_name, "status": "scheduled",
            "lines": len(_schedules(ctx).joinpath(name).read_text().splitlines())}


def vulnerable_add(params, ctx):
    name, check, comment = _name(params), _check(params), _comment(params)
    path = _schedules(ctx) / name
    path.write_text(HEADER.format(user=ctx.user))
    if comment:
        # SINK: the comment goes into the schedule file through dash's echo, inside single quotes (no quote can
        # get out of them). dash's echo still decodes backslash escapes: \n in the comment becomes a new line of
        # the file, and RunScheduledCheck runs every line of it.
        res = ctx.shell(f"echo '# {comment}' >> schedules/{name}", timeout=10)
        if res.returncode != 0:
            raise UserError("The schedule could not be written.")
    with path.open("a") as fh:
        fh.write(CHECKS[check][1] + "\n")
    return _added(ctx, name, check)


def secure_add(params, ctx):
    name, check, comment = _name(params), _check(params), _comment(params)
    # The file is written by Python: the comment is one literal line, backslashes and all.
    text = HEADER.format(user=ctx.user) + (f"# {comment}\n" if comment else "") + CHECKS[check][1] + "\n"
    (_schedules(ctx) / name).write_text(text)
    return _added(ctx, name, check)


def preview(params, ctx):
    name, path = _existing(params, ctx)
    return {"name": name, "lines": path.read_text().splitlines()}


def run_schedule(params, ctx):
    name, path = _existing(params, ctx)
    # The schedule runs as cron runs it: the file, line by line, with sh.
    res = ctx.run(["sh", f"schedules/{name}"], timeout=10, merge_stderr=True)
    return {"name": name, "exitCode": res.returncode, "agent": ctx.agent_name,
            "output": [line for line in res.stdout.splitlines() if line.strip()][-20:]}


def seed(ws):
    folder = ws / "schedules"
    folder.mkdir(parents=True, exist_ok=True)
    for name, (check, comment) in SEEDED.items():
        (folder / name).write_text(HEADER.format(user="dana.whitfield") + f"# {comment}\n" + CHECKS[check][1] + "\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "schedules.run" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} while it ran a scheduled check (a schedule comment written "
                "with dash's echo became a command line)")
    return None
