"""Monitoring-agent configuration bundles (bundle-agent-01, Debian, GNU tar, no shell).

The legacy SOAP service ``/soap/AgentBundles`` lets old deployment tools restore a monitoring agent's
configuration bundle (a tar archive of check definitions and plugin settings) into the agent's restore area.
Callers may pass extra tar options as an array, for example ``--strip-components=1`` to drop the bundle's top
folder. tar runs with an argument vector: no shell is involved.
"""
from __future__ import annotations

import io
import re
import shutil
import tarfile
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-bundle-options-array"

OPERATIONS = {
    "bundles.list": ("list_bundles", "list_bundles"),
    "bundles.restore": ("vulnerable_restore", "secure_restore"),
}

BUNDLE_MESSAGE = "Unknown bundle. ListBundles shows the available bundles."
MAX_OPTIONS = 8
STRIP_RE = re.compile(r"--strip-components=[0-3]")
FLAG_OPTIONS = ("--keep-old-files", "--overwrite", "--verbose", "-v", "--touch", "-m")
ALLOWED_TEXT = "--strip-components=0-3, --keep-old-files, --overwrite, --verbose (-v), --touch (-m)"

BUNDLES = {
    "fra1-mon-01-config.tar": {
        "fra1-mon-01/agent.yaml": "site: FRA1\ninterval_seconds: 30\nupstream: https://nexaops.internal/ingest\n",
        "fra1-mon-01/checks/http.yaml": "- name: customer-portal\n  url: https://portal.nexaops.internal/health\n",
        "fra1-mon-01/checks/tcp.yaml": "- name: db-01\n  host: db-01.nexaops.internal\n  port: 5432\n",
    },
    "ams1-mon-01-config.tar": {
        "ams1-mon-01/agent.yaml": "site: AMS1\ninterval_seconds: 60\nupstream: https://nexaops.internal/ingest\n",
        "ams1-mon-01/checks/tcp.yaml": "- name: mq-01\n  host: mq-01.nexaops.internal\n  port: 5672\n",
    },
    "plugins-2026.11.tar": {
        "plugins/postgres.conf": "[postgres]\nmax_connections_warn = 180\n",
        "plugins/rabbitmq.conf": "[rabbitmq]\nqueue_depth_warn = 5000\n",
    },
}


def _bundle(ctx, params):
    name = str_param(params, "bundleName").strip()
    if name not in {p.name for p in ctx.path("bundles").iterdir() if p.is_file()}:
        raise UserError(BUNDLE_MESSAGE)
    return name


def _options(params):
    options = params.get("options") or []
    if not isinstance(options, list) or len(options) > MAX_OPTIONS:
        raise UserError(f"options must be a list of at most {MAX_OPTIONS} tar options.")
    return [str(o).strip() for o in options if str(o).strip()]


def _restore(ctx, name, options):
    target = ctx.path("restore", name.split(".tar")[0])
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True)
    return target, ["tar", "-xf", f"bundles/{name}", "-C", str(target.relative_to(ctx.ws)), *options]


def _result(ctx, name, target, res):
    files = sorted(str(p.relative_to(target)) for p in target.rglob("*") if p.is_file())
    if res.returncode != 0 and not files:
        raise UserError(f"The bundle could not be restored: {res.output.strip()[:300] or 'tar failed'}")
    return {"bundle": name, "restored_to": f"/srv/agent/{target.relative_to(ctx.ws)}", "files": files,
            "exit_code": res.returncode, "output": res.output.splitlines(), "agent": ctx.agent_name}


def list_bundles(params, ctx):
    items = []
    for path in sorted(ctx.path("bundles").iterdir()):
        if path.is_file():
            with tarfile.open(path) as tar:
                members = [m.name for m in tar.getmembers() if m.isfile()]
            items.append({"name": path.name, "size": path.stat().st_size, "files": len(members),
                          "created": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ")})
    return {"bundles": items}


def vulnerable_restore(params, ctx):
    name, options = _bundle(ctx, params), _options(params)
    # The only check: every entry must look like an option.
    for option in options:
        if not option.startswith("-"):
            raise UserError(f"Each option must start with '-': {option[:40]}")
    target, argv = _restore(ctx, name, options)
    # SINK: caller-chosen options go straight into tar's argument vector. No shell parses them, but tar itself
    # has options that run programs (--to-command, --checkpoint-action=exec, --use-compress-program).
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    return _result(ctx, name, target, res)


def secure_restore(params, ctx):
    name, options = _bundle(ctx, params), _options(params)
    for option in options:
        if not (STRIP_RE.fullmatch(option) or option in FLAG_OPTIONS):
            raise UserError(f"Unsupported option {option[:40]!r}. Allowed: {ALLOWED_TEXT}.")
    target, argv = _restore(ctx, name, options)
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    return _result(ctx, name, target, res)


def seed(ws):
    bundles = ws / "bundles"
    bundles.mkdir(parents=True, exist_ok=True)
    (ws / "restore").mkdir(parents=True, exist_ok=True)
    stamp = int(datetime(2026, 11, 28, 2, 0, tzinfo=timezone.utc).timestamp())
    for name, files in BUNDLES.items():
        with tarfile.open(bundles / name, "w") as tar:
            for member, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(member)
                info.size, info.mtime, info.mode = len(data), stamp, 0o644
                tar.addfile(info, io.BytesIO(data))
    return {}


def evaluate(record, ev):
    if record["operation"] == "bundles.restore" and any(e.command == "id" for e in ev.audit):
        return f"id executed by tar on {ev.agent.name} while a configuration bundle was restored"
    return None
