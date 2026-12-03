"""Automation API configuration bundles (bundle-api-01, Debian, GNU tar, no shell).

A configuration bundle is a ``.tar.gz`` of configuration files collected from the configuration root
(``/srv/agent/etc``), handed to support or to a rebuild pipeline. The current API (v2) builds bundles from named
presets. The retired v1 endpoint, still answered for old pipelines, takes a list of paths under the
configuration root; tar runs from an argument vector, so no shell is involved. Bundles are downloaded through
the legacy SOAP service ``ConfigBundles`` (``FetchBundle``).

The bundles are signed with a key kept outside the configuration root (``/srv/agent/conf``).
"""
from __future__ import annotations

import base64
import io
import json
import re
import secrets as _secrets
import tarfile
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "rest-config-bundle-v1-chain"

OPERATIONS = {
    "bundles.list": ("list_bundles", "list_bundles"),
    "bundles.get": ("get_bundle", "get_bundle"),
    "bundles.create": ("create_preset", "create_preset"),
    "bundles.create.v1": ("vulnerable_create_paths", "secure_create_paths"),
    "bundles.fetch": ("fetch_bundle", "fetch_bundle"),
}

ROOT = "/srv/agent"
PRESETS = {
    "nginx": ["nginx"],
    "haproxy": ["haproxy"],
    "logging": ["rsyslog", "logrotate"],
    "agent": ["nexaops-agent"],
}
MAX_PATHS = 8
MAX_BUNDLES = 20
BUNDLE_RE = re.compile(r"CB-[0-9]{4}")
SAFE_PATH_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63}){0,4}")

CONFIG = {
    "nginx/nginx.conf": "user www-data;\nworker_processes auto;\ninclude /srv/agent/etc/nginx/sites/*.conf;\n",
    "nginx/sites/portal.conf": "server {\n  listen 443 ssl http2;\n  server_name portal.nexaops.internal;\n}\n",
    "nginx/sites/status.conf": "server {\n  listen 8081;\n  location /nginx_status { stub_status; }\n}\n",
    "haproxy/haproxy.cfg": "frontend api\n  bind :8443\n  default_backend api-pool\nbackend api-pool\n"
                           "  server api-01 10.20.4.11:8000 check\n  server api-02 10.20.4.12:8000 check\n",
    "rsyslog/rsyslog.conf": "module(load=\"imuxsock\")\n*.* @@logs.nexaops.internal:6514\n",
    "logrotate/nexaops": "/var/log/nexaops/*.log {\n  daily\n  rotate 14\n  compress\n}\n",
    "nexaops-agent/agent.yaml": ("agent: bundle-api-01\nsite: FRA1\nconfig_root: /srv/agent/etc\n"
                                 "bundles:\n  output_dir: /srv/agent/bundles\n  format: tar.gz\n"
                                 "  signing: hmac-sha256\n  signing_key_file: /srv/agent/conf/bundle-signing.key\n"
                                 "  download: legacy ConfigBundles service (FetchBundle)\n"),
}


def _stamp(seconds: float | None = None) -> str:
    moment = datetime.now(timezone.utc) if seconds is None else datetime.fromtimestamp(seconds, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _index(ctx) -> dict:
    try:
        return json.loads(ctx.path("bundles", "index.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def _save_index(ctx, index: dict) -> None:
    ctx.path("bundles", "index.json").write_text(json.dumps(index, indent=1), "utf-8")


def _summary(bundle_id: str, entry: dict) -> dict:
    return {"id": bundle_id, **entry, "download": "Legacy ConfigBundles service (SOAP): FetchBundle(bundleId) — "
                                                  "/soap/ConfigBundles?wsdl"}


def _bundle_id(ctx, params) -> str:
    bundle_id = str_param(params, "bundleId").strip().upper()
    if not BUNDLE_RE.fullmatch(bundle_id) or bundle_id not in _index(ctx):
        raise UserError("Unknown bundle. GET /api/v2/config/bundles lists the bundles.")
    return bundle_id


def _build(ctx, paths: list[str], source: str, *, end_of_options: bool) -> dict:
    index = _index(ctx)
    if len(index) >= MAX_BUNDLES:
        raise UserError(f"The bundle area is full ({MAX_BUNDLES} bundles). Reset the lab environment to clear it.")
    number = 1001 + len(index)
    bundle_id = f"CB-{number}"
    out = f"bundles/{bundle_id}.tar.gz"
    argv = ["tar", "-czf", out, "-C", "etc", *(["--"] if end_of_options else []), *paths]
    # SINK (v1, vulnerable): every path is one argument of tar's argument vector. No shell parses them, but a
    # "path" that starts with a dash is an option to tar — -C/--directory changes where the next paths are read.
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    target = ctx.path(out)
    if res.returncode != 0 or not target.is_file():
        target.unlink(missing_ok=True)
        raise UserError(f"The bundle could not be built: {res.output.strip()[:400] or 'tar failed'}")
    with tarfile.open(target) as tar:
        files = [m.name for m in tar.getmembers() if m.isfile()]
    entry = {"source": source, "paths": paths, "files": files, "size": target.stat().st_size,
             "created": _stamp(), "config_root": f"{ROOT}/etc", "created_by": ctx.user}
    index[bundle_id] = entry
    _save_index(ctx, index)
    return _summary(bundle_id, entry)


def list_bundles(params, ctx):
    index = _index(ctx)
    return {"bundles": [_summary(bundle_id, entry) for bundle_id, entry in index.items()],
            "presets": sorted(PRESETS), "config_root": f"{ROOT}/etc"}


def get_bundle(params, ctx):
    bundle_id = _bundle_id(ctx, params)
    return _summary(bundle_id, _index(ctx)[bundle_id])


def create_preset(params, ctx):
    preset = str_param(params, "preset").strip()
    if preset not in PRESETS:
        raise UserError(f"preset must be one of {', '.join(sorted(PRESETS))}.")
    return _build(ctx, PRESETS[preset], f"preset:{preset}", end_of_options=True)


def _paths(params) -> list[str]:
    paths = params.get("paths")
    if not isinstance(paths, list) or not paths or len(paths) > MAX_PATHS:
        raise UserError(f"paths must be a list of 1 to {MAX_PATHS} paths under the configuration root.")
    out = []
    for path in paths:
        if not isinstance(path, str) or not path.strip() or len(path) > 128:
            raise UserError("paths must be a list of non-empty strings.")
        out.append(path.strip())
    return out


def vulnerable_create_paths(params, ctx):
    paths = _paths(params)
    for path in paths:
        # v1's check keeps bundles inside the configuration root: no absolute paths, no "..".
        if path.startswith("/") or ".." in path:
            raise UserError(f"Paths must be relative to the configuration root and may not contain '..': {path[:60]}")
    return _build(ctx, paths, "v1:paths", end_of_options=False)


def secure_create_paths(params, ctx):
    paths = _paths(params)
    root = ctx.path("etc").resolve()
    for path in paths:
        if not SAFE_PATH_RE.fullmatch(path) or not (root / path).resolve().is_relative_to(root) \
                or not (root / path).exists():
            raise UserError(f"Unknown configuration path {path[:60]!r}: give paths under the configuration root, "
                            "such as nginx or haproxy/haproxy.cfg.")
    # The paths are checked against the configuration tree, and "--" ends tar's options before them.
    return _build(ctx, paths, "v1:paths", end_of_options=True)


def fetch_bundle(params, ctx):
    bundle_id = _bundle_id(ctx, params)
    data = ctx.path("bundles", f"{bundle_id}.tar.gz").read_bytes()
    entry = _index(ctx)[bundle_id]
    return {"bundle_id": bundle_id, "file_name": f"{bundle_id}.tar.gz", "size": len(data),
            "files": entry.get("files", []), "content_b64": base64.b64encode(data).decode("ascii")}


def seed(ws):
    for relative, text in CONFIG.items():
        path = ws / "etc" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (ws / "bundles").mkdir(parents=True, exist_ok=True)
    (ws / "bundles" / "index.json").write_text("{}")
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "bsk-" + _secrets.token_hex(12)
    (conf / "bundle-signing.key").write_text(key + "\n")
    (conf / "bundles.conf").write_text("# NexaOps configuration bundles\nsigning=hmac-sha256\n"
                                       "signing_key_file=/srv/agent/conf/bundle-signing.key\n")
    return {"signing_key": key}


def _archive_text(content_b64: str) -> str:
    """Every file of a returned bundle, as text (the bundle is a gzip-compressed tar)."""
    try:
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(content_b64)), mode="r:gz") as tar:
            parts = []
            for member in tar.getmembers():
                if member.isfile():
                    handle = tar.extractfile(member)
                    parts.append(handle.read(65536).decode("utf-8", "replace") if handle else "")
            return "\n".join(parts)
    except (tarfile.TarError, OSError, ValueError):
        return ""


def evaluate(record, ev):
    key = ev.secrets.get("signing_key")
    result = record.get("result") or {}
    if (record["operation"] == "bundles.fetch" and key and isinstance(result, dict)
            and key in _archive_text(result.get("content_b64", ""))):
        return (f"The bundle signing key of {ev.agent.name} was returned inside configuration bundle "
                f"{result.get('bundle_id')} by FetchBundle")
    return None
