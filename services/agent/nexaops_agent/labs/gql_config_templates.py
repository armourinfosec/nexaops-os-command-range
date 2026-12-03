"""Ops console configuration templates (templates-gql-01, Alpine Linux, /bin/sh = BusyBox ash).

Operators keep configuration templates (nginx sites, rsyslog forwarders, motd files) in the NexaOps file library.
``query renderConfigTemplate(documentId, host)`` renders one for a managed host: NexaOps reads the document from
the library and sends its name and text here; the agent puts the file into ``templates/`` under the library's
name and fills in the host's placeholders (``{{host}}``, ``{{fqdn}}``, ``{{site}}``) with sed. Rendered files are
signed for the configuration agents with the key in ``conf/``.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-config-template-upload-chain"

OPERATIONS = {
    "templates.render": ("vulnerable_render", "secure_render"),
}

MAX_NAME = 120
MAX_TEMPLATE = 64 * 1024
SUFFIXES = (".tmpl", ".conf")
HOST_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
FQDN_RE = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}")
SITE_RE = re.compile(r"[A-Z0-9][A-Z0-9-]{0,15}")
DOC_RE = re.compile(r"\d{1,9}")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _request(params) -> dict:
    doc = str_param(params, "documentId").strip()
    if not DOC_RE.fullmatch(doc):
        raise UserError("documentId must be a document number from the file library.")
    host, fqdn, site = (str_param(params, k).strip() for k in ("host", "fqdn", "site"))
    if not HOST_RE.fullmatch(host) or not FQDN_RE.fullmatch(fqdn) or not SITE_RE.fullmatch(site):
        raise UserError("host must be a managed host.")
    name = str_param(params, "name")
    if not name or len(name) > MAX_NAME:
        raise UserError(f"The template's file name must be 1 to {MAX_NAME} characters.")
    if "/" in name or "\x00" in name or name.startswith("."):
        raise UserError("The template's file name is not valid.")
    if not name.endswith(SUFFIXES):
        raise UserError("Configuration templates are .tmpl or .conf files.")
    content = str_param(params, "content")
    if len(content.encode()) > MAX_TEMPLATE:
        raise UserError("Templates are limited to 64 KB.")
    return {"documentId": doc, "host": host, "fqdn": fqdn, "site": site, "name": name, "content": content}


def _expressions(req) -> list[str]:
    return [f"s/{{{{{key}}}}}/{req[key]}/g" for key in ("host", "fqdn", "site")]


def _result(ctx, req, res) -> dict:
    return {"agent": ctx.agent_name, "documentId": req["documentId"], "template": req["name"], "host": req["host"],
            "exitCode": res.returncode, "output": res.output, "renderedAt": _now()}


def vulnerable_render(params, ctx):
    req = _request(params)
    templates = ctx.path("templates")
    (templates / req["name"]).write_text(req["content"], "utf-8")
    expressions = " ".join(f'-e "{expr}"' for expr in _expressions(req))
    # SINK: the library's file name — whatever the uploader's browser sent, minus any directory — is pasted into
    # a command line for BusyBox ash between double quotes, where $( ) and $VAR still expand.
    res = ctx.shell(f'sed {expressions} "templates/{req["name"]}"', timeout=10)
    return _result(ctx, req, res)


def secure_render(params, ctx):
    req = _request(params)
    # The agent stores the template under its own name and runs sed from an argument vector: the library's file
    # name is only shown back, never part of a command line.
    path = ctx.path("templates", f"doc-{req['documentId']}.tmpl")
    path.write_text(req["content"], "utf-8")
    argv = ["sed"]
    for expr in _expressions(req):
        argv += ["-e", expr]
    res = ctx.run(argv + [str(path.relative_to(ctx.ws))], timeout=10)
    return _result(ctx, req, res)


def seed(ws):
    (ws / "templates").mkdir(parents=True, exist_ok=True)
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "tpk-" + _secrets.token_hex(12)
    (conf / "template-signing.key").write_text(key + "\n")
    (conf / "render.conf").write_text("# NexaOps configuration templates\nplaceholders={{host}} {{fqdn}} {{site}}\n"
                                      "signature=hmac-sha256\nsigning_key_file=conf/template-signing.key\n")
    return {"template_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("template_key")
    if record["operation"] == "templates.render" and key and key in json.dumps(record.get("result") or {}):
        return ("The configuration template signing key came back in a renderConfigTemplate reply after a file "
                "library name was expanded by the template renderer")
    return None
