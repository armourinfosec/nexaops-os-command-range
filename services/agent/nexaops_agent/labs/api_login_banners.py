"""Automation API login banners (banner-api-01, Debian, bash 5.2).

Every managed server shows its site's login banner before the login prompt. A site's banner is a template written
with the prompt escapes administrators know from ``PS1`` (``\\h`` host name, ``\\H`` FQDN, ``\\d`` date, ``\\t`` time,
``\\n`` line break). ``GET /api/v2/fleet/hosts/{host}/banner`` previews the banner a host shows; administrators edit
a site's template with ``PUT /api/v2/fleet/banners/{site}``. The banner service renders templates with the same
bash the hosts use for their prompts, so the preview matches the real login screen. Approved banners are signed
with a key kept beside the service's configuration.
"""
from __future__ import annotations

import re
import secrets as _secrets
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "rest-login-banner-prompt-chain"

OPERATIONS = {
    "banners.render": ("vulnerable_render", "secure_render"),
    "banners.get": ("get_template", "get_template"),
    "banners.update": ("vulnerable_update", "secure_update"),
}

SITES = ("FRA1", "DFW1", "LON-HQ", "PNQ-BR")
KEY_FILE = "conf/banner-signing.key"
SCRIPT = "scripts/render-banner.sh"
HOST_RE = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}")
MAX_TEMPLATE = 300
# Vulnerable build: the filter a developer wrote against "shell characters" in a template.
FORBIDDEN = re.compile(r"\$\(|`|[;|&<>\r\n]")
FORBIDDEN_RULE = "A banner template may not contain $( ` ; | & < > or line breaks (use \\n)."
# Secure build: printable text, and a backslash only as one of the five supported escapes.
SECURE_RE = re.compile(r"(?:[A-Za-z0-9 !#%&'()*+,./:;<=>?@\[\]^_{|}~-]|\\[hHdtn])*")
SECURE_RULE = ("A banner template is printable text without $, \", ` or backslashes other than the escapes "
               "\\h \\H \\d \\t \\n.")

RENDER_SCRIPT = r"""#!/bin/bash
# render-banner.sh SITE HOST FQDN - print a site's login banner the way HOST shows it before the login prompt.
# Templates use the prompt escapes of PS1: \h and \H become the target's names here, and bash expands the rest
# (\d, \t, \n, ...) exactly as it does for the hosts' prompts.
site=$1 host=$2 fqdn=$3
template=$(<"banners/$site.tpl")
template=${template//\\H/$fqdn}
template=${template//\\h/$host}
printf '%s\n' "${template@P}"
"""

TEMPLATES = {
    "FRA1": r"NexaOps managed host \h (\H)\nFrankfurt Data Center - authorised use only\nBanner checked \d \t",
    "DFW1": r"NexaOps managed host \h (\H)\nDallas Data Center - authorised use only\nBanner checked \d \t",
    "LON-HQ": r"\h - London Headquarters\nAccess is logged. Report misuse to it-security@nexaops.example\n\d \t",
    "PNQ-BR": r"\h - Pune Branch Office\nAuthorised staff only\n\d \t",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _site(params) -> str:
    site = str_param(params, "site").strip().upper()
    if site not in SITES:
        raise UserError("Unknown site.")
    return site


def _target(params) -> tuple[str, str, str]:
    site = _site(params)
    host = str_param(params, "host").strip().lower()
    fqdn = str_param(params, "fqdn").strip().lower() or host
    if not HOST_RE.fullmatch(host) or not HOST_RE.fullmatch(fqdn):
        raise UserError("Unknown host.")
    return site, host, fqdn


def _meta(ctx, site: str) -> dict:
    path = ctx.path("banners", f"{site}.meta")
    by, _, at = (path.read_text("utf-8").strip().partition(" ") if path.exists() else ("dana.whitfield", "", ""))
    return {"updatedBy": by, "updatedAt": at or "2026-11-20T09:12:00Z"}


def _rendered(site, host, lines, exit_code=0) -> dict:
    return {"host": host, "site": site, "lines": lines, "exitCode": exit_code, "renderedAt": _now()}


def vulnerable_render(params, ctx):
    site, host, fqdn = _target(params)
    # SINK: no command line is built — bash gets the site, host and FQDN as arguments — but the script expands the
    # stored template with ${template@P}. Prompt expansion first decodes the escapes (\044 is "$"), then runs
    # parameter expansion and command substitution on the result, so "\044(cmd)" in a template runs cmd.
    res = ctx.run(["bash", SCRIPT, site, host, fqdn], timeout=10, merge_stderr=True)
    lines = [line.rstrip() for line in res.stdout.splitlines()][:40]
    return _rendered(site, host, lines, res.returncode)


def secure_render(params, ctx):
    site, host, fqdn = _target(params)
    template = ctx.path("banners", f"{site}.tpl").read_text("utf-8").strip("\n")
    now = datetime.now()
    values = {"h": host, "H": fqdn, "d": now.strftime("%a %b %d"), "t": now.strftime("%H:%M:%S"), "n": "\n"}
    # Rendered in Python: the five escapes are replaced, everything else stays literal text.
    text = re.sub(r"\\([hHdtn])", lambda m: values[m.group(1)], template)
    return _rendered(site, host, text.split("\n")[:40])


def get_template(params, ctx):
    site = _site(params)
    template = ctx.path("banners", f"{site}.tpl").read_text("utf-8").strip("\n")
    return {"site": site, "template": template, "editableBy": "Administrator", **_meta(ctx, site)}


def _template(params) -> str:
    template = str_param(params, "template")
    if not template.strip():
        raise UserError("template is required.")
    if len(template) > MAX_TEMPLATE:
        raise UserError(f"A banner template is at most {MAX_TEMPLATE} characters.")
    return template


def _store(ctx, site: str, template: str) -> dict:
    ctx.path("banners", f"{site}.tpl").write_text(template + "\n", "utf-8")
    ctx.path("banners", f"{site}.meta").write_text(f"{ctx.user} {_now()}\n", "utf-8")
    return get_template({"site": site}, ctx)


def vulnerable_update(params, ctx):
    site = _site(params)
    template = _template(params)
    if FORBIDDEN.search(template):
        raise UserError(FORBIDDEN_RULE)
    return _store(ctx, site, template)


def secure_update(params, ctx):
    site = _site(params)
    template = _template(params)
    if not SECURE_RE.fullmatch(template):
        raise UserError(SECURE_RULE)
    return _store(ctx, site, template)


def seed(ws):
    for folder in ("banners", "scripts", "conf"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    for site, template in TEMPLATES.items():
        (ws / "banners" / f"{site}.tpl").write_text(template + "\n", "utf-8")
    (ws / SCRIPT).write_text(RENDER_SCRIPT, "utf-8")
    key = "lbk-" + _secrets.token_hex(12)
    (ws / KEY_FILE).write_text(key + "\n", "utf-8")
    (ws / "conf" / "banners.conf").write_text(
        "# NexaOps login banner service\ntemplates_dir=banners\nrenderer=scripts/render-banner.sh\n"
        "signing=hmac-sha256\nsigning_key_file=conf/banner-signing.key\n", "utf-8")
    return {"signing_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("signing_key")
    if record["operation"] != "banners.render" or not key:
        return None
    if any(key in line for line in (record.get("result") or {}).get("lines") or []):
        return ("The login banner signing key was returned in a banner preview: bash expanded a command "
                "substitution hidden in a site's banner template")
    return None
