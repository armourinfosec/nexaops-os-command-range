"""Automation API: TLS endpoint probe behind the edge rule set (worker: tls-api-01).

Requests to the probe pass NexaOps' edge rule set first, the same kind of rules a web application firewall applies:
shell separators and redirections, command names (after removing the quotes and backslashes attackers use to split
them) and over-long host names are refused with 403. Hosts that pass are normalised to NFKC and lower case, so that
internationalised names typed with full-width characters (common with East Asian keyboards) reach the probe in
their canonical form.
"""
from __future__ import annotations

import re
import unicodedata

from flask import g, jsonify

from ..common import call_worker, record
from . import error, route

MAX_HOST = 40
RULES = (
    ("NX-932110", "Unix command separator, substitution or redirection in host",
     re.compile(r"[;&|`<>\r\n]|\$\(")),
    ("NX-932105", "whitespace in host", re.compile(r"\s")),
)
COMMAND_WORDS = re.compile(
    r"\b(?:whoami|id|uname|hostname|cat|head|tail|more|less|sleep|sh|bash|dash|zsh|nc|ncat|curl|wget|python3?|perl|"
    r"ruby|php|echo|printf|ls|env|base64|xxd|od|nslookup|dig|ping)\b")

PROBE_SCHEMA = {
    "type": "object",
    "required": ["host"],
    "additionalProperties": False,
    "properties": {
        "host": {"type": "string", "description": "Host name (internationalised names accepted) or IP address"},
        "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 443, "description": "TLS port"},
    },
    "example": {"host": "gateway", "port": 8480},
}


def _command_line_form(value: str) -> str:
    """The rule set's `cmdLine` transformation: drop the characters used to split command names, lower-case."""
    return re.sub(r"[\\'\"^]", "", value).lower()


def edge_rules(host: str) -> tuple[str, str] | None:
    """The first edge rule the raw host breaks, as (rule id, reason), or None."""
    if len(host) > MAX_HOST:
        return "NX-920300", f"host is longer than {MAX_HOST} characters"
    for rule_id, reason, pattern in RULES:
        if pattern.search(host):
            return rule_id, reason
    if COMMAND_WORDS.search(_command_line_form(host)):
        return "NX-932160", "Unix command name in host"
    return None


def normalise_host(host: str) -> str:
    """Canonical form of an internationalised host name: NFKC (full-width → ASCII), lower case."""
    return unicodedata.normalize("NFKC", host).strip().lower()


@route("/v2/network/tls-probe", ["POST"], summary="Probe a TLS endpoint", tags=["Network"],
       description=("Checks that a TLS endpoint accepts TCP connections from the core datacenter before a "
                    "certificate scan is scheduled against it, and returns the probe's output. Requests pass the "
                    "NexaOps edge rule set (403 `request_blocked`). Internationalised host names may be sent in "
                    "any Unicode form; they are normalised (NFKC, lower case) and the reply shows the name that "
                    "was probed."),
       body={"schema": PROBE_SCHEMA, "content_types": ("application/json",)},
       responses={"200": {"description": "Probe output"}, "403": {"description": "Blocked by the edge rule set"},
                  "422": {"description": "The body does not match the schema"}})
def tls_probe():
    body = g.api_body or {}
    raw = body.get("host") or ""
    if not isinstance(raw, str) or not raw.strip():
        return error(400, "invalid_request", "host is required.")
    blocked = edge_rules(raw)
    if blocked:
        rule_id, reason = blocked
        record("api.network.tls_probe.blocked", raw[:200], rule_id)
        return error(403, "request_blocked", "Request blocked by the edge rule set.", [f"rule {rule_id}: {reason}"])
    host = normalise_host(raw)
    result = call_worker("apitls", "tls.probe", {"host": host, "port": body.get("port", 443)}, user=g.user)
    record("api.network.tls_probe", host[:200], f"port={body.get('port', 443)}")
    return jsonify(result)
