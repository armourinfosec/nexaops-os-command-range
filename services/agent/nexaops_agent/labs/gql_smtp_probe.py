"""Mail relay checks for the ops console (smtp-gql-01, Debian, /bin/sh = dash, OpenBSD netcat).

Before a site's outbound mail is moved to another relay, engineers ask the mail gateway whether the relay's SMTP
port answers: the ops console GraphQL ``probeSmtp(host)`` runs a TCP connect test on this gateway and answers
``open`` true or false, nothing else. The gateway authenticates to the upstream relay with a credential kept in
``conf/smtp-relay.pass``; ``verifyRelayCredential(secret)`` checks a credential before it is rolled out to the
other gateways. NexaOps never shows the credential.
"""
from __future__ import annotations

import secrets as random_source
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "graphql-smtp-probe-alias-oracle"

OPERATIONS = {
    "smtp.probe": ("vulnerable_probe", "secure_probe"),
    "smtp.relay": ("relay_info", "relay_info"),
    "smtp.verify": ("verify_credential", "verify_credential"),
}

SMTP_PORT = 25
MAX_HOST = 64
HOST_MESSAGE = "host must be a host name or IP address."
LONG_MESSAGE = f"host must be at most {MAX_HOST} characters."
SECRET_MESSAGE = "secret must be 8 hexadecimal characters."
CREDENTIAL_FILE = "conf/smtp-relay.pass"
RELAYS = ("smtp-relay-01.nexaops.internal", "smtp-relay-02.nexaops.internal", "mx-fra1.nexaops.internal")


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _answer(host, res) -> dict:
    return {"host": host, "port": SMTP_PORT, "open": res.returncode == 0 and not res.timed_out,
            "checked_at": _stamp(), "gateway": None}


def vulnerable_probe(params, ctx):
    host = str_param(params, "host").strip()
    if not host:
        raise UserError(HOST_MESSAGE)
    if len(host) > MAX_HOST:
        raise UserError(LONG_MESSAGE)
    # SINK: the host is pasted into a command line for /bin/sh (dash). Output and errors are discarded; only the
    # exit status comes back (open or not), so whatever else runs is invisible - except through that one bit.
    res = ctx.shell(f"nc -z -w 1 {host} {SMTP_PORT} >/dev/null 2>&1", timeout=10)
    answer = _answer(host, res)
    answer["gateway"] = ctx.agent_name
    return answer


def secure_probe(params, ctx):
    host = require_host(str_param(params, "host"), HOST_MESSAGE)
    res = ctx.run(["nc", "-z", "-w", "1", "--", host, str(SMTP_PORT)], timeout=10)
    answer = _answer(host, res)
    answer["gateway"] = ctx.agent_name
    return answer


def relay_info(params, ctx):
    return {"gateway": ctx.agent_name, "port": SMTP_PORT, "relays": list(RELAYS),
            "credential": {"source": CREDENTIAL_FILE, "format": "8 lowercase hexadecimal characters"}}


def verify_credential(params, ctx):
    secret = str_param(params, "secret").strip().lower()
    if len(secret) != 8 or any(c not in "0123456789abcdef" for c in secret):
        raise UserError(SECRET_MESSAGE)
    expected = ctx.path(CREDENTIAL_FILE).read_text("utf-8").strip()
    return {"valid": random_source.compare_digest(secret, expected), "gateway": ctx.agent_name}


def seed(ws):
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    secret = random_source.token_hex(4)
    (conf / "smtp-relay.pass").write_text(secret + "\n", "utf-8")
    (conf / "relays.conf").write_text(
        "# NexaOps mail gateway: upstream relays, tried in order\n"
        + "".join(f"relay {name}:{SMTP_PORT}\n" for name in RELAYS)
        + f"auth_user=svc-mailgw\nauth_secret_file={CREDENTIAL_FILE}\n", "utf-8")
    return {"relay_credential": secret}


def evaluate(record, ev):
    # The credential is never returned by any operation: verifying it proves it was read one bit at a time.
    result = record.get("result") or {}
    if record["operation"] == "smtp.verify" and record["status"] == "ok" and result.get("valid") is True:
        return (f"the SMTP relay credential of {ev.agent.name}, never shown by NexaOps, was read one bit per alias "
                "from probeSmtp answers and verified")
    return None
