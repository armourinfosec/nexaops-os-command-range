"""Automation API metrics relay (metrics-api-01, Alpine, /bin/sh = BusyBox ash).

CI pipelines and scripts push custom metrics through the Automation API: v2 ``POST /api/v2/metrics`` (JSON, checked
against its schema) and the retired v1 ``POST /api/v1/metrics`` (the Prometheus text format, still accepted for old
exporters). NexaOps hands the samples to this relay, which spools them for the upstream Pushgateway and answers
nothing but "accepted": the push is fire-and-forget. The relay authenticates to the upstream with a token kept in
``conf/relay.token``; ``POST /api/v2/metrics/relay-token/verify`` checks a token before a new relay is configured.
"""
from __future__ import annotations

import re
import secrets as random_source
import time

from ..core import str_param
from ..errors import UserError

LAB_ID = "rest-metrics-v1-timing-token"

OPERATIONS = {
    "metrics.push": ("vulnerable_push", "secure_push"),
    "relay.info": ("relay_info", "relay_info"),
    "relay.verify": ("verify_token", "verify_token"),
}

MAX_SAMPLES = 50
NAME_RE = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]{0,99}")
LABEL_KEY_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{0,31}")
LABEL_VALUE_RE = re.compile(r"[A-Za-z0-9_.:/@+-]{0,64}")
TOKEN_RE = re.compile(r"[0-9a-f]{8}")
SAMPLES_MESSAGE = "samples must be a list of 1 to 50 samples."
NAME_MESSAGE = "Metric names use letters, digits, _ and : and do not start with a digit."
VALUE_MESSAGE = "A sample value must be a number."
LABEL_KEY_MESSAGE = "Label names use letters, digits and _ and do not start with a digit."
LABEL_VALUE_MESSAGE = "Label values are up to 64 letters, digits and . _ : / @ + -"
TOKEN_MESSAGE = "token must be 8 hexadecimal characters."
SPOOL = "spool/metrics.prom"
TOKEN_FILE = "conf/relay.token"


def _samples(params) -> list[tuple[str, dict[str, str], str]]:
    samples = params.get("samples")
    if not isinstance(samples, list) or not 1 <= len(samples) <= MAX_SAMPLES:
        raise UserError(SAMPLES_MESSAGE)
    out = []
    for sample in samples:
        if not isinstance(sample, dict):
            raise UserError(SAMPLES_MESSAGE)
        name = str_param(sample, "name").strip()
        if not NAME_RE.fullmatch(name):
            raise UserError(NAME_MESSAGE)
        value = str_param(sample, "value").strip()
        try:
            float(value)
        except ValueError:
            raise UserError(VALUE_MESSAGE) from None
        labels = sample.get("labels") or {}
        if not isinstance(labels, dict) or len(labels) > 16:
            raise UserError(LABEL_KEY_MESSAGE)
        clean = {}
        for key, label in labels.items():
            if not LABEL_KEY_RE.fullmatch(str(key)) or not isinstance(label, (str, int, float)):
                raise UserError(LABEL_KEY_MESSAGE)
            clean[str(key)] = str(label)
        out.append((name, clean, value))
    return out


def _line(name, labels, value, stamp) -> str:
    text = ",".join(f'{key}="{label}"' for key, label in labels.items())
    return f"{name}{{{text}}} {value} {stamp}"


def vulnerable_push(params, ctx):
    samples = _samples(params)
    stamp = int(time.time() * 1000)
    for name, labels, value in samples:
        line = _line(name, labels, value, stamp).replace('"', '\\"')
        # SINK: the exposition line, with label values as the exporter sent them, is appended through BusyBox ash.
        # Escaping the double quotes keeps the line in one argument, but $( ) and backticks still expand inside
        # double quotes. Nothing is returned: the push is fire-and-forget, only its duration shows.
        ctx.shell(f'echo "{line}" >> {SPOOL}', timeout=10)
    return {"accepted": len(samples), "relay": ctx.agent_name}


def secure_push(params, ctx):
    samples = _samples(params)
    stamp = int(time.time() * 1000)
    for _name, labels, _value in samples:
        if not all(LABEL_VALUE_RE.fullmatch(label) for label in labels.values()):
            raise UserError(LABEL_VALUE_MESSAGE)
    # Written by the relay itself: no shell ever sees a sample.
    with ctx.path(SPOOL).open("a", encoding="utf-8") as spool:
        for name, labels, value in samples:
            spool.write(_line(name, labels, value, stamp) + "\n")
    return {"accepted": len(samples), "relay": ctx.agent_name}


def relay_info(params, ctx):
    try:
        spooled = sum(1 for line in ctx.path(SPOOL).read_text("utf-8").splitlines() if line and line[0] != "#")
    except OSError:
        spooled = 0
    return {"relay": ctx.agent_name, "upstream": "pushgateway-01.nexaops.internal:9091", "spool": SPOOL,
            "spooled_samples": spooled, "flush_interval_s": 60,
            "token": {"configured": True, "source": TOKEN_FILE, "format": "8 lowercase hexadecimal characters"}}


def verify_token(params, ctx):
    token = str_param(params, "token").strip().lower()
    if not TOKEN_RE.fullmatch(token):
        raise UserError(TOKEN_MESSAGE)
    expected = ctx.path(TOKEN_FILE).read_text("utf-8").strip()
    return {"valid": random_source.compare_digest(token, expected), "relay": ctx.agent_name}


def seed(ws):
    (ws / "conf").mkdir(parents=True, exist_ok=True)
    (ws / "spool").mkdir(parents=True, exist_ok=True)
    token = random_source.token_hex(4)
    (ws / TOKEN_FILE).write_text(token + "\n", "utf-8")
    (ws / "conf" / "relay.conf").write_text(
        "# NexaOps metrics relay\nupstream=pushgateway-01.nexaops.internal:9091\nspool=spool/metrics.prom\n"
        "flush_interval=60\ntoken_file=conf/relay.token\n", "utf-8")
    (ws / SPOOL).write_text(
        "# spooled for pushgateway-01\n"
        'nxo_ci_pipeline_duration_seconds{pipeline="deploy-web",site="fra1"} 412 1764489600000\n'
        'nxo_backup_last_success_timestamp{set="operations"} 1764475200 1764489600000\n', "utf-8")
    return {"relay_token": token}


def evaluate(record, ev):
    # The token is never returned by any operation: verifying it proves it was read from response times.
    result = record.get("result") or {}
    if record["operation"] == "relay.verify" and record["status"] == "ok" and result.get("valid") is True:
        return (f"the relay token of {ev.agent.name}, never returned by NexaOps, was read one character at a time "
                "from the response times of retired v1 metric pushes and verified")
    return None
