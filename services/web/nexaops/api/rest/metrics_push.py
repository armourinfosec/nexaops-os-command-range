"""Automation API: custom metrics pushed through the metrics relay (worker: metrics-api-01).

v2 takes JSON samples checked against the schema below. The v1 endpoint of the same feature was retired on
2025-06-30 but still answers for old exporters that send the Prometheus text exposition format; it is documented
only in the v1 reference (/api/v1/openapi.json). A push is fire-and-forget: both versions answer
``202 {"accepted": n}`` with the number of samples handed to the relay, whatever the relay does with them.
"""
from __future__ import annotations

import re

from flask import g, jsonify

from ..common import AgentError, call_worker, record
from . import ApiError, route

NAME_PATTERN = r"^[a-zA-Z_:][a-zA-Z0-9_:]{0,99}$"
LABEL_KEY = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{0,31}")
LABEL_VALUE = re.compile(r"[A-Za-z0-9_.:/@+-]{0,64}")
MAX_SAMPLES = 50

SAMPLE_SCHEMA = {
    "type": "object",
    "required": ["name", "value"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "pattern": NAME_PATTERN, "description": "Metric name"},
        "labels": {"type": "object", "description": "Label names (letters, digits, _) and values (up to 64 of "
                                                    "letters, digits and . _ : / @ + -)"},
        "value": {"type": "number"},
    },
}
PUSH_SCHEMA = {
    "type": "object",
    "required": ["samples"],
    "additionalProperties": False,
    "properties": {"samples": {"type": "array", "items": SAMPLE_SCHEMA, "description": "1 to 50 samples"}},
    "example": {"samples": [{"name": "nxo_ci_pipeline_duration_seconds",
                             "labels": {"pipeline": "deploy-web", "site": "fra1"}, "value": 412}]},
}

# v1: one sample per line, `name{label="value",…} value [timestamp]`; lines starting with # are comments.
EXPOSITION_LINE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)(?:\s+\d+)?\s*$")
EXPOSITION_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"')


def _relay(samples: list[dict]) -> None:
    """Hand the samples to the relay. Fire-and-forget: the caller is told how many were accepted, not what the relay
    did with them (an unreachable relay is still an error)."""
    try:
        call_worker("apimetrics", "metrics.push", {"samples": samples}, user=g.user)
    except AgentError as exc:
        if exc.kind == "unavailable":
            raise


def _accepted(count: int, legacy: bool = False):
    response = jsonify({"accepted": count})
    response.status_code = 202
    if legacy:
        response.headers["Deprecation"] = "true"
        response.headers["Sunset"] = "Mon, 30 Jun 2025 00:00:00 GMT"
        response.headers["Link"] = '</api/openapi.json>; rel="successor-version"'
    return response


@route("/v2/metrics", ["POST"], summary="Push custom metrics", tags=["Metrics"],
       description=("Pushes custom metric samples (for example from a CI pipeline) to the metrics relay, which "
                    "forwards them to the Pushgateway. Fire-and-forget: the answer is `202` with the number of "
                    "samples accepted."),
       body={"schema": PUSH_SCHEMA, "content_types": ("application/json",)},
       responses={"202": {"description": "Samples accepted"}, "422": {"description": "Invalid samples"}})
def push_metrics():
    samples = (g.api_body or {}).get("samples")
    if not isinstance(samples, list) or not 1 <= len(samples) <= MAX_SAMPLES:
        raise ApiError(422, "validation_failed", "The request body is not valid.", ["body.samples: 1 to 50 samples"])
    for index, sample in enumerate(samples):
        for key, value in (sample.get("labels") or {}).items():
            if not LABEL_KEY.fullmatch(str(key)) or not isinstance(value, str) or not LABEL_VALUE.fullmatch(value):
                raise ApiError(422, "validation_failed", "The request body is not valid.",
                               [f"body.samples[{index}].labels.{key} is not a valid label"])
    _relay([{"name": s["name"], "labels": s.get("labels") or {}, "value": s["value"]} for s in samples])
    record("api.metrics.push", "", f"samples={len(samples)}")
    return _accepted(len(samples))


@route("/v1/metrics", ["POST"], spec="v1", deprecated=True, summary="Push metrics (text format)", tags=["Metrics"],
       description=("Accepts samples in the Prometheus text exposition format, one per line: "
                    "`name{label=\"value\",…} value [timestamp]`. Answers `202` with the number of samples "
                    "accepted."),
       body={"content_types": ("text/plain",)},
       responses={"202": {"description": "Samples accepted"}})
def legacy_push_metrics():
    raw = g.api_body if isinstance(g.api_body, (bytes, bytearray)) else b""
    samples = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = EXPOSITION_LINE.match(line)
        if not match:
            continue
        name, labels, value = match.groups()
        try:
            float(value)
        except ValueError:
            continue
        samples.append({"name": name, "labels": dict(EXPOSITION_LABEL.findall(labels or "")), "value": value})
    samples = samples[:MAX_SAMPLES]
    if samples:
        _relay(samples)
    record("api.v1.metrics.push", "", f"samples={len(samples)}")
    return _accepted(len(samples), legacy=True)


@route("/v2/metrics/relay", ["GET"], summary="Show the metrics relay", tags=["Metrics"],
       description="The relay that forwards pushed samples: its upstream, spool and how it authenticates.",
       responses={"200": {"description": "Relay configuration"}})
def metrics_relay():
    return jsonify(call_worker("apimetrics", "relay.info", {}, user=g.user))


@route("/v2/metrics/relay-token/verify", ["POST"], summary="Check a relay token", tags=["Metrics"],
       description="Checks a relay token before it is configured on a new relay. Answers `valid` true or false.",
       body={"schema": {"type": "object", "required": ["token"], "additionalProperties": False,
                        "properties": {"token": {"type": "string", "description": "8 hexadecimal characters"}}},
             "content_types": ("application/json",)},
       responses={"200": {"description": "Whether the token is the relay's"}, "400": {"description": "Not a token"}})
def verify_relay_token():
    token = (g.api_body or {}).get("token", "")
    result = call_worker("apimetrics", "relay.verify", {"token": token}, user=g.user)
    record("api.metrics.relay_token.verify", "", f"valid={result.get('valid')}")
    return jsonify({"valid": bool(result.get("valid")), "relay": result.get("relay", "")})
