"""HTTP interface of a NexaOps worker agent (port 8700, lab network only).

    POST /v1/ops/<operation>     X-NexaOps-Agent-Key    business operations (web, scheduler)
    GET  /v1/control/status      X-Lab-Control-Token    lab state for the training dashboard
    POST /v1/control/reset       X-Lab-Control-Token
    POST /v1/control/mode        X-Lab-Control-Token    {"mode": "vulnerable" | "secure"}
    GET  /v1/control/info        X-Lab-Control-Token    isolation self-report
    GET  /healthz
"""
from __future__ import annotations

import hmac
import logging
import os

from flask import Flask, jsonify, request

from . import sysinfo
from .core import Agent
from .errors import UserError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("nexaops.agent")


def _token_ok(header: str, env_name: str) -> bool:
    expected = os.environ.get(env_name, "")
    supplied = request.headers.get(header, "")
    return bool(expected) and hmac.compare_digest(expected.encode(), supplied.encode())


def create_app(agent: Agent) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024  # 4 MB file + base64 overhead
    app.config["JSON_SORT_KEYS"] = False

    def fail(status: int, message: str):
        return jsonify({"ok": False, "error": message}), status

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True, "agent": agent.name})

    @app.post("/v1/ops/<operation>")
    def run_operation(operation: str):
        if not _token_ok("X-NexaOps-Agent-Key", "AGENT_API_KEY"):
            return fail(401, "Unauthorized.")
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return fail(400, "The request could not be processed.")
        try:
            result = agent.run_op(operation, body.get("params"), body.get("context"))
        except KeyError:
            return fail(404, "Unknown operation.")
        except UserError as exc:
            return fail(400, exc.message)
        except Exception:
            log.exception("operation %s failed", operation)
            return fail(500, "The service could not complete the request.")
        return jsonify({"ok": True, "result": result})

    def control_guard():
        if not _token_ok("X-Lab-Control-Token", "LAB_CONTROL_TOKEN"):
            return fail(401, "Unauthorized.")
        return None

    @app.get("/v1/control/status")
    def control_status():
        return control_guard() or jsonify(agent.status())

    @app.post("/v1/control/reset")
    def control_reset():
        return control_guard() or jsonify(agent.reset())

    @app.post("/v1/control/mode")
    def control_mode():
        denied = control_guard()
        if denied:
            return denied
        body = request.get_json(silent=True) or {}
        try:
            return jsonify(agent.set_mode(str(body.get("mode", ""))))
        except UserError as exc:
            return fail(400, exc.message)

    @app.get("/v1/control/info")
    def control_info():
        return control_guard() or jsonify(sysinfo.collect(agent))

    @app.errorhandler(413)
    def too_large(_):
        return fail(413, "The file is larger than the 4 MB limit.")

    return app


def _from_env() -> Flask:
    module = os.environ.get("LAB_MODULE")
    if not module:
        raise SystemExit("LAB_MODULE is not set")
    return create_app(Agent(module))


app = _from_env() if os.environ.get("LAB_MODULE") else None
