"""Service-to-service endpoints, reachable only on the internal network."""
from __future__ import annotations

import hmac

from flask import Blueprint, current_app, jsonify, request

from .. import fixtures

bp = Blueprint("internal", __name__, url_prefix="/internal")


def _authorised() -> bool:
    sent = request.headers.get("X-Lab-Control-Token", "")
    expected = current_app.config["LAB_CONTROL_TOKEN"]
    return bool(expected) and hmac.compare_digest(sent, expected)


@bp.get("/healthz")
def healthz():
    return jsonify({"ok": True, "service": "nexaops-web"})


@bp.post("/fixtures/restore")
def restore():
    if not _authorised():
        return jsonify({"ok": False, "error": "unauthorised"}), 401
    body = request.get_json(silent=True) or {}
    datasets = body.get("datasets") or []
    if not isinstance(datasets, list) or not all(isinstance(d, str) for d in datasets):
        return jsonify({"ok": False, "error": "datasets must be a list of names"}), 400
    try:
        restored = fixtures.restore(current_app.config["DATABASE_PATH"], current_app.config["LIBRARY_DIR"],
                                    datasets, current_app.config["LAB_ACCOUNT_PASSWORD"])
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc), "available": sorted(fixtures.DATASETS)}), 400
    return jsonify({"ok": True, "restored": restored})
