"""Developers: how to reach the Automation API, the legacy SOAP services and the ops console GraphQL."""
from __future__ import annotations

from flask import Blueprint, g, render_template, request

from ..apikeys import api_key_for
from ..auth import login_required

bp = Blueprint("developers", __name__, url_prefix="/developers")


@bp.get("")
@login_required
def index():
    try:
        from ..api.soap import SERVICES
    except ModuleNotFoundError:  # host preview without defusedxml: the SOAP services are not registered there
        SERVICES = {}

    base = request.host_url.rstrip("/")
    services = sorted(SERVICES.values(), key=lambda s: s.name)
    return render_template("developers.html", base=base, api_key=api_key_for(g.user["username"]),
                           soap_services=services)
