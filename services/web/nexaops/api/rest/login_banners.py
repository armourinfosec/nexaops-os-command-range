"""Automation API: login banners (worker: banner-api-01).

``GET /v2/fleet/hosts/{host}/banner`` previews the login banner a managed server shows before its login prompt.
The preview links to the site's banner template (``Link: </api/v2/fleet/banners/{site}>; rel="template"``), which
the administrators' banner editor reads and writes; those template routes are for the editor and are not part of
the API reference. Only administrators may change a template.
"""
from __future__ import annotations

from flask import g, jsonify

from ...auth import ROLE_RANK
from ...db import query
from ..common import AgentError, call_worker, record
from . import ApiError, error, path_param, route

ADMIN_ONLY = "Login banner templates are edited by administrators."


def _host(name: str):
    return query("SELECT h.hostname, h.fqdn, s.code AS site FROM hosts h JOIN sites s ON s.id = h.site_id "
                 "WHERE lower(h.hostname) = lower(?) OR lower(h.fqdn) = lower(?)", (name, name), one=True)


def _site_or_404(call):
    try:
        return call()
    except AgentError as exc:
        if exc.kind == "rejected" and exc.message == "Unknown site.":
            return error(404, "not_found", "Unknown site.")
        raise


@route("/v2/fleet/hosts/<host>/banner", ["GET"], summary="Preview a host's login banner", tags=["Fleet"],
       description=("The banner a managed server shows before its login prompt, rendered from its site's banner "
                    "template the way the server renders it. The `Link` header names the template."),
       parameters=[path_param("host", "Host name or FQDN", "app-01")],
       responses={"200": {"description": "The rendered banner"}, "404": {"description": "Unknown host"}})
def preview_login_banner(host: str):
    row = _host(host.strip())
    if row is None:
        raise ApiError(404, "not_found", "Unknown host.")
    result = call_worker("apibanner", "banners.render",
                         {"site": row["site"], "host": row["hostname"], "fqdn": row["fqdn"]}, user=g.user)
    record("api.fleet.banner.preview", row["hostname"])
    lines = result.get("lines") or []
    response = jsonify({"host": row["hostname"], "site": row["site"], "banner": "\n".join(lines), "lines": lines,
                        "renderedAt": result.get("renderedAt")})
    response.headers["Link"] = f'</api/v2/fleet/banners/{row["site"]}>; rel="template"'
    return response


# The banner editor's routes: not in the API reference (documented=False).
@route("/v2/fleet/banners/<site>", ["GET"], summary="Get a site's banner template", tags=["Fleet"],
       documented=False)
def get_banner_template(site: str):
    return _site_or_404(lambda: jsonify(call_worker("apibanner", "banners.get", {"site": site}, user=g.user)))


@route("/v2/fleet/banners/<site>", ["PUT"], summary="Change a site's banner template", tags=["Fleet"],
       body={"content_types": ("application/json",)}, documented=False)
def put_banner_template(site: str):
    if ROLE_RANK.get(g.user["role"], 0) < ROLE_RANK["Administrator"]:
        raise ApiError(403, "forbidden", ADMIN_ONLY)
    template = (g.api_body or {}).get("template")
    if not isinstance(template, str):
        raise ApiError(422, "validation_failed", "The request body is not valid.", ["body.template is required"])

    def update():
        result = call_worker("apibanner", "banners.update", {"site": site, "template": template}, user=g.user)
        record("api.fleet.banner.update", result.get("site", site), template[:200])
        return jsonify(result)

    return _site_or_404(update)
