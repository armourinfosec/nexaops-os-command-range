"""Automation API: who am I, sites and the server inventory (read-only)."""
from __future__ import annotations

from flask import g, jsonify, request

from ...db import query
from . import query_param, route


@route("/v2/me", ["GET"], summary="The user this API key belongs to", tags=["Account"])
def me():
    user = g.user
    return jsonify({"username": user["username"], "full_name": user["full_name"], "role": user["role"],
                    "email": user["email"]})


@route("/v2/sites", ["GET"], summary="List sites", tags=["Inventory"])
def sites():
    rows = query("SELECT code, name, city, country FROM sites ORDER BY id")
    return jsonify({"items": [dict(r) for r in rows]})


@route("/v2/hosts", ["GET"], summary="List hosts", tags=["Inventory"],
       parameters=[query_param("site", "Site code, for example FRA1"),
                   query_param("status", "up, degraded, down or maintenance")])
def hosts():
    sql = ("SELECT h.hostname, h.fqdn, h.ip_address, h.os, h.role, h.status, s.code AS site "
           "FROM hosts h JOIN sites s ON s.id = h.site_id WHERE 1=1")
    args = []
    for column, value in (("s.code", request.args.get("site")), ("h.status", request.args.get("status"))):
        if value:
            sql += f" AND UPPER({column}) = UPPER(?)"
            args.append(value)
    rows = query(sql + " ORDER BY h.hostname", args)
    return jsonify({"items": [dict(r) for r in rows], "count": len(rows)})
