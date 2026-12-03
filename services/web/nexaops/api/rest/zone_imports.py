"""Automation API: DNS zones and zone imports (worker: zone-api-01).

A zone import needs an import ticket for the zone (``X-Zone-Ticket``). Tickets come from the legacy monitoring
integration's ZoneTickets SOAP service, which the DNS team kept when the import moved to the Automation API.
"""
from __future__ import annotations

import base64

from flask import g, jsonify, request

from ..common import call_worker, record
from . import error, path_param, route

MAX_ZONE_FILE = 256 * 1024
TICKET_HELP = "Zone imports need an X-Zone-Ticket from the legacy ZoneTickets service (/soap/ZoneTickets)."
ZONE_PARAM = path_param("zone", "Zone name", "fra1.nexaops.internal")


@route("/v2/dns/zones", ["GET"], summary="List DNS zones", tags=["DNS"],
       description="The zones NexaOps serves, with their SOA serial and the time of the last valid import.",
       responses={"200": {"description": "Zones"}})
def dns_zones():
    return jsonify(call_worker("apizone", "zones.list", {}, user=g.user))


@route("/v2/dns/zones/<zone>/imports", ["POST"], summary="Import a zone file", tags=["DNS"],
       description=("Uploads a zone file in BIND format (multipart/form-data, field `zonefile`, up to 256 KB) and "
                    "checks it before it is loaded: an SOA record, `$ORIGIN` matching the zone and only the record "
                    "types NexaOps manages. The answer says whether the file is valid. Every import needs an import "
                    "ticket for the zone in the `X-Zone-Ticket` header."),
       parameters=[ZONE_PARAM, {"name": "X-Zone-Ticket", "in": "header", "required": True,
                                "description": "Import ticket for the zone.", "schema": {"type": "string"}}],
       body={"content_types": ("multipart/form-data",)},
       responses={"200": {"description": "Zone file checked"}, "400": {"description": "Invalid request"},
                  "413": {"description": "File larger than 256 KB"},
                  "428": {"description": "Import ticket missing or not valid"}})
def zone_import(zone: str):
    ticket = request.headers.get("X-Zone-Ticket", "").strip()
    if not ticket:
        return error(428, "ticket_required", TICKET_HELP)
    upload = request.files.get("zonefile")
    if upload is None or not upload.filename:
        return error(400, "missing_file", "Send the zone file as the multipart field `zonefile`.")
    data = upload.read(MAX_ZONE_FILE + 1)
    if len(data) > MAX_ZONE_FILE:
        return error(413, "payload_too_large", "Zone files up to 256 KB are accepted.")
    result = call_worker("apizone", "zones.import",
                         {"zone": zone, "ticket": ticket[:64], "fileName": upload.filename,
                          "content_b64": base64.b64encode(data).decode("ascii")}, user=g.user)
    if result.get("ticketValid") is False:
        return error(428, "ticket_required", f"The X-Zone-Ticket is not valid for {zone[:64]} (tickets are issued "
                     f"for one zone and expire after 15 minutes). {TICKET_HELP}")
    record("api.dns.zone.import", zone[:120], f"file={upload.filename[:120]} valid={result.get('valid')}")
    return jsonify({key: value for key, value in result.items() if key != "ticketValid"})


@route("/v2/dns/zones/<zone>/tsig/verify", ["POST"], summary="Check a TSIG key", tags=["DNS"],
       description=("Checks a TSIG key (12 hexadecimal characters) against the zone service's transfer key "
                    "(`conf/tsig.key` on the service), for secondaries being set up. The key is never returned."),
       parameters=[ZONE_PARAM],
       body={"schema": {"type": "object", "required": ["key"], "additionalProperties": False,
                        "properties": {"key": {"type": "string", "maxLength": 64}}}},
       responses={"200": {"description": "Whether the key matches"}})
def zone_tsig_verify(zone: str):
    body = g.api_body if isinstance(g.api_body, dict) else {}
    key = body.get("key") if isinstance(body.get("key"), str) else ""
    result = call_worker("apizone", "tsig.verify", {"zone": zone, "key": key[:64]}, user=g.user)
    record("api.dns.tsig.verify", zone[:120], f"valid={result.get('valid')}")
    return jsonify(result)
