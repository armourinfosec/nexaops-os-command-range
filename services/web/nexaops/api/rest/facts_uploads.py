"""Automation API: host facts uploads (worker: facts-gql-01).

Provisioning scripts describe a new host in a facts file (text/plain, ``key=value`` lines) and upload it here; the
ops console imports the upload into the fleet inventory with the GraphQL mutation ``importFacts(uploadId)``.
"""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import error, route

MAX_FACTS_FILE = 4 * 1024


@route("/v2/facts/uploads", ["POST"], summary="Upload a host facts file", tags=["Inventory"],
       description=("Stores a host facts file on the facts gateway (`facts-gql-01`): text/plain, one `key=value` "
                    "line per fact (keys in lower case, for example `hostname`, `role`, `site`, `os`), "
                    "`hostname` required, 4 KB at most. Import the upload into the fleet inventory with the ops "
                    "console GraphQL (POST /graphql): `mutation { importFacts(uploadId: \"FU-…\") { hostname "
                    "reachable } }`."),
       body={"content_types": ("text/plain",)},
       responses={"201": {"description": "The upload id, the host name and the keys read"},
                  "400": {"description": "The facts file is not valid"},
                  "413": {"description": "Larger than 4 KB"}})
def upload_host_facts():
    raw = g.api_body if isinstance(g.api_body, (bytes, bytearray)) else b""
    if len(raw) > MAX_FACTS_FILE:
        return error(413, "payload_too_large", "Facts files up to 4 KB are accepted.")
    result = call_worker("gqlfacts", "facts.upload", {"content": raw.decode("utf-8", "replace")}, user=g.user)
    record("api.facts.upload", result.get("uploadId", ""), f"keys={len(result.get('keys', []))}")
    response = jsonify({**result, "import": "POST /graphql: mutation importFacts(uploadId)"})
    response.status_code = 201
    return response
