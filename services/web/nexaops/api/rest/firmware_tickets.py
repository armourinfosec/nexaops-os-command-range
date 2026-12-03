"""Automation API: firmware change tickets (worker: fw-agent-01).

Staging an appliance firmware image on the firmware agent needs a change ticket. Change management issues them
through the Automation API; the ticket is then sent with the staging request of the legacy FirmwareStaging SOAP
integration.
"""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import route

TICKET_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {"reason": {"type": "string", "maxLength": 200,
                              "description": "Why firmware is staged, for example the change number"}},
    "example": {"reason": "CHG-5120 core switch firmware 7.4.2"},
}


@route("/v2/maintenance/firmware-tickets", ["POST"], summary="Issue a firmware change ticket", tags=["Maintenance"],
       description=("Issues a change ticket for firmware staging on the firmware agent (`fw-agent-01`). A ticket "
                    "is valid for 30 minutes and may be used for several images. Staged images and their "
                    "checksums are listed by the FirmwareStaging service (SOAP), WSDL at "
                    "/soap/FirmwareStaging?wsdl."),
       body={"schema": TICKET_SCHEMA, "content_types": ("application/json",), "required": False},
       responses={"201": {"description": "The ticket and when it expires"},
                  "422": {"description": "The body does not match the schema"}})
def issue_firmware_ticket():
    reason = (g.api_body or {}).get("reason", "") if isinstance(g.api_body, dict) else ""
    result = call_worker("soapfw", "tickets.issue", {"reason": reason}, user=g.user)
    record("api.maintenance.firmware_ticket", result.get("ticket", ""), reason[:120])
    response = jsonify(result)
    response.status_code = 201
    return response
