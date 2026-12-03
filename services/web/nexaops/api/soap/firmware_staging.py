"""Monitoring-agent SOAP service: FirmwareStaging (worker: fw-agent-01).

The integration lists the firmware images staged for the next maintenance window and returns their SHA-256
checksum files. The WSDL has two ports at the same address: FirmwareStagingPort (ListImages, GetFirmwareChecksum)
for monitoring and FirmwareAdminPort (StageFirmware) for change management. Staging needs a firmware change ticket
from the Automation API (POST /api/v2/maintenance/firmware-tickets).
"""
from __future__ import annotations

import re

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

MAX_IMAGE_B64 = 1400 * 1024
IMAGE_FIELDS = ("fileName", "size", "sha256", "stagedAt", "stagedBy")
TICKET_HELP = ("StageFirmware needs a firmware change ticket (Automation API: "
               "POST /api/v2/maintenance/firmware-tickets).")

service = Service(
    name="FirmwareStaging",
    namespace="urn:nexaops:agent:firmware:v1",
    title="NexaOps Firmware Staging service (SOAP 1.1)",
    description=("Lists the appliance firmware images staged on the firmware agent for the next maintenance "
                 "window and returns the SHA-256 checksum file of each, so that the image can be verified on the "
                 "appliance before it is flashed."),
)


@service.operation("ListImages")
def list_images(call: Call) -> dict:
    result = call_worker("soapfw", "firmware.list", {}, user=call.user)
    record("soap.firmware.list", "", f"{len(result.get('images', []))} images")
    return {"images": [{name: image.get(name, "") for name in IMAGE_FIELDS}
                       for image in result.get("images", [])]}


@service.operation("GetFirmwareChecksum")
def get_firmware_checksum(call: Call) -> dict:
    name = required(call, "fileName")
    result = call_worker("soapfw", "firmware.checksum", {"fileName": name[:400]}, user=call.user)
    record("soap.firmware.checksum", name[:120])
    return {"fileName": result.get("fileName", name), "checksum": result.get("checksum", "")}


@service.operation("StageFirmware")
def stage_firmware(call: Call) -> dict:
    ticket = call.text("ticket").strip()
    if not ticket:
        raise SoapFault("Client", TICKET_HELP)
    name = required(call, "fileName")
    image = re.sub(r"\s+", "", call.text("image"))
    if not image:
        raise SoapFault("Client", "image is required (the firmware image, xsd:base64Binary).")
    if len(image) > MAX_IMAGE_B64:
        raise SoapFault("Client", "Firmware images up to 1 MB are accepted.")
    result = call_worker("soapfw", "firmware.stage",
                         {"ticket": ticket[:64], "fileName": name[:400], "image_b64": image}, user=call.user)
    record("soap.firmware.stage", name[:120], f"size={result.get('size', 0)}")
    return {"status": result.get("status", ""), "fileName": result.get("fileName", name),
            "size": result.get("size", 0)}
