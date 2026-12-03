"""Lab 51 soap-firmware-stage-filename-chain, end to end through the NexaOps port (the gateway).

Resets the lab in vulnerable mode, checks the documented operations, the WSDL's second port and the ticket
workflow (REST ticket, then a normal StageFirmware), then runs the walkthrough's solution script
(labs/soap-firmware-stage-filename-chain/solve.py): the ticket, a probe name, conf/ listed into a checksum file and
the signing key copied into another, read back with GetFirmwareChecksum, which solves the lab. Replays the script
against the secure build (it must fail there and the lab stays unsolved) and leaves the lab reset in vulnerable
mode.
"""
from __future__ import annotations

import base64
import hashlib
import re

from conftest import run_solution, secure_then_restore

LAB = "soap-firmware-stage-filename-chain"
NS = "urn:nexaops:agent:firmware:v1"
IMAGE = b"NXFW\x01e2e 1.0\n" + bytes(64)
TICKET_FAULT = ("StageFirmware needs a firmware change ticket (Automation API: "
                "POST /api/v2/maintenance/firmware-tickets).")


def test_lab51_soap_firmware_stage_filename_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    def soap(operation, body):
        return api.soap("FirmwareStaging", NS, f"<t:{operation}>{body}</t:{operation}>", action=f"{NS}/{operation}")

    def stage(ticket, name):
        return soap("StageFirmware", f"<ticket>{ticket}</ticket><fileName>{name}</fileName>"
                                     f"<image>{base64.b64encode(IMAGE).decode()}</image>")

    def checksum(name):
        return soap("GetFirmwareChecksum", f"<fileName>{name}</fileName>")

    wsdl = api.get("/soap/FirmwareStaging?wsdl", auth=False)
    assert wsdl.status_code == 200 and '<wsdl:port name="FirmwareAdminPort"' in wsdl.text
    listed = soap("ListImages", "")
    assert re.findall(r"<fileName>([^<]+)</fileName>", listed.text) == ["edge-gw-2026.11.bin", "ups-ctrl-4.2.1.img"]
    assert re.search(r"<checksum>[0-9a-f]{64}  edge-gw-2026.11.bin\n</checksum>", checksum("edge-gw-2026.11.bin").text)
    no_ticket = stage("", "a.bin")
    assert no_ticket.status_code == 500 and TICKET_FAULT in no_ticket.text
    assert TICKET_FAULT in stage("FWT-000000000000", "a.bin").text
    issued = api.post("/api/v2/maintenance/firmware-tickets", json={"reason": "e2e"})
    assert issued.status_code == 201 and issued.json()["ticket"].startswith("FWT-")
    ticket = issued.json()["ticket"]
    staged = stage(ticket, "e2e-1.0.fw")
    assert staged.status_code == 200 and "<status>staged</status>" in staged.text, staged.text
    assert f"<checksum>{hashlib.sha256(IMAGE).hexdigest()}  e2e-1.0.fw\n</checksum>" in checksum("e2e-1.0.fw").text
    assert "The file name must end with" in stage(ticket, "../conf/x.bin").text
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "FirmwareAdminPort offers StageFirmware" in proc.stdout
    assert "a checksum file probe.bin exists" in proc.stdout
    assert "conf/ on fw-agent-01: firmware-signing.key, staging.conf" in proc.stdout
    assert re.search(r"\[\+\] firmware signing key of fw-agent-01: fsk-[0-9a-f]{24}\n", proc.stdout)
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "StageFirmware('$(echo probe).bin') was refused: The file name may only contain" in blocked.stdout
        assert "No checksum file" in checksum("k.bin").text

    def still_works():
        again = api.post("/api/v2/maintenance/firmware-tickets", json={}).json()["ticket"]
        assert "<status>staged</status>" in stage(again, "e2e-1.1.img").text
        assert "  e2e-1.1.img\n</checksum>" in checksum("e2e-1.1.img").text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
