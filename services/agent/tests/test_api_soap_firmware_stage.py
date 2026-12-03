"""Lab 51 - soap-firmware-stage-filename-chain (a staged image's file name reaches dash; the checksum reply leaks)."""
import base64
import hashlib

import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only

IMAGE = b"NXFW\x01switch-core 7.4.2\n" + b"\x00" * 512
PAYLOAD = 'x";cat conf/firmware-signing.key>staging/k.bin.sha256;#.bin'


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_firmware_stage")


def key_of(agent) -> str:
    return agent.state["secrets"]["signing_key"]


def ticket(agent) -> str:
    return run(agent, "tickets.issue", {"reason": "CHG-5120 switch firmware"})["ticket"]


def stage(agent, name, data=IMAGE, tk=None):
    return run(agent, "firmware.stage", {"ticket": tk or ticket(agent), "fileName": name,
                                         "image_b64": base64.b64encode(data).decode()})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_staging_and_checksums(agent, mode):
    agent.set_mode(mode)
    listed = run(agent, "firmware.list", {})["images"]
    assert [i["fileName"] for i in listed] == ["edge-gw-2026.11.bin", "ups-ctrl-4.2.1.img"]
    seeded = run(agent, "firmware.checksum", {"fileName": "edge-gw-2026.11.bin"})["checksum"]
    assert seeded == f"{listed[0]['sha256']}  edge-gw-2026.11.bin\n"
    issued = run(agent, "tickets.issue", {})
    assert issued["ticket"].startswith("FWT-") and issued["validFor"] == "StageFirmware"
    staged = stage(agent, "switch-core-7.4.2.bin", tk=issued["ticket"])
    assert staged == {"status": "staged", "fileName": "switch-core-7.4.2.bin", "size": len(IMAGE)}
    stage(agent, "switch-core-7.4.3.fw", tk=issued["ticket"])                      # a ticket is reusable
    checksum = run(agent, "firmware.checksum", {"fileName": "switch-core-7.4.2.bin"})
    assert checksum["checksum"] == f"{hashlib.sha256(IMAGE).hexdigest()}  switch-core-7.4.2.bin\n"
    assert len(run(agent, "firmware.list", {})["images"]) == 4
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_staging_needs_a_valid_ticket(agent):
    for tk in ("", "FWT-000000000000", "ZT-1"):
        assert rejected(agent, "firmware.stage", {"ticket": tk, "fileName": "a.bin", "image_b64": "QQ=="}) == (
            "StageFirmware needs a firmware change ticket (Automation API: POST /api/v2/maintenance/firmware-tickets).")


def test_name_rules_of_the_first_version(agent):
    for name in ("/srv/agent/a.bin", "../a.bin", "a/../../b.fw", "a.zip", "", "a" * 120 + ".bin"):
        assert rejected(agent, "firmware.stage", {"ticket": ticket(agent), "fileName": name, "image_b64": "QQ=="}
                        ).startswith("The file name must end with")
    assert rejected(agent, "firmware.checksum", {"fileName": "../conf/firmware-signing.key"}).startswith(
        "The file name must end with")
    assert rejected(agent, "firmware.checksum", {"fileName": "missing.bin"}).startswith("No checksum file")


def test_the_name_goes_through_a_shell(agent):
    # A double quote breaks the command line: "staged", but no checksum file appears.
    assert stage(agent, 'a"b.bin')["status"] == "staged"
    for name in ('a"b.bin', "ab.bin"):
        assert rejected(agent, "firmware.checksum", {"fileName": name}).startswith("No checksum file")
    # A command substitution is expanded: the checksum file is named after its output.
    stage(agent, "$(echo probe).bin")
    assert run(agent, "firmware.checksum", {"fileName": "probe.bin"})["checksum"].endswith("  probe.bin\n")


def test_a_file_name_writes_the_key_where_the_checksum_reader_looks(agent):
    assert stage(agent, PAYLOAD)["status"] == "staged"
    assert agent.status()["solved"] is False                  # written to a file, not returned yet
    leaked = run(agent, "firmware.checksum", {"fileName": "k.bin"})
    assert leaked["checksum"].strip() == key_of(agent) and key_of(agent).startswith("fsk-")
    status = agent.status()
    assert status["solved"] is True and "signing key" in status["evidence"][0]["summary"]


def test_command_substitution_works_too(agent):
    stage(agent, "$(ls conf>staging/ls.bin.sha256).bin")
    assert run(agent, "firmware.checksum", {"fileName": "ls.bin"})["checksum"].split() == [
        "firmware-signing.key", "staging.conf"]
    assert agent.status()["solved"] is False


def test_secure_refuses_the_name_and_reads_staged_files_only(agent):
    agent.set_mode("secure")
    for name in (PAYLOAD, "$(id).bin", 'a"b.bin', "a b.bin", "-a.bin", "sub/a.bin"):
        assert rejected(agent, "firmware.stage", {"ticket": ticket(agent), "fileName": name, "image_b64": "QQ=="}
                        ).startswith("The file name may only contain")
    # A checksum file written by the vulnerable build is not served by the secure build.
    agent.set_mode("vulnerable")
    stage(agent, PAYLOAD)
    agent.set_mode("secure")
    assert rejected(agent, "firmware.checksum", {"fileName": "k.bin"}).startswith("No checksum file")
    assert agent.status()["solved"] is False


def test_reset_rotates_the_key_and_clears_staging(agent):
    stage(agent, "switch-core-7.4.2.bin")
    before = key_of(agent)
    agent.reset()
    assert key_of(agent) != before
    assert agent.workspace.joinpath("conf", "firmware-signing.key").read_text().strip() == key_of(agent)
    assert len(run(agent, "firmware.list", {})["images"]) == 2
