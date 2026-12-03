"""Lab 15 - rest-report-nested-json (Automation API report export, dash)."""
import base64
import gzip

import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
OP = "reports.export"
BODY = {"type": "availability", "period_from": "2026-11-01", "period_to": "2026-11-30"}
PAYLOAD = 'x"; id > exports/proof.txt; echo "'


@pytest.fixture
def agent(make_agent):
    return make_agent("api_report_export")


def download(agent, name) -> bytes:
    return base64.b64decode(run(agent, "reports.download", {"file": name})["content_b64"])


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_export_list_download(agent, mode):
    agent.set_mode(mode)
    assert [f["file"] for f in run(agent, "reports.files", {})["files"]] == [
        "EXP-20261102-0001.txt", "EXP-20261116-0002.txt", "EXP-20261201-0003.txt"]
    made = run(agent, OP, {**BODY, "title": "November availability", "format": "text"})
    assert made["id"].endswith("-0004") and made["file"] == made["id"] + ".txt" and made["size"] > 500
    text = download(agent, made["file"]).decode()
    assert "November availability" in text and "Fleet availability" in text and "marcus.chen" in text
    packed = run(agent, OP, {**BODY, "type": "incidents", "title": "November incidents", "format": "gzip"})
    assert packed["file"].endswith("-0005.txt.gz")
    assert "November incidents" in gzip.decompress(download(agent, packed["file"])).decode()
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {**BODY, "type": "payroll"}).startswith("type must be one of")
    assert rejected(agent, OP, {**BODY, "period_from": "yesterday"}) == \
        "period.from and period.to must be dates (YYYY-MM-DD)."
    assert rejected(agent, OP, {**BODY, "title": "x", "format": "pdf"}) == "output.format must be text or gzip."


def test_title_writes_id_output_into_the_export_folder(agent):
    made = run(agent, OP, {**BODY, "title": PAYLOAD})
    assert made["file"].startswith("EXP-")
    assert agent.status()["solved"] is False          # executed, not yet served
    assert "proof.txt" in [f["file"] for f in run(agent, "reports.files", {})["files"]]
    assert b"uid=10001(svc-agent)" in download(agent, "proof.txt")
    status = agent.status()
    assert status["solved"] is True and "Automation API" in status["evidence"][0]["summary"]


def test_command_substitution_in_the_title_works_too(agent):
    run(agent, OP, {**BODY, "title": "Q4 $(id > exports/sub.txt)"})
    assert download(agent, "sub.txt").startswith(b"uid=")
    assert agent.status()["solved"] is True


def test_typed_uid_string_does_not_count(agent):
    made = run(agent, OP, {**BODY, "title": "uid=10001(svc-agent)"})
    assert b"uid=10001(" in download(agent, made["file"])
    assert agent.status()["solved"] is False


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for title in (PAYLOAD, "Q4 $(id > exports/sub.txt)", "a`id`"):
        assert rejected(agent, OP, {**BODY, "title": title}).startswith("output.title may only contain")
    assert rejected(agent, "reports.download", {"file": "proof.txt"}) == "Export file not found."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_download_is_confined(agent):
    for name in ("../.state/state.json", ".", "..", "/etc/passwd", "../data/inventory.csv", ""):
        assert rejected(agent, "reports.download", {"file": name}) == "Export file not found."
