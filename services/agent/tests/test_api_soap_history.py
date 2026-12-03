"""Lab 24 - soap-history-export-soapaction (CheckHistory.ExportHistory / GetExport, BusyBox ash)."""
import base64
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
EXPORT, DOWNLOAD = "history.export", "history.download"
PAYLOAD = 'proof.txt"; id >> "exports/proof.txt'


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_check_history")


def content(result) -> str:
    return base64.b64decode(result["content_b64"]).decode()


def test_module_contract():
    from nexaops_agent.labs import soap_check_history
    assert soap_check_history.LAB_ID == "soap-history-export-soapaction"
    assert set(soap_check_history.OPERATIONS) == {EXPORT, DOWNLOAD}
    assert os.path.realpath("/bin/sh").endswith("busybox")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_export_and_download_work(agent, mode):
    agent.set_mode(mode)
    made = run(agent, EXPORT, {"hostName": "db-01.nexaops.internal", "fileName": "db-01-today.txt"})
    assert made["fileName"] == "db-01-today.txt" and made["entries"] == 28 and made["size"] > 0
    text = content(run(agent, DOWNLOAD, {"fileName": "db-01-today.txt"}))
    assert text.count("\n") == 28 and " ms" in text and "2026-11-24T" in text
    short = run(agent, EXPORT, {"hostName": "web-01", "fileName": "web.csv"})
    assert short["hostName"] == "web-01.nexaops.internal" and short["entries"] == 28
    seeded = content(run(agent, DOWNLOAD, {"fileName": "db-01-weekly.txt"}))
    assert seeded == text
    assert agent.status()["solved"] is False


def test_redirected_id_output_served_by_get_export_completes_the_lab(agent):
    run(agent, EXPORT, {"hostName": "db-01.nexaops.internal", "fileName": PAYLOAD})
    assert "id" in audit_commands(agent)
    assert agent.status()["solved"] is False                  # executed, not yet served
    served = content(run(agent, DOWNLOAD, {"fileName": "proof.txt"}))
    assert "uid=10001(svc-agent)" in served
    status = agent.status()
    assert status["solved"] is True and "GetExport" in status["evidence"][0]["summary"]


def test_command_substitution_in_the_file_name_also_runs(agent):
    run(agent, EXPORT, {"hostName": "db-01", "fileName": 'x$(id > exports/sub.txt).txt'})
    assert "uid=10001(svc-agent)" in content(run(agent, DOWNLOAD, {"fileName": "sub.txt"}))
    assert agent.status()["solved"] is True


def test_typed_uid_text_does_not_count(agent):
    agent.set_mode("secure")
    run(agent, EXPORT, {"hostName": "db-01", "fileName": "uid.txt"})
    agent.set_mode("vulnerable")
    (agent.workspace / "exports" / "fake.txt").write_text("uid=10001(svc-agent)\n")
    run(agent, DOWNLOAD, {"fileName": "fake.txt"})
    assert agent.status()["solved"] is False


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, EXPORT, {"hostName": "db-01", "fileName": PAYLOAD}).startswith("fileName may only contain")
    assert rejected(agent, EXPORT, {"hostName": "db-01", "fileName": "x$(id).txt"}).startswith("fileName may only")
    assert rejected(agent, DOWNLOAD, {"fileName": "proof.txt"}) == "Export file not found."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, EXPORT, {"hostName": "db-01", "fileName": "report.sh"}) == "fileName must end in .txt or .csv."
    assert rejected(agent, EXPORT, {"hostName": "db-01;id", "fileName": "a.txt"}) == "hostName is not a monitored host."
    assert rejected(agent, EXPORT, {"hostName": "db-01", "fileName": ""}).startswith("fileName is required")
    assert rejected(agent, DOWNLOAD, {"fileName": "../data/history.csv"}) == "Export file not found."
    assert "id" not in audit_commands(agent)
