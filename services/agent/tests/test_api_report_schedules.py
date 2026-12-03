"""Lab 43 - rest-report-schedule-patch-chain (Automation API report schedules, dash): an archive name stored through
the undocumented PATCH runs when the schedule runs, and its output is downloaded from the export folder."""
import base64
import io
import tarfile

import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = "a.tar.gz -C ../reports . ; cat ../conf/delivery.key > key.txt ; #.tar.gz"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_report_schedules")


def download(agent, name) -> bytes:
    return base64.b64decode(run(agent, "exports.get", {"file": name})["content_b64"])


def key(agent) -> str:
    return agent.state["secrets"]["delivery_key"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_list_rename_run_and_download(agent, mode):
    agent.set_mode(mode)
    items = run(agent, "schedules.list", {})["items"]
    assert [i["id"] for i in items] == ["RS-2041", "RS-2042", "RS-2043"]
    assert items[0]["archiveName"] == "weekly-capacity.tar.gz" and items[0]["lastRun"]["status"] == "ok"
    renamed = run(agent, "schedules.update", {"id": "rs-2041", "archiveName": "capacity-fra1.tar.gz"})
    assert renamed["archiveName"] == "capacity-fra1.tar.gz" and renamed["updatedBy"] == "marcus.chen"
    result = run(agent, "schedules.run", {"id": "RS-2041"})
    assert result == {"id": "RS-2041", "status": "ok", "archiveName": "capacity-fra1.tar.gz",
                      "finishedAt": result["finishedAt"]}
    files = [f["file"] for f in run(agent, "exports.list", {})["files"]]
    assert "capacity-fra1.tar.gz" in files and "weekly-capacity.tar.gz" in files
    with tarfile.open(fileobj=io.BytesIO(download(agent, "capacity-fra1.tar.gz"))) as archive:
        assert sorted(archive.getnames()) == [".", "./availability.txt", "./capacity.txt", "./incidents.txt"]
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "schedules.update", {"id": "RS-9999", "archiveName": "x.tar.gz"}) == \
        "Unknown report schedule."
    assert rejected(agent, "schedules.update", {"id": "RS-2041"}) == "Send name or archiveName to change."
    assert rejected(agent, "schedules.update", {"id": "RS-2041", "archiveName": "x.zip"}).startswith(
        "archiveName must end in .tar.gz")
    assert rejected(agent, "schedules.update", {"id": "RS-2041", "archiveName": "a" * 120 + ".tar.gz"}).startswith(
        "archiveName must end in .tar.gz")
    assert rejected(agent, "exports.get", {"file": "../conf/delivery.key"}) == "Export file not found."
    assert rejected(agent, "exports.get", {"file": ".state"}) == "Export file not found."


def test_stored_archive_name_runs_and_its_output_is_downloaded(agent):
    stored = run(agent, "schedules.update", {"id": "RS-2042", "archiveName": PAYLOAD})
    assert stored["archiveName"] == PAYLOAD
    assert audit_commands(agent) == [] and agent.status()["solved"] is False   # stored, nothing ran yet
    assert run(agent, "schedules.run", {"id": "RS-2042"})["status"] == "ok"
    assert "key.txt" in [f["file"] for f in run(agent, "exports.list", {})["files"]]
    assert agent.status()["solved"] is False                                  # written, not yet downloaded
    assert download(agent, "key.txt").decode().strip() == key(agent)
    status = agent.status()
    assert status["solved"] is True and "delivery key" in status["evidence"][0]["summary"]


def test_id_output_into_the_export_folder_shows_execution(agent):
    run(agent, "schedules.update", {"id": "RS-2041", "archiveName": "a.tar.gz . ; id > id.txt ; #.tar.gz"})
    run(agent, "schedules.run", {"id": "RS-2041"})
    assert download(agent, "id.txt").startswith(b"uid=10001(svc-agent)")
    assert "id" in audit_commands(agent) and agent.status()["solved"] is False


def test_secure_refuses_the_archive_name_and_never_runs_a_stored_one(agent):
    agent.set_mode("secure")
    assert rejected(agent, "schedules.update", {"id": "RS-2042", "archiveName": PAYLOAD}).startswith(
        "archiveName must be 1 to 40")
    # A name stored before the fix (vulnerable mode) is refused at run time.
    agent.set_mode("vulnerable")
    run(agent, "schedules.update", {"id": "RS-2042", "archiveName": PAYLOAD})
    agent.set_mode("secure")
    assert rejected(agent, "schedules.run", {"id": "RS-2042"}).startswith("The schedule's archive name is not valid.")
    assert "key.txt" not in [f["file"] for f in run(agent, "exports.list", {})["files"]]
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_a_key_in_a_secure_download_does_not_count(agent):
    agent.set_mode("secure")
    (agent.workspace / "exports" / "copy.txt").write_text(key(agent))
    download(agent, "copy.txt")
    assert agent.status()["solved"] is False


def test_reset_restores_schedules_and_rotates_the_key(agent):
    before = key(agent)
    run(agent, "schedules.update", {"id": "RS-2041", "archiveName": PAYLOAD})
    agent.reset()
    assert key(agent) != before and key(agent).startswith("rdk-") and len(key(agent)) == 28
    assert run(agent, "schedules.list", {})["items"][0]["archiveName"] == "weekly-capacity.tar.gz"
    assert (agent.workspace / "conf" / "delivery.key").read_text().strip() == key(agent)
