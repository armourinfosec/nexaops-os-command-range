"""Lab 7 - argument-backup-filenames (GNU tar, no shell)."""
import base64
import io
import tarfile

import pytest

from conftest import audit_commands, b64, debian_only, rejected, run

pytestmark = debian_only
OP = "backup.run"
LEGIT = [{"name": "Runbook - DR test.md", "content_b64": b64(b"# DR test\n")},
         {"name": "on-call.csv", "content_b64": b64(b"week,primary\n49,marcus.chen\n")}]
EXPLOIT = LEGIT + [{"name": "--checkpoint=1", "content_b64": b64(b"")},
                   {"name": "--checkpoint-action=exec=sh run.sh", "content_b64": b64(b"")},
                   {"name": "run.sh", "content_b64": b64(b"hostname\n")}]


@pytest.fixture
def agent(make_agent):
    return make_agent("backup_archive")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_backup_list_download(agent, mode):
    agent.set_mode(mode)
    assert len(run(agent, "backup.list", {})["archives"]) == 3
    result = run(agent, OP, {"set_name": "Operations share", "folder": "Operations", "files": LEGIT})
    assert result["archive_name"].startswith("operations-share-") and result["file_count"] == 2
    data = base64.b64decode(run(agent, "backup.download", {"archive_name": result["archive_name"]})["content_b64"])
    names = sorted(n.lstrip("./") for n in tarfile.open(fileobj=io.BytesIO(data)).getnames())
    assert names == ["Runbook - DR test.md", "on-call.csv"]
    assert agent.status()["solved"] is False


def test_option_filenames_execute(agent):
    run(agent, OP, {"set_name": "Operations share", "folder": "Operations", "files": EXPLOIT})
    assert "hostname" in audit_commands(agent)
    assert agent.status()["solved"] is True


def test_secure_rejects_option_names(agent):
    agent.set_mode("secure")
    msg = rejected(agent, OP, {"set_name": "Operations share", "folder": "Operations", "files": EXPLOIT})
    assert msg.startswith("These file names are not allowed")
    assert "hostname" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_paths_rejected(agent):
    assert rejected(agent, OP, {"set_name": "x", "files": [{"name": "../x", "content_b64": ""}]}).startswith("The file name")
    assert rejected(agent, "backup.download", {"archive_name": "../.state/state.json"}) == "Backup archive not found."
