"""Lab 4 - redirect-report-archive."""
import base64

import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
PARAMS = {"report_type": "availability", "period_from": "2026-11-01", "period_to": "2026-11-30",
          "requested_by": "marcus.chen"}


@pytest.fixture
def agent(make_agent):
    return make_agent("report_archive")


def download(agent, name):
    result = run(agent, "reports.download", {"filename": name})
    return base64.b64decode(result["content_b64"]).decode()


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_generate_list_download(agent, mode):
    agent.set_mode(mode)
    files = run(agent, "reports.list", {})["files"]
    assert len(files) == 6
    made = run(agent, "reports.generate", {**PARAMS, "title": "November availability"})
    assert made["filename"].endswith("-0007.txt") and made["size"] > 500
    text = download(agent, made["filename"])
    assert "November availability" in text and "NexaOps Infrastructure Report" in text and "Fleet availability" in text
    assert agent.status()["solved"] is False


def test_title_denylist(agent):
    assert rejected(agent, "reports.generate", {**PARAMS, "title": "$(id)"}) == "Title contains unsupported characters."
    assert rejected(agent, "reports.generate", {**PARAMS, "title": "`id`"}) == "Title contains unsupported characters."


def test_redirect_to_new_file_and_download(agent):
    run(agent, "reports.generate", {**PARAMS, "title": "x'; id > exfil.txt; echo '"})
    assert agent.status()["solved"] is False  # executed, but not yet retrieved
    assert "uid=10001(svc-agent)" in download(agent, "exfil.txt")
    assert agent.status()["solved"] is True


def test_overwrite_existing_report(agent):
    old = run(agent, "reports.list", {})["files"][0]["filename"]
    run(agent, "reports.generate", {**PARAMS, "title": f"x'; id > {old}; echo '"})
    assert download(agent, old).startswith("uid=")
    assert agent.status()["solved"] is True


def test_typed_uid_string_does_not_count(agent):
    made = run(agent, "reports.generate", {**PARAMS, "title": "uid=10001(svc-agent)"})
    assert "uid=10001(" in download(agent, made["filename"])
    assert agent.status()["solved"] is False


def test_secure_keeps_title_as_data(agent):
    agent.set_mode("secure")
    made = run(agent, "reports.generate", {**PARAMS, "title": "x'; id > exfil.txt; echo '"})
    assert "x'; id > exfil.txt; echo '" in download(agent, made["filename"])
    assert rejected(agent, "reports.download", {"filename": "exfil.txt"}) == "Report file not found."
    assert agent.status()["solved"] is False


def test_download_is_confined(agent):
    for name in ("../.state/state.json", ".", "..", "/etc/passwd"):
        assert rejected(agent, "reports.download", {"filename": name}) == "Report file not found."
