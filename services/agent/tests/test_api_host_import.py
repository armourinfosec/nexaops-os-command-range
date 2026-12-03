"""Lab 42 - rest-host-import-zip-entries (Automation API host import, Debian, bash)."""
import io
import zipfile

import pytest

from conftest import audit_commands, b64, debian_only, rejected, run

pytestmark = debian_only
OP = "imports.process"
CSV = b"hostname,site,role\napp-02.nexaops.internal,FRA1,application\ndb-02.nexaops.internal,FRA1,database\n"
EXPLOIT = "a'\nwhoami\n'.csv"


def archive(*names, data=CSV) -> str:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name in names:
            zf.writestr(name, data)
    return b64(buffer.getvalue())


def params(*names, name="hosts.zip", **kw):
    return {"archive": name, "content_b64": archive(*names, **kw)}


@pytest.fixture
def agent(make_agent):
    return make_agent("api_host_import")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_import_identifies_entries_and_counts_rows(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, params("fra1-new.csv", "lon-new.csv"))
    assert result["importId"] == "IMP-1002" and result["archive"] == "hosts.zip"
    assert [(e["name"], e["type"], e["rows"]) for e in result["entries"]] == [
        ("fra1-new.csv", "text/csv", 2), ("lon-new.csv", "text/csv", 2)]
    listed = run(agent, "imports.list", {})["imports"]
    assert [i["importId"] for i in listed] == ["IMP-1002", "IMP-1001"] and listed[0]["rows"] == 4
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_the_entry_name_rule_of_the_vulnerable_build(agent):
    for name in ("../x.csv", "dir/x.csv", "a b.csv", "a;whoami.csv", "a$(whoami).csv", "a`id`.csv", "a|id.csv",
                 "a&id.csv", "a>b.csv", "a\\b.csv", "notes.txt", "x" * 61 + ".csv"):
        assert "is not allowed" in rejected(agent, OP, params(name))
    assert audit_commands(agent) == []


@pytest.mark.parametrize("name", [EXPLOIT, "x'\nwhoami\n#.csv"])
def test_a_quote_and_line_breaks_in_an_entry_name_complete_the_lab(agent, name):
    result = run(agent, OP, params("fra1-new.csv", name))
    assert "svc-agent" in result["output"], result["output"]
    assert "whoami" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] is True and "host import archive" in status["evidence"][0]["summary"]


def test_whoami_outside_an_import_does_not_count(agent):
    from nexaops_agent.core import OpContext

    OpContext(agent, "other", "t", "interactive").shell("whoami", shell="/bin/bash")
    run(agent, OP, params("fra1-new.csv"))
    assert agent.status()["solved"] is False


def test_secure_build_refuses_the_payload_and_never_runs_it(agent):
    agent.set_mode("secure")
    for name in (EXPLOIT, "a'b.csv", "x'\nwhoami\n#.csv", "-rf.csv", ".hidden.csv"):
        assert "may only contain letters, digits" in rejected(agent, OP, params(name))
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_archive_checks(agent):
    assert rejected(agent, OP, {"archive": "a b.zip", "content_b64": archive("x.csv")}) == \
        "The archive must be a .zip file with a plain name."
    assert rejected(agent, OP, {"archive": "x.zip", "content_b64": b64(b"PK\x03\x04 broken")}) == \
        "The archive could not be read as a ZIP file."
    assert rejected(agent, OP, params(*[f"h{i}.csv" for i in range(21)])) == "An import holds at most 20 files."


def test_reset_restores_the_history(agent):
    run(agent, OP, params("fra1-new.csv"))
    agent.reset()
    assert [i["importId"] for i in run(agent, "imports.list", {})["imports"]] == ["IMP-1001"]
    assert not (agent.workspace / "imports" / "IMP-1002").exists()
