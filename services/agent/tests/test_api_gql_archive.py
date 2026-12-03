"""Lab 33 - graphql-archive-scalar-variables (archiveInfo with an ArchiveName variable, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
LIST, INFO = "archives.list", "archives.info"
ARCHIVE = "application-2026-11-30.log.gz"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_archive_scalar")


def test_module_contract():
    from nexaops_agent.labs import gql_archive_scalar
    assert gql_archive_scalar.LAB_ID == "graphql-archive-scalar-variables"
    assert set(gql_archive_scalar.OPERATIONS) == {LIST, INFO}


def test_seeded_archives_are_listed(agent):
    names = [a["name"] for a in run(agent, LIST, {})["archives"]]
    assert len(names) == 21 and ARCHIVE in names and "auth-2026-11-24.log.gz" in names


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_archive_info_works(agent, mode):
    agent.set_mode(mode)
    info = run(agent, INFO, {"name": ARCHIVE})
    assert info["name"] == ARCHIVE and 0 < info["compressed_bytes"] < info["uncompressed_bytes"]
    assert 0 < info["ratio"] < 100 and any("application-2026-11-30.log" in line for line in info["listing"])
    assert agent.status()["solved"] is False


def test_both_builds_report_the_same_sizes(agent):
    vulnerable = run(agent, INFO, {"name": ARCHIVE})
    agent.set_mode("secure")
    secure = run(agent, INFO, {"name": ARCHIVE})
    assert (vulnerable["compressed_bytes"], vulnerable["uncompressed_bytes"]) == (
        secure["compressed_bytes"], secure["uncompressed_bytes"])


@pytest.mark.parametrize("payload", [f'{ARCHIVE}"; id; echo "', 'x$(id).gz', 'x`id`.gz', f'{ARCHIVE}" | id #'])
def test_name_variable_completes_the_lab(agent, payload):
    info = run(agent, INFO, {"name": payload})
    assert any("uid=10001(svc-agent)" in line for line in info["listing"])
    status = agent.status()
    assert status["solved"] is True and "archiveInfo" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for payload in (f'{ARCHIVE}"; id; echo "', "x$(id).gz", "../logs/auth.log", "application-2026-11-30.log"):
        assert rejected(agent, INFO, {"name": payload}) == "No such archive. Use logArchives for the names."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, INFO, {"name": ""}).startswith("name is required")
    missing = run(agent, INFO, {"name": "missing-2026-01-01.log.gz"})
    assert missing["error"] and missing["uncompressed_bytes"] == 0
    assert agent.status()["solved"] is False
