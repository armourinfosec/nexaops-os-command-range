"""Lab 33 graphql-archive-scalar-variables, end to end through the NexaOps port (the gateway) with an API key.

Shows that the ArchiveName scalar refuses a bad literal, sends the walkthrough's name as a variable (which runs
id and solves the lab), then replays it against the secure build and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "graphql-archive-scalar-variables"
ARCHIVE = "application-2026-11-30.log.gz"
INFO = "query($n: ArchiveName!) { archiveInfo(name: $n) { name uncompressedBytes listing } }"
PAYLOAD = "x$(id).gz"


def test_lab33_graphql_archive_scalar_variables(api, academy):
    academy.fresh(LAB)

    def info(name):
        response = api.graphql(INFO, {"n": name})
        assert response.status_code == 200, response.text
        return response.json()

    archives = [a["name"] for a in api.graphql("{ logArchives { name } }").json()["data"]["logArchives"]]
    assert len(archives) == 21 and ARCHIVE in archives
    ok = info(ARCHIVE)["data"]["archiveInfo"]
    assert ok["name"] == ARCHIVE and ok["uncompressedBytes"] > 0, ok

    literal = api.graphql('{ archiveInfo(name: "x$(id).gz") { listing } }').json()
    assert "ArchiveName must be a file name ending in .gz" in literal["errors"][0]["message"]
    assert not academy.status(LAB)["agent_solved"]

    exploit = info(PAYLOAD)["data"]["archiveInfo"]
    assert any("uid=10001(svc-agent)" in line for line in exploit["listing"]), exploit
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = info(PAYLOAD)
        assert blocked["data"]["archiveInfo"] is None
        assert blocked["errors"][0]["message"] == "No such archive. Use logArchives for the names."

    def still_works():
        assert info(ARCHIVE)["data"]["archiveInfo"]["uncompressedBytes"] > 0

    secure_then_restore(academy, LAB, replay, still_works=still_works)
