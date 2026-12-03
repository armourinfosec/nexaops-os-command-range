"""Lab 54 - soap-backup-catalog-label-chain (BackupCatalog.AnnotateBackupSet, admin rebuild, GetCatalog; BusyBox ash)."""
import json
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
SETS, ANNOTATE, REBUILD, GET = "catalog.sets", "catalog.annotate", "catalog.rebuild", "catalog.get"
PAYLOAD = "Ops shares $(cat conf/catalog.key)"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_backup_catalog")


def key(agent) -> str:
    return (agent.workspace / "conf" / "catalog.key").read_text().strip()


def test_module_contract():
    from nexaops_agent.labs import soap_backup_catalog
    assert soap_backup_catalog.LAB_ID == "soap-backup-catalog-label-chain"
    assert set(soap_backup_catalog.OPERATIONS) == {SETS, ANNOTATE, REBUILD, GET}
    assert os.path.realpath("/bin/sh").endswith("busybox")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_annotate_rebuild_and_read_the_catalog(agent, mode):
    agent.set_mode(mode)
    sets = run(agent, SETS, {})["sets"]
    assert [s["id"] for s in sets] == ["BS-1001", "BS-1002", "BS-1003", "BS-1004"]
    first = run(agent, GET, {})
    assert first["stale"] is False and "BS-1002  PostgreSQL dumps db-01 and db-02" in first["lines"]
    noted = run(agent, ANNOTATE, {"setId": "bs-1003", "label": "Core switch configs (ask network team)"})
    assert noted["catalogStale"] is True and noted["set"]["labelledBy"] == "marcus.chen"
    stale = run(agent, GET, {})
    assert stale["stale"] is True and "lines" not in stale
    built = run(agent, REBUILD, {}, user="dana.whitfield")
    assert built["sets"] == 4 and built["warnings"] == []
    fresh = run(agent, GET, {})
    assert fresh["stale"] is False and "BS-1003  Core switch configs (ask network team)" in fresh["lines"]
    assert fresh["lines"][0].startswith("# NexaOps backup catalog - built ")
    assert not agent.status()["solved"]


def test_loose_label_check(agent):
    for label, message in (("a;id", "may not contain"), ("a|id", "may not contain"), ("a&id", "may not contain"),
                           ("a\nid", "may not contain"), ("x" * 121, "longer than 120")):
        assert message in rejected(agent, ANNOTATE, {"setId": "BS-1001", "label": label})
    assert "Unknown backup set" in rejected(agent, ANNOTATE, {"setId": "BS-9999", "label": "x"})


def test_stored_label_expands_at_rebuild_and_the_key_comes_back(agent):
    run(agent, ANNOTATE, {"setId": "BS-1001", "label": PAYLOAD})
    assert "cat" not in audit_commands(agent) and not agent.status()["solved"]   # stored, not run
    run(agent, REBUILD, {}, user="dana.whitfield")
    assert not agent.status()["solved"]          # the key is in the catalog, not yet returned
    catalog = run(agent, GET, {})
    assert f"BS-1001  Ops shares {key(agent)}" in catalog["lines"]
    status = agent.status()
    assert status["solved"] and "GetCatalog" in status["evidence"][0]["summary"]


def test_shell_errors_surface_as_warnings(agent):
    run(agent, ANNOTATE, {"setId": "BS-1002", "label": 'Dumps "nightly'})
    built = run(agent, REBUILD, {})
    assert built["warnings"] and "unterminated" in " ".join(built["warnings"]).lower()


def test_whoami_in_a_label_runs_at_rebuild(agent):
    run(agent, ANNOTATE, {"setId": "BS-1004", "label": "owner `whoami`"})
    run(agent, REBUILD, {})
    assert "whoami" in audit_commands(agent)
    assert "BS-1004  owner svc-agent" in run(agent, GET, {})["lines"]


def test_secure_blocks(agent):
    agent.set_mode("secure")
    for label in (PAYLOAD, "owner `whoami`", 'a"b', "a$b"):
        assert rejected(agent, ANNOTATE, {"setId": "BS-1001", "label": label}).startswith("label may contain")
    # A label stored before the switch (vulnerable mode) is still only data for the secure rebuild.
    sets = json.loads((agent.workspace / "state" / "sets.json").read_text())
    sets[0]["label"] = PAYLOAD
    (agent.workspace / "state" / "sets.json").write_text(json.dumps(sets))
    run(agent, REBUILD, {})
    lines = run(agent, GET, {})["lines"]
    assert f"BS-1001  {PAYLOAD}" in lines and key(agent) not in json.dumps(lines)
    assert "cat" not in audit_commands(agent)
    assert not agent.status()["solved"]


def test_reset_rotates_the_key_and_restores_the_sets(agent):
    before = key(agent)
    run(agent, ANNOTATE, {"setId": "BS-1001", "label": "changed"})
    agent.reset()
    assert key(agent) != before and key(agent).startswith("bck-") and len(key(agent)) == 28
    assert run(agent, SETS, {})["sets"][0]["label"] == "Operations file shares (files-01)"
    assert run(agent, GET, {})["stale"] is False
