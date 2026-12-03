"""Lab 32 - graphql-inventory-export-mutation (exportInventory / exportedFile, BusyBox ash)."""
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
EXPORT, READ, LIST = "inventory.export", "inventory.file", "inventory.files"
PAYLOAD = 'fra1.csv"; id > "exports/proof.csv'


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_inventory_export")


def test_module_contract():
    from nexaops_agent.labs import gql_inventory_export
    assert gql_inventory_export.LAB_ID == "graphql-inventory-export-mutation"
    assert set(gql_inventory_export.OPERATIONS) == {EXPORT, READ, LIST}
    assert os.path.realpath("/bin/sh").endswith("busybox")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_export_read_and_list_work(agent, mode):
    agent.set_mode(mode)
    made = run(agent, EXPORT, {"site": "fra1", "fileName": "fra1-today.csv"})
    assert made["site"] == "FRA1" and made["fileName"] == "fra1-today.csv" and made["rows"] == 10 and made["size"] > 0
    text = run(agent, READ, {"name": "fra1-today.csv"})["content"]
    assert text.startswith("hostname,fqdn,site,") and "db-01.nexaops.internal,FRA1,PostgreSQL primary" in text
    assert "LON-HQ" not in text
    seeded = run(agent, READ, {"name": "inventory-fra1-2026-11-30.csv"})["content"]
    assert seeded == text
    names = [f["name"] for f in run(agent, LIST, {})["files"]]
    assert "fra1-today.csv" in names and "inventory-lon-hq-2026-11-30.csv" in names
    assert agent.status()["solved"] is False


def test_redirected_id_output_read_back_completes_the_lab(agent):
    run(agent, EXPORT, {"site": "FRA1", "fileName": PAYLOAD})
    assert "id" in audit_commands(agent)
    assert agent.status()["solved"] is False                  # executed, not yet read back
    served = run(agent, READ, {"name": "proof.csv"})["content"]
    assert "uid=10001(svc-agent)" in served
    status = agent.status()
    assert status["solved"] is True and "exportedFile" in status["evidence"][0]["summary"]


def test_command_substitution_in_the_file_name_also_runs(agent):
    run(agent, EXPORT, {"site": "FRA1", "fileName": "x$(id > exports/sub.csv).csv"})
    assert "uid=10001(svc-agent)" in run(agent, READ, {"name": "sub.csv"})["content"]
    assert agent.status()["solved"] is True


def test_typed_uid_text_does_not_count(agent):
    (agent.workspace / "exports" / "fake.csv").write_text("uid=10001(svc-agent)\n")
    run(agent, READ, {"name": "fake.csv"})
    assert agent.status()["solved"] is False


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, EXPORT, {"site": "FRA1", "fileName": PAYLOAD}).startswith("fileName may only contain")
    assert rejected(agent, EXPORT, {"site": "FRA1", "fileName": "x$(id).csv"}).startswith("fileName may only")
    assert rejected(agent, READ, {"name": "proof.csv"}) == "Export file not found."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, EXPORT, {"site": "FRA1", "fileName": "export.sh"}) == "fileName must end in .csv."
    assert rejected(agent, EXPORT, {"site": "FRA1;id", "fileName": "a.csv"}).startswith("site must be one of FRA1")
    assert rejected(agent, EXPORT, {"site": "FRA1", "fileName": ""}).startswith("fileName is required")
    assert rejected(agent, READ, {"name": "../data/inventory.csv"}) == "Export file not found."
    assert "id" not in audit_commands(agent)
