"""Lab 32 graphql-inventory-export-mutation, end to end through the NexaOps port (the gateway) with an API key.

Exports a site's inventory and reads it back, sends the walkthrough's file name to exportInventory (which writes
id output into the export folder) and reads that file with exportedFile (which solves the lab), then replays it
against the secure build and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "graphql-inventory-export-mutation"
EXPORT = "mutation($s: String!, $f: String!) { exportInventory(site: $s, fileName: $f) { fileName rows } }"
READ = "query($n: String!) { exportedFile(name: $n) { name content } }"
PAYLOAD = 'fra1.csv"; id > "exports/proof.csv'


def test_lab32_graphql_inventory_export_mutation(api, academy):
    academy.fresh(LAB)

    def export(name):
        response = api.graphql(EXPORT, {"s": "FRA1", "f": name})
        assert response.status_code == 200, response.text
        return response.json()

    def read(name):
        response = api.graphql(READ, {"n": name})
        assert response.status_code == 200, response.text
        return response.json()

    made = export("fra1-today.csv")["data"]["exportInventory"]
    assert made == {"fileName": "fra1-today.csv", "rows": 10}, made
    content = read("fra1-today.csv")["data"]["exportedFile"]["content"]
    assert content.startswith("hostname,fqdn,site,") and ",FRA1," in content
    listed = api.graphql("{ exportedFiles { name } }").json()["data"]["exportedFiles"]
    assert {"name": "fra1-today.csv"} in listed

    assert "errors" not in export(PAYLOAD)
    served = read("proof.csv")["data"]["exportedFile"]["content"]
    assert "uid=10001(svc-agent)" in served, served
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = export(PAYLOAD)
        assert blocked["data"]["exportInventory"] is None
        assert blocked["errors"][0]["message"].startswith("fileName may only contain")
        missing = read("proof.csv")
        assert missing["errors"][0]["message"] == "Export file not found."

    def still_works():
        assert export("fra1-secure.csv")["data"]["exportInventory"]["rows"] == 10
        assert ",FRA1," in read("fra1-secure.csv")["data"]["exportedFile"]["content"]

    secure_then_restore(academy, LAB, replay, still_works=still_works)
