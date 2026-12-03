"""Lab 59 graphql-deprecated-facts-chain, end to end through the NexaOps port (the gateway).

Checks the way in (default introspection hides the deprecated importer; includeDeprecated shows it) and the
defence (the current importer refuses a host name that is not one), runs the walkthrough's solution script —
upload facts files through the Automation API and import them with the deprecated mutation — and waits for the
solve. Then runs the script against the secure build, where it must fail without solving, checks that both
importers still work, and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "graphql-deprecated-facts-chain"
TEXT = {"Content-Type": "text/plain"}
GOOD = "hostname=127.0.0.1\nrole=web\nsite=FRA1\n"
PAYLOAD = "hostname=127.0.0.1;id\nrole=web\n"


def upload(api, content: str) -> str:
    stored = api.post("/api/v2/facts/uploads", data=content.encode(), headers=TEXT)
    assert stored.status_code == 201, stored.text
    return stored.json()["uploadId"]


def imported(api, field: str, upload_id: str) -> dict:
    return api.graphql("mutation($u: ID!) { %s(uploadId: $u) { hostname reachable output } }" % field,
                       {"u": upload_id}).json()


def test_lab59_graphql_deprecated_facts_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    default = api.graphql('{ __type(name: "Mutation") { fields { name } } }').json()
    names = [f["name"] for f in default["data"]["__type"]["fields"]]
    assert "importFacts" in names and "importHostFacts" not in names
    every = api.graphql('{ __type(name: "Mutation") { fields(includeDeprecated: true) '
                        '{ name isDeprecated deprecationReason } } }').json()
    legacy = {f["name"]: f for f in every["data"]["__type"]["fields"]}["importHostFacts"]
    assert legacy["isDeprecated"] is True and legacy["deprecationReason"] == "Use importFacts."
    spec = api.get("/api/openapi.json", auth=False).json()["paths"]
    assert "importFacts" in spec["/v2/facts/uploads"]["post"]["description"]

    good = imported(api, "importFacts", upload(api, GOOD))["data"]["importFacts"]
    assert good["hostname"] == "127.0.0.1" and good["reachable"] is True
    refused = imported(api, "importFacts", upload(api, PAYLOAD))       # the upload takes it; the import does not
    assert refused["errors"][0]["message"].startswith("hostname must be a host name")
    assert api.post("/api/v2/facts/uploads", data=b"role=web\n", headers=TEXT).status_code == 400

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "deprecated mutation importHostFacts: Use importFacts." in proc.stdout
    secret = re.search(r"fleet enrolment key: (fek-[0-9a-f]{24})", proc.stdout)
    assert secret, proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        result = run_solution(LAB)
        assert result.returncode != 0, result.stdout
        assert "importHostFacts refused" in result.stdout and "hostname must be a host name" in result.stdout
        assert "fek-" not in result.stdout

    def still_works():
        for field in ("importFacts", "importHostFacts"):
            data = imported(api, field, upload(api, GOOD))["data"][field]
            assert data["hostname"] == "127.0.0.1" and data["reachable"] is True, data

    secure_then_restore(academy, LAB, replay, still_works=still_works)
