"""Lab 38 - graphql-runbook-batch-second-order, end to end through the NexaOps port (the gateway).

The note screening reads only the first operation of a batched request; a note sent as the second operation is
stored as sent and runs through /bin/sh on runbook-gql-01 when the runbook is rendered later.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "graphql-runbook-batch-second-order"
PAYLOAD = 'x"; whoami; "'
ADD = "mutation($id: ID!, $n: String!) { addRunbookNote(runbookId: $id, note: $n) { id notes { text author } } }"
RENDER = "mutation($id: ID!) { renderRunbook(id: $id) { runbookId node lines } }"
SCREENING = "addRunbookNote: a note may not contain ; | & ` $( < > or line breaks."
PLAIN = "Drain through the load balancer first"


def gql(api, query, variables=None) -> dict:
    response = api.graphql(query, variables)
    assert response.status_code == 200, response.text
    return response.json()


def render(api, runbook_id) -> list[str]:
    body = gql(api, RENDER, {"id": runbook_id})
    assert "errors" not in body, body
    return body["data"]["renderRunbook"]["lines"]


def batched_note(api, note):
    return api.post("/graphql", json=[{"query": "{ runbooks { id } }"},
                                      {"query": ADD, "variables": {"id": "RB-102", "n": note}}])


def test_lab38_graphql_runbook_batch_second_order(api, academy):
    academy.fresh(LAB)

    listed = gql(api, "{ runbooks { id title notes { text author } } }")
    assert [r["id"] for r in listed["data"]["runbooks"]] == ["RB-101", "RB-102", "RB-103"]
    added = gql(api, ADD, {"id": "RB-103", "n": PLAIN})
    assert added["data"]["addRunbookNote"]["notes"][-1] == {"text": PLAIN, "author": "marcus.chen"}
    lines = render(api, "RB-103")
    assert lines[0] == "Runbook RB-103: Drain web-02 for kernel patching"
    assert any(line.startswith(f"  - {PLAIN} (marcus.chen, ") for line in lines)

    refused = api.graphql(ADD, {"id": "RB-102", "n": PAYLOAD})
    assert refused.status_code == 400 and refused.json()["errors"][0]["message"] == SCREENING
    assert PAYLOAD not in [n["text"] for r in gql(api, "{ runbooks { notes { text } } }")["data"]["runbooks"]
                           for n in r["notes"]]

    batch = batched_note(api, PAYLOAD)
    assert batch.status_code == 200, batch.text
    first, second = batch.json()
    assert [r["id"] for r in first["data"]["runbooks"]] == ["RB-101", "RB-102", "RB-103"]
    assert second["data"]["addRunbookNote"]["notes"][-1]["text"] == PAYLOAD
    assert not academy.status(LAB)["agent_solved"], "storing the note must not solve the lab"
    assert "svc-agent" in render(api, "RB-102")
    academy.wait_solved(LAB, 10)

    def replay():
        stored = batched_note(api, PAYLOAD)
        assert stored.status_code == 200, stored.text
        second = stored.json()[1]
        assert second["data"]["addRunbookNote"] is None
        assert second["errors"][0]["message"].startswith("note may contain letters, digits"), second
        assert "svc-agent" not in render(api, "RB-102")

    def still_works():
        assert gql(api, ADD, {"id": "RB-101", "n": PLAIN})["data"]["addRunbookNote"]["id"] == "RB-101"
        assert any(line.startswith(f"  - {PLAIN} ") for line in render(api, "RB-101"))

    secure_then_restore(academy, LAB, replay, still_works=still_works)
