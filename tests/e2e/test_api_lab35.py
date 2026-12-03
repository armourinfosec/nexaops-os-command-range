"""Lab 35 graphql-maintenance-input-object, end to end through the NexaOps port (the gateway) with the API key from
My account: the message inside a nested input object is queued as sent and runs when the maintenance queue runs
later.

The lab reset restores the seeded queue (500 sent, 501 and 502 queued), so requests queued here are gone afterwards.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "graphql-maintenance-input-object"
PAYLOAD = 'Kernel patching"; whoami #'
SCHEDULE = """mutation($input: MaintenanceRequestInput!) {
  scheduleMaintenance(input: $input) { id status message }
}"""
RUN = "mutation { runMaintenanceQueue { processed deliveries { id status notification reason } } }"


def schedule(api, message, host="web-01"):
    return api.graphql(SCHEDULE, {"input": {"hostName": host, "window": {"start": "2026-12-12T22:00:00Z"},
                                            "notify": {"channel": "PAGER", "message": message}}})


def run_queue(api) -> dict:
    response = api.graphql(RUN)
    assert response.status_code == 200 and "errors" not in response.json(), response.text
    return {d["id"]: d for d in response.json()["data"]["runMaintenanceQueue"]["deliveries"]}


def test_lab35_graphql_maintenance_input_object(api, academy):
    academy.fresh(LAB)

    listed = api.graphql("{ maintenanceQueue { id status } }").json()["data"]["maintenanceQueue"]
    assert [(r["id"], r["status"]) for r in listed] == [(500, "sent"), (501, "queued"), (502, "queued")]
    plain = schedule(api, "Kernel patching (CHG-4502), drain first").json()["data"]["scheduleMaintenance"]
    assert plain["status"] == "queued"
    sent = run_queue(api)
    assert sorted(sent) == [501, 502, plain["id"]] and all(d["status"] == "sent" for d in sent.values())
    assert sent[plain["id"]]["notification"][0].endswith("(60 min): Kernel patching (CHG-4502), drain first")

    unknown = schedule(api, "x", host="x;whoami").json()
    assert unknown["data"] is None and unknown["errors"][0]["message"].startswith("Unknown host")

    stored = schedule(api, PAYLOAD).json()["data"]["scheduleMaintenance"]
    assert stored["message"] == PAYLOAD and stored["status"] == "queued"
    assert not academy.status(LAB)["agent_solved"], "queueing the request must not solve the lab"
    delivered = run_queue(api)[stored["id"]]
    assert "svc-agent" in delivered["notification"], delivered
    academy.wait_solved(LAB, 10)

    def replay():
        refused = schedule(api, PAYLOAD).json()
        assert refused["data"] is None
        assert refused["errors"][0]["message"].startswith("input.notify.message may only contain"), refused

    def still_works():
        queued = schedule(api, "Kernel patching (CHG-4502), drain first").json()["data"]["scheduleMaintenance"]
        assert run_queue(api)[queued["id"]]["status"] == "sent"

    secure_then_restore(academy, LAB, replay, still_works=still_works)
