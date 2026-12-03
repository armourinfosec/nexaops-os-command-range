"""Lab 35 fields: scheduleMaintenance takes nested input objects, checks the host against the inventory and forwards
the message as sent; runMaintenanceQueue runs the queue on maint-gql-01."""
from nexaops.apikeys import api_key_for

SCHEDULE = """mutation($input: MaintenanceRequestInput!) {
  scheduleMaintenance(input: $input) { id hostName status message }
}"""


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def maintenance_input(host="web-01", message='done"; whoami; "', channel="PAGER"):
    return {"input": {"hostName": host, "window": {"start": "2026-12-12T22:00:00Z", "minutes": 45},
                      "notify": {"channel": channel, "message": message}}}


def test_schedule_forwards_the_nested_input(app, agents):
    agents.responses[("gqlmaint", "maintenance.schedule")] = lambda p: {
        "id": 503, "host": p["hostName"], "status": "queued", "message": p["message"]}
    data = gql(app, SCHEDULE, maintenance_input()).get_json()
    assert data == {"data": {"scheduleMaintenance": {"id": 503, "hostName": "web-01.nexaops.internal",
                                                     "status": "queued", "message": 'done"; whoami; "'}}}
    call = agents.last("maintenance.schedule")
    assert call["agent"] == "gqlmaint" and call["user"] == "marcus.chen"
    assert call["params"] == {"hostName": "web-01.nexaops.internal", "start": "2026-12-12T22:00:00Z", "minutes": 45,
                              "channel": "pager", "message": 'done"; whoami; "'}


def test_inline_literals_and_default_minutes(app, agents):
    agents.responses[("gqlmaint", "maintenance.schedule")] = lambda p: {"id": 504, "host": p["hostName"]}
    query = ('mutation { scheduleMaintenance(input: {hostName: "db-02.nexaops.internal", '
             'window: {start: "2026-12-13T01:00:00Z"}, notify: {channel: EMAIL, message: "Vacuum full"}}) { id } }')
    assert gql(app, query).get_json() == {"data": {"scheduleMaintenance": {"id": 504}}}
    assert agents.last("maintenance.schedule")["params"]["minutes"] == 60
    assert agents.last("maintenance.schedule")["params"]["channel"] == "email"


def test_host_and_channel_are_checked_by_nexaops(app, agents):
    unknown = gql(app, SCHEDULE, maintenance_input(host="x;whoami")).get_json()
    assert unknown["data"] is None and unknown["errors"][0]["message"].startswith("Unknown host 'x;whoami'")
    bad_channel = gql(app, SCHEDULE, maintenance_input(channel="SMS")).get_json()
    assert "errors" in bad_channel and "MaintenanceChannel" in bad_channel["errors"][0]["message"]
    missing = gql(app, SCHEDULE, {"input": {"hostName": "web-01", "window": {"start": "x"}}}).get_json()
    assert "notify" in missing["errors"][0]["message"]
    assert agents.last("maintenance.schedule") is None


def test_run_queue_and_list(app, agents):
    agents.responses[("gqlmaint", "maintenance.run")] = {
        "processed": 1, "agent": "maint-gql-01",
        "deliveries": [{"channel": "pager", "host": "web-01.nexaops.internal", "id": 503,
                        "notification": ["[pager] Maintenance web-01.nexaops.internal …: done", "svc-agent", ""],
                        "status": "sent"}]}
    data = gql(app, "mutation { runMaintenanceQueue { processed agent deliveries { id status notification } } }")
    assert data.get_json()["data"]["runMaintenanceQueue"] == {
        "processed": 1, "agent": "maint-gql-01",
        "deliveries": [{"id": 503, "status": "sent",
                        "notification": ["[pager] Maintenance web-01.nexaops.internal …: done", "svc-agent", ""]}]}
    agents.responses[("gqlmaint", "maintenance.list")] = {"requests": [
        {"id": 501, "host": "db-01.nexaops.internal", "status": "queued", "channel": "pager"}]}
    listed = gql(app, "{ maintenanceQueue { id hostName status channel } }").get_json()
    assert listed["data"]["maintenanceQueue"] == [{"id": 501, "hostName": "db-01.nexaops.internal",
                                                   "status": "queued", "channel": "pager"}]


def test_worker_rejections_become_graphql_errors(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("gqlmaint", "maintenance.schedule")] = AgentError(
        "input.notify.message may only contain letters, digits, spaces and . , : / ( ) # @ + _ -", "rejected")
    data = gql(app, SCHEDULE, maintenance_input()).get_json()
    assert data["data"] is None and data["errors"][0]["message"].startswith("input.notify.message may only contain")
