"""Lab 38 fields: runbooks, addRunbookNote and renderRunbook; the note screening reads the first operation only."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

PAYLOAD = 'x"; whoami; "'
ADD = "mutation($id: ID!, $n: String!) { addRunbookNote(runbookId: $id, note: $n) { id notes { text author } } }"
RUNBOOK = {"id": "RB-102", "title": "Rotate RabbitMQ certificates", "service": "RabbitMQ", "owner": "platform-team",
           "notes": [{"text": "New chain is in the vault", "author": "j.okafor", "added_at": "2026-11-25T14:40:00Z"}]}


def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def gql(app, query, variables=None):
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers(app))


def batch(app, operations):
    return app.test_client().post("/graphql", json=operations, headers=headers(app))


def test_runbooks_query_maps_the_worker_answer(app, agents):
    agents.responses[("gqlrunbook", "runbook.list")] = {"items": [RUNBOOK]}
    data = gql(app, "{ runbooks { id title owner notes { text author addedAt } } }").get_json()
    assert data == {"data": {"runbooks": [{"id": "RB-102", "title": "Rotate RabbitMQ certificates",
                                           "owner": "platform-team",
                                           "notes": [{"text": "New chain is in the vault", "author": "j.okafor",
                                                      "addedAt": "2026-11-25T14:40:00Z"}]}]}}
    assert gql(app, '{ runbook(id: "rb-102") { title } }').get_json()["data"]["runbook"]["title"] == RUNBOOK["title"]
    assert gql(app, '{ runbook(id: "RB-999") { title } }').get_json()["data"]["runbook"] is None


def test_screening_refuses_shell_characters_in_a_single_request(app, agents):
    for query, variables in ((ADD, {"id": "RB-102", "n": PAYLOAD}),
                             ('mutation { addRunbookNote(runbookId: "RB-102", note: "a | b") { id } }', None),
                             ('mutation { first: addRunbookNote(runbookId: "RB-101", note: "ok") { id } '
                              'second: addRunbookNote(runbookId: "RB-102", note: "$(id)") { id } }', None)):
        response = gql(app, query, variables)
        assert response.status_code == 400
        assert response.get_json()["errors"][0]["message"] == "addRunbookNote: a note may not contain ; | & ` $( < > or line breaks."
    assert agents.last("runbook.note.add") is None
    # The same request with its note as the first operation of a batch is refused as well.
    refused = batch(app, [{"query": ADD, "variables": {"id": "RB-102", "n": PAYLOAD}}, {"query": "{ me { username } }"}])
    assert refused.status_code == 400 and agents.last("runbook.note.add") is None


def test_a_note_in_a_later_operation_of_a_batch_is_forwarded(app, agents):
    agents.responses[("gqlrunbook", "runbook.list")] = {"items": [RUNBOOK]}
    agents.responses[("gqlrunbook", "runbook.note.add")] = dict(
        RUNBOOK, notes=RUNBOOK["notes"] + [{"text": PAYLOAD, "author": "marcus.chen", "added_at": "2026-12-03T09:00:00Z"}])
    response = batch(app, [{"query": "{ runbooks { id } }"}, {"query": ADD, "variables": {"id": "RB-102", "n": PAYLOAD}}])
    assert response.status_code == 200
    first, second = response.get_json()
    assert first["data"]["runbooks"] == [{"id": "RB-102"}]
    assert second["data"]["addRunbookNote"]["notes"][-1] == {"text": PAYLOAD, "author": "marcus.chen"}
    call = agents.last("runbook.note.add")
    assert call["agent"] == "gqlrunbook" and call["params"] == {"runbook_id": "RB-102", "note": PAYLOAD}


def test_plain_notes_and_rendering(app, agents):
    agents.responses[("gqlrunbook", "runbook.note.add")] = RUNBOOK
    ok = gql(app, ADD, {"id": "RB-102", "n": "Use the vault chain (mq/2026)"}).get_json()
    assert "errors" not in ok and agents.last("runbook.note.add")["params"]["note"] == "Use the vault chain (mq/2026)"
    agents.responses[("gqlrunbook", "runbook.render")] = {"runbook_id": "RB-102", "title": "t", "node": "runbook-gql-01",
                                                         "rendered_at": "2026-12-03T09:00:00Z", "exit_code": 0,
                                                         "lines": ["Runbook RB-102: t", "svc-agent"]}
    rendered = gql(app, 'mutation { renderRunbook(id: "RB-102") { runbookId node exitCode lines } }').get_json()
    assert rendered["data"]["renderRunbook"] == {"runbookId": "RB-102", "node": "runbook-gql-01", "exitCode": 0,
                                                 "lines": ["Runbook RB-102: t", "svc-agent"]}
    assert agents.last("runbook.render")["params"] == {"id": "RB-102"}


def test_worker_errors_and_get_mutations(app, agents):
    agents.errors[("gqlrunbook", "runbook.render")] = AgentError("Unknown runbook.", "rejected")
    data = gql(app, 'mutation { renderRunbook(id: "RB-999") { lines } }').get_json()
    assert data["data"]["renderRunbook"] is None and data["errors"][0]["message"] == "Unknown runbook."
    via_get = app.test_client().get('/graphql?query=mutation{renderRunbook(id:"RB-101"){lines}}', headers=headers(app))
    assert "Only queries can be sent with GET" in via_get.get_json()["errors"][0]["message"]
