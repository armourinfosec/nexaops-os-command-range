"""Lab 19 route: GET /api/v2/logs/{source}/entries with an opaque base64url JSON cursor."""
import base64
import json

from nexaops.apikeys import api_key_for
from nexaops.api.rest.logs_entries import decode_cursor, encode_cursor


def _headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def _page(params):
    return {"source": params["source"], "file": params["file"] or "application-2026-11-30.log",
            "offset": params["offset"], "entries": ["a", "b"], "count": 2,
            "next": {"file": "application-2026-11-30.log", "offset": params["offset"] + 2}}


def test_cursor_round_trip(app, agents):
    headers = _headers(app)
    agents.responses[("apilogs", "logs.entries")] = _page
    client = app.test_client()
    first = client.get("/api/v2/logs/application/entries?limit=2", headers=headers)
    assert first.status_code == 200
    assert agents.last("logs.entries")["params"] == {"source": "application", "limit": "2", "file": "", "offset": 1}
    body = first.get_json()
    assert "next" not in body and "=" not in body["next_cursor"]
    assert json.loads(base64.urlsafe_b64decode(body["next_cursor"] + "==")) == {
        "file": "application-2026-11-30.log", "offset": 3}
    client.get(f"/api/v2/logs/application/entries?limit=2&cursor={body['next_cursor']}", headers=headers)
    call = agents.last("logs.entries")
    assert call["agent"] == "apilogs" and call["params"]["file"] == "application-2026-11-30.log"
    assert call["params"]["offset"] == 3


def test_forged_cursor_reaches_the_worker_unchanged(app, agents):
    headers = _headers(app)
    forged = encode_cursor({"file": 'x";cd conf;cat archive-signing.key;"', "offset": 1})
    agents.responses[("apilogs", "logs.entries")] = {"entries": ["ask-1"], "next": None}
    response = app.test_client().get(f"/api/v2/logs/auth/entries?cursor={forged}", headers=headers)
    assert response.status_code == 200 and response.get_json()["next_cursor"] is None
    assert agents.last("logs.entries")["params"]["file"] == 'x";cd conf;cat archive-signing.key;"'
    assert decode_cursor(forged) == ('x";cd conf;cat archive-signing.key;"', 1)


def test_bad_cursors_and_sources(app, agents):
    headers = _headers(app)
    client = app.test_client()
    for cursor in ("!!!", base64.urlsafe_b64encode(b'{"file": 1, "offset": 1}').decode(),
                   base64.urlsafe_b64encode(b'["x"]').decode(), base64.urlsafe_b64encode(b"\xff\xfe").decode()):
        response = client.get(f"/api/v2/logs/application/entries?cursor={cursor}", headers=headers)
        assert response.status_code == 400 and response.get_json()["error"]["code"] == "invalid_cursor"
    assert client.get("/api/v2/logs/kernel/entries", headers=headers).status_code == 404
    assert client.get("/api/v2/logs/auth/entries").status_code == 401
    assert agents.calls == []
    spec = client.get("/api/openapi.json").get_json()
    assert [p["name"] for p in spec["paths"]["/v2/logs/{source}/entries"]["get"]["parameters"]] == [
        "source", "limit", "cursor"]
