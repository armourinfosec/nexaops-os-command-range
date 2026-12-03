"""Lab 44 routes: the documented banner preview (with its Link header) and the banner editor's undocumented
template routes, which only administrators may write."""
import pytest

from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

PAYLOAD = r"Authorised use only \044(cat conf/banner-signing.key)"
TEMPLATE = {"site": "FRA1", "template": r"NexaOps managed host \h (\H)", "editableBy": "Administrator",
            "updatedBy": "dana.whitfield", "updatedAt": "2026-11-20T09:12:00Z"}


def key_headers(app, user):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for(user)}"}


@pytest.fixture()
def operator(app, agents):
    agents.responses[("apibanner", "banners.render")] = lambda p: {
        "host": p["host"], "site": p["site"], "lines": [f"NexaOps managed host {p['host']} ({p['fqdn']})"],
        "exitCode": 0, "renderedAt": "2026-12-03T10:00:00Z"}
    agents.responses[("apibanner", "banners.get")] = TEMPLATE
    agents.responses[("apibanner", "banners.update")] = lambda p: {**TEMPLATE, "template": p["template"]}
    return key_headers(app, "marcus.chen")


def test_preview_names_the_template_in_a_link_header(app, agents, operator):
    client = app.test_client()
    preview = client.get("/api/v2/fleet/hosts/app-01/banner", headers=operator)
    assert preview.status_code == 200, preview.text
    assert preview.get_json()["banner"] == "NexaOps managed host app-01 (app-01.nexaops.internal)"
    assert preview.headers["Link"] == '</api/v2/fleet/banners/FRA1>; rel="template"'
    assert agents.last("banners.render")["params"] == {"site": "FRA1", "host": "app-01",
                                                      "fqdn": "app-01.nexaops.internal"}
    assert client.get("/api/v2/fleet/hosts/APP-01.nexaops.internal/banner", headers=operator).status_code == 200
    assert client.get("/api/v2/fleet/hosts/nope-99/banner", headers=operator).status_code == 404
    assert client.get("/api/v2/fleet/hosts/app-01/banner").status_code == 401


def test_template_routes_are_not_in_the_reference(app, operator):
    client = app.test_client()
    paths = client.get("/api/openapi.json").get_json()["paths"]
    assert "/v2/fleet/hosts/{host}/banner" in paths
    assert not any(path.startswith("/v2/fleet/banners") for path in paths)
    assert client.get("/api/v2/fleet/banners/FRA1", headers=operator).get_json()["editableBy"] == "Administrator"


def test_only_administrators_change_templates(app, agents, operator):
    client = app.test_client()
    refused = client.put("/api/v2/fleet/banners/FRA1", json={"template": PAYLOAD}, headers=operator)
    assert refused.status_code == 403 and refused.get_json()["error"]["message"] == \
        "Login banner templates are edited by administrators."
    assert agents.last("banners.update") is None
    admin = key_headers(app, "dana.whitfield")
    stored = client.put("/api/v2/fleet/banners/FRA1", json={"template": PAYLOAD}, headers=admin)
    assert stored.status_code == 200 and stored.get_json()["template"] == PAYLOAD
    call = agents.last("banners.update")
    assert call["user"] == "dana.whitfield" and call["params"] == {"site": "FRA1", "template": PAYLOAD}
    assert client.put("/api/v2/fleet/banners/FRA1", json={"text": "x"}, headers=admin).status_code == 422
    agents.errors[("apibanner", "banners.update")] = AgentError(
        "A banner template may not contain $( ` ; | & < > or line breaks (use \\n).", "rejected")
    filtered = client.put("/api/v2/fleet/banners/FRA1", json={"template": "$(id)"}, headers=admin)
    assert filtered.status_code == 400 and "may not contain" in filtered.get_json()["error"]["message"]
    agents.errors[("apibanner", "banners.get")] = AgentError("Unknown site.", "rejected")
    assert client.get("/api/v2/fleet/banners/AMS9", headers=admin).status_code == 404
