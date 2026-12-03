"""Lab 44 rest-login-banner-prompt-chain, end to end through the NexaOps port (the gateway).

Checks the way in (the preview's Link header names the undocumented template route, which only administrators
may write), runs the walkthrough's solution script — operator preview, administrator key from My account, a
template whose \\044 escape bash's prompt expansion turns into "$" — and waits for the solve. Then runs the script
against the secure build, where it must fail without solving, checks that previews and plain edits still work,
and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "rest-login-banner-prompt-chain"


def test_lab44_rest_login_banner_prompt_chain(api, admin_api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    preview = api.get("/api/v2/fleet/hosts/app-01/banner")
    assert preview.status_code == 200 and preview.json()["lines"][0].startswith("NexaOps managed host app-01")
    assert preview.headers["Link"] == '</api/v2/fleet/banners/FRA1>; rel="template"'
    spec = api.get("/api/openapi.json", auth=False).json()["paths"]
    assert not any(path.startswith("/v2/fleet/banners") for path in spec)
    template = api.get("/api/v2/fleet/banners/FRA1").json()
    assert template["editableBy"] == "Administrator" and r"\h" in template["template"]
    refused = api.request("PUT", "/api/v2/fleet/banners/FRA1", json={"template": "test"})
    assert refused.status_code == 403
    filtered = admin_api.request("PUT", "/api/v2/fleet/banners/FRA1", json={"template": "$(id)"})
    assert filtered.status_code == 400 and "may not contain" in filtered.json()["error"]["message"]
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"banner signing key: lbk-[0-9a-f]{24}", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)
    assert api.get("/api/v2/fleet/banners/FRA1").json()["template"] == template["template"]   # put back

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0 and "template refused (400)" in blocked.stdout, blocked.stdout
        assert "lbk-" not in blocked.stdout

    def still_works():
        edited = admin_api.request("PUT", "/api/v2/fleet/banners/FRA1",
                                   json={"template": r"\h: maintenance tonight 22:00"})
        assert edited.status_code == 200, edited.text
        assert api.get("/api/v2/fleet/hosts/app-01/banner").json()["lines"] == ["app-01: maintenance tonight 22:00"]

    secure_then_restore(academy, LAB, replay, still_works=still_works)
