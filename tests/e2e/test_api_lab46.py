"""Lab 46 rest-config-bundle-v1-chain, end to end through the NexaOps port (the gateway) with the operator's API key.

Resets the lab in vulnerable mode, checks the v2 presets, the SOAP download channel and the retired v1 endpoint
(documented only in the v1 reference) with its path check, then runs the walkthrough's solution script
(labs/rest-config-bundle-v1-chain/solve.py) — v2 preset, SOAP FetchBundle, v1 paths with -C<dir>, SOAP FetchBundle
— which prints the signing key and solves the lab. Replays it against the secure build (it must fail there) and
leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "rest-config-bundle-v1-chain"
NS = "urn:nexaops:agent:configbundles:v1"


def test_lab46_rest_config_bundle_v1_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    def v1(paths):
        return api.post("/api/v1/config/bundles", json={"paths": paths}, auth=False, headers={"X-API-Key": api.key})

    preset = api.post("/api/v2/config/bundles", json={"preset": "nginx"})
    assert preset.status_code == 201 and preset.json()["id"] == "CB-1001"
    assert api.post("/api/v2/config/bundles", json={"preset": "nginx", "paths": ["x"]}).status_code == 422
    fetched = api.soap("ConfigBundles", NS, "<t:FetchBundle><bundleId>CB-1001</bundleId></t:FetchBundle>",
                       action=f"{NS}/FetchBundle")
    assert fetched.status_code == 200 and "<item>nginx/nginx.conf</item>" in fetched.text
    v2_spec = api.get("/api/openapi.json", auth=False).json()
    v1_spec = api.get("/api/v1/openapi.json", auth=False).json()
    assert "/v1/config/bundles" not in v2_spec["paths"]
    assert v1_spec["paths"]["/v1/config/bundles"]["post"]["deprecated"] is True
    legacy = v1(["haproxy/haproxy.cfg"])
    assert legacy.status_code == 201 and legacy.headers["Deprecation"] == "true"
    for path in ("/srv/agent/conf/bundle-signing.key", "../conf/bundle-signing.key"):
        assert v1([path]).json()["error"]["message"].startswith("Paths must be relative to the configuration root")
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "signing key file: /srv/agent/conf/bundle-signing.key" in proc.stdout
    assert re.search(r"bundle signing key of bundle-api-01: bsk-[0-9a-f]{24}", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "v1 refused the paths" in blocked.stdout and "Unknown configuration path" in blocked.stdout
        assert "bsk-" not in blocked.stdout

    def still_works():
        assert api.post("/api/v2/config/bundles", json={"preset": "agent"}).status_code == 201
        assert v1(["nginx/sites"]).status_code == 201

    secure_then_restore(academy, LAB, replay, still_works=still_works)
