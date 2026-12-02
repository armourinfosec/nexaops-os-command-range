"""Run by ./nexaops test before it restarts the academy: switch solve messages Off."""
import os

import requests

GATEWAY_ACADEMY = os.environ.get("GATEWAY_ACADEMY_URL", "http://gateway:8490").rstrip("/")


def test_switch_off_before_restart():
    r = requests.post(f"{GATEWAY_ACADEMY}/__solve/settings", json={"in_app": False}, timeout=10)
    assert r.status_code == 204
    assert requests.get(f"{GATEWAY_ACADEMY}/__solve/settings", timeout=10).json() == {"in_app": False}
