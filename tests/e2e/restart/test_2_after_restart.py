"""Run by ./nexaops test after it restarted the academy: the switch is still Off, then back On."""
import os
import time

import requests

GATEWAY_APP = os.environ.get("GATEWAY_APP_URL", "http://gateway:8480").rstrip("/")
GATEWAY_ACADEMY = os.environ.get("GATEWAY_ACADEMY_URL", "http://gateway:8490").rstrip("/")


def _settings(origin):
    for _ in range(30):  # the academy may still be starting behind the gateway
        try:
            r = requests.get(f"{origin}/__solve/settings", timeout=5)
            if r.status_code == 200:
                return r.json()
        except requests.RequestException:
            pass
        time.sleep(1)
    raise AssertionError("academy did not come back after the restart")


def test_switch_survived_the_restart():
    assert _settings(GATEWAY_ACADEMY) == {"in_app": False}
    assert _settings(GATEWAY_APP) == {"in_app": False}
    assert requests.post(f"{GATEWAY_APP}/__solve/settings", json={"in_app": True}, timeout=10).status_code == 204
    assert _settings(GATEWAY_ACADEMY) == {"in_app": True}
