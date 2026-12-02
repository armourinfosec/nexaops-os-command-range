"""Solve notification (templates/solve-notification.md), through the gateway, as a learner's browser sees it.

The gateway publishes NexaOps (gateway:8480) and the Academy (gateway:8490). /__solve/ is served on both origins
by the Academy, and the gateway adds the shared notify.js to every NexaOps HTML page. A solve is announced from
the Academy's 3 s server-side check, so it reaches the stream with no Academy page open.
"""
from __future__ import annotations

import os
import queue
import re
import time
from pathlib import Path

import pytest
import requests

from conftest import CONTROL_TOKEN, WEB
from solve_stream import SolveStream

GATEWAY_APP = os.environ.get("GATEWAY_APP_URL", "http://gateway:8480").rstrip("/")
GATEWAY_ACADEMY = os.environ.get("GATEWAY_ACADEMY_URL", "http://gateway:8490").rstrip("/")
SHARED = Path("/opt/e2e-shared/solve")
SCRIPT_TAG = '<script src="/__solve/notify.js" data-surface="app" defer></script>'
LAB = "basic-diagnostics-separators"
LAB_TITLE = "Network diagnostics: command separators"


def settings(origin: str) -> dict:
    r = requests.get(f"{origin}/__solve/settings", timeout=10)
    assert r.status_code == 200 and r.headers["Content-Type"].startswith("application/json")
    return r.json()


def post_settings(origin: str, body, content_type="application/json"):
    data = body if isinstance(body, (str, bytes)) else __import__("json").dumps(body)
    return requests.post(f"{origin}/__solve/settings", data=data, headers={"Content-Type": content_type}, timeout=10)


# ------------------------------------------------------------------------------------------- the switch
def test_settings_start_on_and_change_only_with_json():
    assert settings(GATEWAY_APP) == {"in_app": True}
    assert settings(GATEWAY_ACADEMY) == {"in_app": True}
    # A plain form (what another site could send) is refused and changes nothing.
    form = requests.post(f"{GATEWAY_APP}/__solve/settings", data={"in_app": "false"}, timeout=10)
    assert form.status_code == 415
    assert settings(GATEWAY_APP) == {"in_app": True}
    assert post_settings(GATEWAY_APP, {"in_app": "no"}).status_code == 400
    assert post_settings(GATEWAY_APP, {"other": True}).status_code == 400
    # A JSON POST from the app's pill changes it for both origins; the Academy's control changes it back.
    assert post_settings(GATEWAY_APP, {"in_app": False}).status_code == 204
    assert settings(GATEWAY_ACADEMY) == {"in_app": False}
    assert post_settings(GATEWAY_ACADEMY, {"in_app": True}).status_code == 204
    assert settings(GATEWAY_APP) == {"in_app": True}


def test_settings_change_reaches_open_streams():
    stream = SolveStream(f"{GATEWAY_APP}/__solve/events")
    try:
        assert stream.next(10) == ("settings", {"in_app": True})
        assert post_settings(GATEWAY_ACADEMY, {"in_app": False}).status_code == 204
        deadline = time.time() + 10
        while time.time() < deadline:
            name, data = stream.next(10)
            if name == "settings":
                assert data == {"in_app": False}
                break
        else:
            pytest.fail("settings change did not reach the stream")
    finally:
        stream.close()
        post_settings(GATEWAY_ACADEMY, {"in_app": True})


def test_unknown_solve_paths_are_404():
    for origin in (GATEWAY_APP, GATEWAY_ACADEMY):
        assert requests.get(f"{origin}/__solve/nope", timeout=10).status_code == 404
        assert requests.post(f"{origin}/__solve/notify.js", timeout=10).status_code == 404


# ------------------------------------------------------------------------------------------- shared files
@pytest.mark.parametrize("name,ctype", [("notify.js", "text/javascript"), ("notify.css", "text/css")])
def test_shared_files_are_served_byte_for_byte(name, ctype):
    expected = (SHARED / name).read_bytes()
    for origin in (GATEWAY_APP, GATEWAY_ACADEMY):
        r = requests.get(f"{origin}/__solve/{name}", timeout=10)
        assert r.status_code == 200 and r.content == expected, origin
        assert r.headers["Content-Type"].startswith(ctype)
        assert r.headers.get("Cache-Control") == "no-cache"


# ------------------------------------------------------------------------------------------- the gateway
def test_app_html_pages_get_the_script_and_keep_their_headers():
    direct = requests.get(f"{WEB}/login", timeout=10)
    through = requests.get(f"{GATEWAY_APP}/login", timeout=10)
    assert through.status_code == 200
    body = through.text
    assert body.count(SCRIPT_TAG) == 1
    assert body.rstrip().endswith(SCRIPT_TAG + "</body>\n</html>") or re.search(
        re.escape(SCRIPT_TAG) + r"</body>\s*</html>\s*$", body), body[-300:]
    assert SCRIPT_TAG not in direct.text, "the app itself never carries the script"
    # The app's own security headers (it sends no Content-Security-Policy) pass through unchanged.
    for header in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"):
        assert through.headers.get(header) == direct.headers.get(header), header


def test_json_and_other_responses_pass_unchanged():
    direct = requests.get(f"{WEB}/healthz", timeout=10)
    through = requests.get(f"{GATEWAY_APP}/healthz", timeout=10)
    assert through.headers["Content-Type"].startswith("application/json")
    assert through.content == direct.content and b"__solve" not in through.content
    css = requests.get(f"{GATEWAY_APP}/static/css/nexaops.css", timeout=10)
    assert css.status_code == 200 and b"__solve" not in css.content


def test_academy_pages_load_the_script():
    page = requests.get(f"{GATEWAY_ACADEMY}/labs/{LAB}", timeout=10).text
    assert f'<script src="/__solve/notify.js" data-surface="academy" data-lab="{LAB}" defer></script>' in page
    assert 'data-solve-switch' in page and 'data-solve-desktop' in page


# ------------------------------------------------------------------------------------------- a solve
def _agent_control(path: str, method: str = "GET"):
    r = requests.request(method, f"http://agent-diag:8700/v1/control/{path}",
                         headers={"X-Lab-Control-Token": CONTROL_TOKEN}, json={} if method == "POST" else None, timeout=30)
    r.raise_for_status()
    return r.json()


def test_solve_reaches_the_stream_with_no_academy_page_open(operator):
    # Fresh lab, vulnerable build, reset directly at the worker: no Academy page or Academy API is involved.
    requests.post("http://agent-diag:8700/v1/control/mode", json={"mode": "vulnerable"},
                  headers={"X-Lab-Control-Token": CONTROL_TOKEN}, timeout=30).raise_for_status()
    _agent_control("reset", "POST")
    stream = SolveStream(f"{GATEWAY_APP}/__solve/events", host_header="127.0.0.1:8480")
    try:
        assert stream.next(10) == ("settings", {"in_app": True})
        replayed = []
        while True:  # replayed solves of the last 10 minutes (earlier tests solve this lab too)
            try:
                name, data = stream.next(2)
            except queue.Empty:
                break
            if name == "solved":
                replayed.append(data)
        before = max([e["generation"] for e in replayed if e["lab"] == LAB] or [0])

        # The learner solves lab 1 in NexaOps; nobody opens the Academy.
        page = operator.post("/monitoring/diagnostics", data={"probe": "core", "tool": "ping",
                                                              "target": "127.0.0.1; whoami", "count": "1"})
        assert "svc-agent" in page.text

        deadline = time.time() + 20
        event = None
        while time.time() < deadline and event is None:
            try:
                name, data = stream.next(max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if name == "solved" and data["lab"] == LAB and data["generation"] > before:
                event = data
        assert event, "the solve did not reach /__solve/events within 20 s"
        assert set(event) == {"lab", "title", "generation", "solved_at", "academy_url"}
        assert event["title"] == LAB_TITLE
        assert isinstance(event["generation"], int) and event["generation"] > before   # a new reset, a new generation
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", event["solved_at"])
        # The Academy link follows the address the request came in on (the Host the learner used).
        assert event["academy_url"] == f"http://127.0.0.1:8490/labs/{LAB}"
    finally:
        stream.close()

    # A page opened just after the solve still hears about it, on its own address.
    late = SolveStream(f"{GATEWAY_ACADEMY}/__solve/events", host_header="192.0.2.7:8490")
    try:
        events = []
        while True:
            try:
                events.append(late.next(3))
            except queue.Empty:
                break
        solved = [data for name, data in events if name == "solved" and data["lab"] == LAB]
        assert solved and solved[-1]["generation"] == event["generation"]
        assert solved[-1]["academy_url"] == f"http://192.0.2.7:8490/labs/{LAB}"
    finally:
        late.close()
