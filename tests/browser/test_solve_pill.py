"""The app's "✓ Solve messages On | Off" pill shows on the app's first launch only (templates/solve-notification.md).

One fresh browser (a new profile) opens NexaOps through the gateway, as a learner does:

* the tab that first opens the app shows the pill on every one of its pages (first page, after sign-in, a
  reload, another page);
* a tab opened after it shows no pill;
* with the switch On, a solve still shows the toast and the banner in that later tab.

Two more fresh browsers pick On or Off in the pill with the mouse: the pick sets the switch and the pill goes, and
it stays gone on that tab's reloads and other pages. After On, a solve still shows the toast and the banner.
"""
from __future__ import annotations

import html
import os
import re
import time

import pytest
import requests

from chromium import Browser

APP = os.environ.get("GATEWAY_APP_URL", "http://gateway:8480").rstrip("/")
WEB = os.environ.get("WEB_URL", "http://web:8000").rstrip("/")
ACADEMY = os.environ.get("ACADEMY_URL", "http://academy:8100").rstrip("/")
PASSWORD = os.environ.get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026")
LAB = "basic-diagnostics-separators"
TITLE = "Network diagnostics: command separators"

# What notify.js has drawn, read from its two shadow-root hosts.
STATE = """(() => {
  const roots = ['solve-notify-banner', 'solve-notify'].map(t => document.querySelector(t))
    .filter(Boolean).map(h => h.shadowRoot).filter(Boolean);
  const q = sel => roots.flatMap(r => [...r.querySelectorAll(sel)]);
  const banner = q('.banner')[0];
  return {ready: roots.length === 2, pill: q('.pill').length,
          buttons: q('.pill-btn').map(b => b.textContent + ':' + b.getAttribute('aria-pressed')),
          banner: banner && !banner.hidden ? banner.textContent.replace(/\\s+/g, ' ').trim() : null,
          toasts: q('.toast').map(t => t.textContent.replace(/\\s+/g, ' ').trim())};
})()"""


SOLVED = f"""(() => {{ const s = {STATE}; return s.banner && s.banner.includes({TITLE!r})
  && s.toasts.some(t => t.includes({TITLE!r})) ? s : null; }})()"""


def pill_button(label: str) -> str:
    """JS for the pill's On or Off button, inside the script's shadow root."""
    return (f"[...(document.querySelector('solve-notify')?.shadowRoot?.querySelectorAll('.pill-btn') || [])]"
            f".find(b => b.textContent === {label!r})")


def drawn(tab) -> dict:
    tab.wait_for(f"({STATE}).ready")
    return tab.eval(STATE)


def in_app() -> bool:
    return requests.get(f"{APP}/__solve/settings", timeout=10).json()["in_app"]


def set_in_app(value: bool):
    reply = requests.post(f"{APP}/__solve/settings", json={"in_app": value}, timeout=10)
    assert reply.status_code == 204, reply.status_code


def wait_in_app(value: bool, timeout: float = 10) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline and in_app() is not value:
        time.sleep(0.2)
    return in_app()


def sign_in(tab):
    tab.goto(f"{APP}/login")
    drawn(tab)
    tab.submit("(() => { const f = document.querySelector('form [name=username]').form;"
               f" f.username.value = 'marcus.chen'; f.password.value = {PASSWORD!r}; f.submit(); }})()")
    assert tab.eval("location.pathname") == "/dashboard"


def _csrf(page: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', page) or \
        re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match, "no CSRF token on page"
    return html.unescape(match.group(1))


def _fresh_lab():
    """Vulnerable build, freshly reset from the Academy: no earlier solve of the lab is replayed."""
    academy = requests.Session()
    token = _csrf(academy.get(f"{ACADEMY}/labs/{LAB}", timeout=30).text)
    academy.post(f"{ACADEMY}/labs/{LAB}/mode", data={"mode": "vulnerable", "csrf_token": token}, timeout=30)
    reset = academy.post(f"{ACADEMY}/labs/{LAB}/reset", data={"csrf_token": token}, timeout=90)
    assert reset.status_code == 200 and "Lab environment reset" in reset.text


def _solve_lab():
    """The learner's exploit for lab 1, sent straight to NexaOps (not through the gateway)."""
    nexaops = requests.Session()
    login = nexaops.get(f"{WEB}/login", timeout=30)
    nexaops.post(f"{WEB}/login", data={"username": "marcus.chen", "password": PASSWORD, "csrf_token": _csrf(login.text)},
                 timeout=30)
    token = _csrf(nexaops.get(f"{WEB}/monitoring/diagnostics", timeout=30).text)
    page = nexaops.post(f"{WEB}/monitoring/diagnostics", data={"probe": "core", "tool": "ping", "count": "1",
                                                               "target": "127.0.0.1; whoami", "csrf_token": token},
                        timeout=60)
    assert "svc-agent" in page.text


@pytest.fixture(scope="module")
def browser():
    _fresh_lab()
    assert requests.get(f"{APP}/__solve/settings", timeout=10).json() == {"in_app": True}
    chromium = Browser()
    yield chromium
    chromium.close()


@pytest.fixture(scope="module")
def first_tab(browser):
    return browser.new_tab()


@pytest.fixture(scope="module")
def later_tab(browser, first_tab):
    return browser.new_tab()


def test_pill_shows_on_every_page_of_the_first_launch(first_tab):
    first_tab.goto(f"{APP}/login")                                   # the app's first page in this browser
    state = drawn(first_tab)
    assert state["pill"] == 1 and state["buttons"] == ["On:true", "Off:false"]
    first_tab.submit("(() => { const f = document.querySelector('form [name=username]').form;"
                     f" f.username.value = 'marcus.chen'; f.password.value = {PASSWORD!r}; f.submit(); }})()")
    assert first_tab.eval("location.pathname") == "/dashboard"
    assert drawn(first_tab)["pill"] == 1                             # a second page in that tab
    first_tab.reload()
    assert drawn(first_tab)["pill"] == 1                             # a reload
    first_tab.goto(f"{APP}/inventory")
    assert drawn(first_tab)["pill"] == 1                             # another page
    assert first_tab.eval("localStorage.getItem('solve-notify:launched')")
    assert first_tab.eval("sessionStorage.getItem('solve-notify:first-launch')") == "1"


def test_a_tab_opened_after_the_first_launch_shows_no_pill(later_tab):
    later_tab.goto(f"{APP}/dashboard")                               # signed in already (same browser)
    assert later_tab.eval("location.pathname") == "/dashboard"
    assert drawn(later_tab)["pill"] == 0
    assert later_tab.eval("sessionStorage.getItem('solve-notify:first-launch')") is None
    later_tab.reload()
    assert drawn(later_tab)["pill"] == 0


def test_a_solve_still_shows_the_toast_and_banner_in_the_later_tab(later_tab):
    assert requests.get(f"{APP}/__solve/settings", timeout=10).json() == {"in_app": True}
    _solve_lab()
    state = later_tab.wait_for(SOLVED, timeout=25)
    assert "Congratulations, you solved the lab!" in state["banner"]
    assert state["pill"] == 0                                        # still no pill in this tab


# ------------------------------------------------------------------ picking On or Off in the pill
@pytest.fixture
def fresh_browser():
    """Another new browser profile; the switch is back On (the range's start value) afterwards."""
    chromium = Browser()
    yield chromium
    chromium.close()
    set_in_app(True)


def test_off_in_the_pill_sets_the_switch_off_and_the_pill_goes(fresh_browser):
    set_in_app(True)
    tab = fresh_browser.new_tab()
    tab.goto(f"{APP}/login")                                         # first launch in this browser
    state = drawn(tab)
    assert state["pill"] == 1 and state["buttons"] == ["On:true", "Off:false"]
    tab.click(pill_button("Off"))
    tab.wait_for(f"({STATE}).pill === 0")                            # the pill goes at once
    assert wait_in_app(False) is False                               # GET /__solve/settings: in_app false
    assert tab.eval("sessionStorage.getItem('solve-notify:first-launch')") is None
    assert tab.eval("localStorage.getItem('solve-notify:launched')")
    tab.reload()
    assert drawn(tab)["pill"] == 0                                   # stays gone after a reload
    sign_in(tab)
    assert drawn(tab)["pill"] == 0                                   # and on the tab's other pages
    tab.goto(f"{APP}/inventory")
    assert drawn(tab)["pill"] == 0
    assert in_app() is False


def test_on_in_the_pill_sets_the_switch_on_the_pill_goes_and_a_solve_still_shows(fresh_browser):
    _fresh_lab()                                                     # no earlier solve to replay
    set_in_app(False)                                                # so that On is a real change
    tab = fresh_browser.new_tab()
    sign_in(tab)                                                     # first launch: login, then dashboard
    state = drawn(tab)
    assert state["pill"] == 1 and state["buttons"] == ["On:false", "Off:true"]
    tab.click(pill_button("On"))
    tab.wait_for(f"({STATE}).pill === 0")
    assert wait_in_app(True) is True                                 # GET /__solve/settings: in_app true
    assert tab.eval("sessionStorage.getItem('solve-notify:first-launch')") is None
    tab.reload()
    state = drawn(tab)
    assert state["pill"] == 0 and state["banner"] is None and state["toasts"] == []
    _solve_lab()
    state = tab.wait_for(SOLVED, timeout=25)                        # toast and banner, no pill
    assert "Congratulations, you solved the lab!" in state["banner"]
    assert state["pill"] == 0
