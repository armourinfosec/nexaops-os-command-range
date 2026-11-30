"""NexaOps behaves like a business application: pages, roles, registration, no training wording."""
from __future__ import annotations

import re
import uuid

import pytest
import requests

from conftest import ACADEMY, PASSWORD, WEB, csrf_from

OPERATOR_PAGES = ["/dashboard", "/monitoring/hosts", "/monitoring/diagnostics", "/monitoring/dns", "/inventory",
                  "/files", "/files/convert", "/files/process", "/logs", "/logs/digests", "/backups", "/reports",
                  "/reports/generate", "/account"]
ADMIN_PAGES = ["/admin/jobs", "/admin/maintenance", "/admin/settings", "/admin/audit", "/admin/users"]
TRAINING_WORDS = re.compile(r"\b(inject\w*|vulnerab\w*|payload\w*|exploit\w*|CWE-\d+|walkthrough|hint)\b", re.I)


@pytest.mark.parametrize("path", OPERATOR_PAGES)
def test_operator_pages(operator, path):
    r = operator.get(path)
    assert r.status_code == 200, path
    assert "NexaOps" in r.text
    assert not TRAINING_WORDS.search(r.text), f"{path} contains training wording: {TRAINING_WORDS.search(r.text)}"


@pytest.mark.parametrize("path", ADMIN_PAGES)
def test_admin_pages_require_admin(operator, admin, path):
    assert operator.get(path, allow_redirects=False).status_code == 403
    r = admin.get(path)
    assert r.status_code == 200
    assert not TRAINING_WORDS.search(r.text), f"{path} contains training wording"


def test_inventory_detail_and_dashboard_kpis(operator):
    dashboard = operator.get("/dashboard").text
    for label in ("Hosts", "alerts"):
        assert label.lower() in dashboard.lower()
    first = re.search(r'href="(/inventory/\d+)"', operator.get("/inventory").text)
    assert first and operator.get(first.group(1)).status_code == 200


def test_registration_creates_operator():
    s = requests.Session()
    name = f"lab.user{uuid.uuid4().hex[:6]}"
    page = s.get(f"{WEB}/register", timeout=30)
    r = s.post(f"{WEB}/register", data={"full_name": "Lab User", "username": name, "email": f"{name}@example.test",
                                        "password": "Str0ng-Passw0rd!", "password_confirm": "Str0ng-Passw0rd!",
                                        "csrf_token": csrf_from(page.text)}, timeout=30)
    assert r.status_code == 200
    s2 = requests.Session()
    login = s2.get(f"{WEB}/login", timeout=30)
    r = s2.post(f"{WEB}/login", data={"username": name, "password": "Str0ng-Passw0rd!",
                                      "csrf_token": csrf_from(login.text)}, allow_redirects=False, timeout=30)
    assert r.status_code in (302, 303)
    assert s2.get(f"{WEB}/monitoring/diagnostics", timeout=30).status_code == 200


def test_bad_password_rejected():
    s = requests.Session()
    page = s.get(f"{WEB}/login", timeout=30)
    r = s.post(f"{WEB}/login", data={"username": "marcus.chen", "password": PASSWORD + "x",
                                     "csrf_token": csrf_from(page.text)}, allow_redirects=False, timeout=30)
    assert r.status_code == 200 and s.get(f"{WEB}/dashboard", allow_redirects=False, timeout=30).status_code in (302, 303)


# ---------------------------------------------------------------- Armour Infosec brand: academy only
BRAND_WORDS = re.compile(r"armour|infosec", re.I)
NEXAOPS_PATHS = ["/login", "/register", "/dashboard", "/monitoring/hosts", "/monitoring/diagnostics", "/monitoring/dns",
                 "/inventory", "/files", "/logs", "/backups", "/reports", "/account", "/no-such-page"]


def test_nexaops_shows_no_training_brand(operator, admin):
    anonymous = requests.Session()
    pages = [(anonymous, p) for p in ("/login", "/register", "/no-such-page")] + \
        [(operator.s, p) for p in NEXAOPS_PATHS] + [(admin.s, p) for p in ADMIN_PAGES]
    for session, path in pages:
        response = session.get(WEB + path, timeout=30)
        assert not BRAND_WORDS.search(response.text), f"brand text on NexaOps {path}"
        assert not any(BRAND_WORDS.search(f"{k}: {v}") for k, v in response.headers.items()), f"brand header on {path}"
        for icon in re.findall(r'<link[^>]+rel="icon"[^>]*href="([^"]+)"', response.text):
            assert "armour" not in icon.lower() and "shield" not in icon.lower(), f"{path}: {icon}"
    shield = requests.get(f"{ACADEMY}/static/brand/armour-infosec-shield-32.png", timeout=30).content
    for icon_path in ("/favicon.ico", "/static/img/favicon.svg"):
        icon = requests.get(WEB + icon_path, timeout=30)
        assert icon.content != shield and not BRAND_WORDS.search(icon.text or ""), icon_path
    assert requests.get(WEB + "/static/brand/armour-infosec-on-dark-320.png", timeout=30).status_code == 404


def test_academy_pages_show_logo_and_shield():
    for path in ("/", "/labs/basic-diagnostics-separators", "/progress", "/environment", "/docs", "/no-such-page"):
        html = requests.get(ACADEMY + path, timeout=30).text
        assert 'class="brand-logo" src="/static/brand/armour-infosec-on-dark-320.png" alt="Armour Infosec"' in html, path
        assert 'href="/static/brand/armour-infosec-shield-32.png"' in html, path
        assert 'href="/static/brand/armour-infosec-shield-192.png"' in html, path
    for name in ("armour-infosec-on-dark-320.png", "armour-infosec-shield-32.png", "armour-infosec-shield-192.png"):
        response = requests.get(f"{ACADEMY}/static/brand/{name}", timeout=30)
        assert response.status_code == 200 and response.headers["Content-Type"].startswith("image/png"), name
