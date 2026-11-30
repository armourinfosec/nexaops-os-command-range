from __future__ import annotations

import re

from conftest import PASSWORD, Session, csrf_from

ADMIN_PAGES = [
    "/dashboard", "/monitoring/hosts", "/monitoring/diagnostics", "/monitoring/dns", "/monitoring/alerts",
    "/inventory", "/inventory/1", "/inventory/24", "/files", "/files?folder=Media", "/files/convert", "/files/process",
    "/logs", "/logs/digests", "/logs/digests/1/edit", "/logs/digests/runs/1", "/backups", "/backups/runs/1",
    "/reports", "/reports?tab=archive", "/reports/generate", "/admin/jobs", "/admin/jobs/new", "/admin/jobs/1",
    "/admin/jobs/1/edit", "/admin/jobs/2/edit", "/admin/maintenance", "/admin/settings", "/admin/audit",
    "/admin/users", "/account", "/search?q=db",
]
VIEWER_PAGES = ["/dashboard", "/monitoring/hosts", "/monitoring/alerts", "/inventory", "/inventory/3", "/reports",
                "/account", "/search?q=app"]
FORBIDDEN_WORDS = ("inject", "vulnerab", "exploit", "payload", "hint", "training lab", "walkthrough", "ctf")


def test_login_and_logout(app):
    s = Session(app.test_client())
    resp = s.login()
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/dashboard")
    assert s.get("/dashboard").status_code == 200
    s.post("/logout")
    assert s.get("/dashboard").status_code == 302


def test_login_failure_is_audited(app, admin):
    c = app.test_client()
    token = csrf_from(c.get("/login").text)
    resp = c.post("/login", data={"username": "marcus.chen", "password": "wrong", "csrf_token": token})
    assert resp.status_code == 200 and "incorrect" in resp.text
    assert "auth.login_failed" in admin.get("/admin/audit?action=auth").text


def test_disabled_account_cannot_sign_in(app):
    c = app.test_client()
    token = csrf_from(c.get("/login").text)
    resp = c.post("/login", data={"username": "grace.liu", "password": "x", "csrf_token": token})
    assert resp.status_code == 200


def test_register_creates_operator(app):
    c = app.test_client()
    token = csrf_from(c.get("/register").text)
    resp = c.post("/register", data={"full_name": "Jamie Rivera", "username": "jamie.rivera",
                                     "email": "jamie@nexaops.example", "password": "a-long-password",
                                     "password_confirm": "a-long-password", "csrf_token": token})
    assert resp.status_code == 302
    page = c.get("/dashboard")
    assert "Jamie Rivera" in page.text and "Operator" in page.text
    assert c.get("/monitoring/diagnostics").status_code == 200
    assert c.get("/admin/jobs").status_code == 403


def test_register_validation(app):
    c = app.test_client()
    token = csrf_from(c.get("/register").text)
    resp = c.post("/register", data={"full_name": "X", "username": "marcus.chen", "email": "nope",
                                     "password": "short", "password_confirm": "short", "csrf_token": token})
    assert resp.status_code == 200
    assert "already taken" in resp.text and "valid email" in resp.text


def test_csrf_required(app, admin, agents):
    resp = admin.client.post("/monitoring/dns", data={"hostname": "x", "record_type": "A"})
    assert resp.status_code == 303
    assert agents.last("dns.lookup") is None


def test_roles(viewer, operator):
    assert viewer.get("/monitoring/diagnostics").status_code == 403
    assert viewer.get("/files").status_code == 403
    assert operator.get("/monitoring/diagnostics").status_code == 200
    assert operator.get("/admin/jobs").status_code == 403
    assert operator.get("/admin/maintenance").status_code == 403


def test_every_admin_page_renders(admin):
    for path in ADMIN_PAGES:
        resp = admin.get(path)
        assert resp.status_code == 200, path
        lowered = resp.text.lower()
        for word in FORBIDDEN_WORDS:
            assert word not in lowered, (path, word)


def test_viewer_pages_render(viewer):
    for path in VIEWER_PAGES:
        assert viewer.get(path).status_code == 200, path


def test_login_page_identifies_environment(app):
    text = app.test_client().get("/login").text
    assert "Local training environment — all data is synthetic." in text


def test_unknown_page_404(admin):
    assert admin.get("/does-not-exist").status_code == 404


def test_healthz(app):
    assert app.test_client().get("/healthz").json["ok"] is True


def test_seed_data(app):
    with app.app_context():
        from nexaops.db import query

        assert query("SELECT COUNT(*) AS n FROM users", one=True)["n"] == 12
        assert query("SELECT COUNT(*) AS n FROM hosts", one=True)["n"] == 24
        assert query("SELECT COUNT(*) AS n FROM sites", one=True)["n"] == 4
        assert query("SELECT COUNT(*) AS n FROM host_checks", one=True)["n"] > 5000
        assert query("SELECT COUNT(*) AS n FROM documents WHERE size > 0", one=True)["n"] == 16
        jobs = {r["job_type"] for r in query("SELECT job_type FROM scheduled_jobs")}
        assert jobs == {"port_audit", "log_digest", "backup", "availability_poll"}
        audit = query("SELECT targets, ports FROM scheduled_jobs WHERE job_type = 'port_audit'", one=True)
        assert audit["targets"].splitlines() == ["web-01.nexaops.internal", "web-02.nexaops.internal",
                                                 "vpn-01.nexaops.internal"]
        assert audit["ports"] == "22,443"


def test_known_account_password(app):
    s = Session(app.test_client())
    assert s.login("marcus.chen", PASSWORD).status_code == 302
    s2 = Session(app.test_client())
    assert s2.login("priya.nair", PASSWORD).status_code == 200  # random password


def test_meta_csrf_present(admin):
    assert re.search(r'name="csrf-token" content="[^"]+"', admin.get("/dashboard").text)
