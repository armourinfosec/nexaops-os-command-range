from __future__ import annotations

import base64
import io

from nexaops.agents import AgentError


def _doc_id(app, name):
    with app.app_context():
        from nexaops.db import query

        return query("SELECT id FROM documents WHERE name = ?", (name,), one=True)["id"]


def test_diagnostics_core_passes_target_verbatim(admin, agents):
    target = "app-01.nexaops.internal; echo hi"
    resp = admin.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": target, "count": "3"})
    assert resp.status_code == 200
    call = agents.last("diagnostics.run")
    assert call["agent"] == "diag" and call["trigger"] == "interactive" and call["user"] == "dana.whitfield"
    assert call["params"] == {"tool": "ping", "target": target, "count": 3}
    assert "PING ok" in resp.text


def test_diagnostics_edge_and_traceroute(admin, agents):
    admin.post("/monitoring/diagnostics", {"probe": "edge", "tool": "traceroute", "target": "10.0.0.1\nid", "count": "2"})
    call = agents.last("diagnostics.run")
    assert call["agent"] == "edge" and call["params"]["tool"] == "traceroute" and call["params"]["target"] == "10.0.0.1\nid"


def test_windows_probe_only_when_configured(app, admin, agents):
    assert "Windows site probe" not in admin.get("/monitoring/diagnostics").text
    agents.urls["win"] = "http://win-probe:8700"
    assert "Windows site probe" in admin.get("/monitoring/diagnostics").text
    admin.post("/monitoring/diagnostics", {"probe": "windows", "tool": "traceroute", "target": "x", "count": "2"})
    call = agents.last("diagnostics.run")
    assert call["agent"] == "win" and call["params"]["tool"] == "tracert"


def test_agent_rejection_is_shown(admin, agents):
    agents.errors[("diag", "diagnostics.run")] = AgentError("Enter a valid host name or IP address.", "rejected")
    resp = admin.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": "bad", "count": "3"})
    assert "Enter a valid host name or IP address." in resp.text


def test_agent_unavailable_is_friendly(admin, agents):
    agents.urls["dns"] = ""
    resp = admin.post("/monitoring/dns", {"hostname": "x", "record_type": "A"})
    assert "not available" in resp.text


def test_dns_lookup(admin, agents):
    resp = admin.post("/monitoring/dns", {"hostname": '"$(whoami)"', "record_type": "MX"})
    assert resp.status_code == 200
    assert agents.last("dns.lookup")["params"] == {"hostname": '"$(whoami)"', "record_type": "MX"}


def test_adhoc_check_and_host_check(admin, agents):
    resp = admin.post("/monitoring/hosts/check", {"address": "db-01.nexaops.internal & sleep 1", "port": "5432"})
    assert resp.status_code == 200 and "Reachable" in resp.text
    assert agents.last("availability.check")["params"] == {"address": "db-01.nexaops.internal & sleep 1", "port": 5432}
    bad = admin.post("/monitoring/hosts/check", {"address": "x", "port": "99999"})
    assert "between 1 and 65535" in bad.text
    agents.responses[("monitor", "availability.check")] = {"reachable": False, "latency_ms": 3001}
    resp = admin.post("/monitoring/hosts/17/check", follow_redirects=True)
    assert agents.last("availability.check")["params"] == {"address": "legacy-erp-01.nexaops.internal", "port": 22}
    assert "did not respond" in resp.text


def test_upload_preserves_names(app, operator):
    for name in ("--checkpoint=1", "--checkpoint-action=exec=sh run.sh", "$(touch x).png", "a b'c.txt"):
        resp = operator.post("/files/upload", {"folder": "Operations", "file": (io.BytesIO(b"data"), name)},
                             content_type="multipart/form-data")
        assert resp.status_code == 302
    with app.app_context():
        from nexaops.db import query

        names = {r["name"] for r in query("SELECT name FROM documents WHERE folder = 'Operations'")}
    assert {"--checkpoint=1", "--checkpoint-action=exec=sh run.sh", "$(touch x).png", "a b'c.txt"} <= names


def test_upload_strips_directories_and_limits_size(app, operator):
    operator.post("/files/upload", {"folder": "Network", "file": (io.BytesIO(b"x"), "../../etc/evil.txt")},
                  content_type="multipart/form-data")
    with app.app_context():
        from nexaops.db import query

        assert query("SELECT 1 FROM documents WHERE name = 'evil.txt' AND folder = 'Network'", one=True)
    big = operator.post("/files/upload", {"folder": "Network", "file": (io.BytesIO(b"x" * (2 * 1024 * 1024 + 10)), "big.bin")},
                        content_type="multipart/form-data", follow_redirects=True)
    assert "larger than 2 MB" in big.text


def test_download_and_delete(app, operator):
    doc = _doc_id(app, "VPN peers.csv")
    resp = operator.get(f"/files/{doc}/download")
    assert resp.status_code == 200 and b"tunnel" in resp.data
    operator.post(f"/files/{doc}/delete")
    assert operator.get(f"/files/{doc}/download").status_code == 404


def test_convert_sends_exact_params_and_stores_output(app, operator, agents):
    doc = _doc_id(app, "Service catalogue.txt")
    resp = operator.post("/files/convert", {"document_id": str(doc), "target_format": "zip",
                                            "compression_level": "6", "save_as": "catalogue.zip -T"},
                         content_type="multipart/form-data")
    assert resp.status_code == 200 and "Conversion complete" in resp.text
    call = agents.last("convert.run")
    assert call["agent"] == "convert"
    p = call["params"]
    assert p["filename"] == "Service catalogue.txt" and p["target_format"] == "zip"
    assert p["compression_level"] == 6 and p["save_as"] == "catalogue.zip -T"
    assert base64.b64decode(p["content_b64"]).startswith(b"SERVICE CATALOGUE")
    with app.app_context():
        from nexaops.db import query

        assert query("SELECT 1 FROM documents WHERE name = 'out.zip' AND folder = 'Operations'", one=True)


def test_convert_failure_shows_log(app, operator, agents):
    agents.responses[("convert", "convert.run")] = {"output_filename": None, "output_b64": None, "size": 0,
                                                    "log": "zip error: Nothing to do!", "exit_code": 12}
    doc = _doc_id(app, "Service catalogue.txt")
    resp = operator.post("/files/convert", {"document_id": str(doc), "target_format": "zip",
                                            "compression_level": "6", "save_as": ""}, content_type="multipart/form-data")
    assert "zip error: Nothing to do!" in resp.text


def test_convert_with_upload(app, operator, agents):
    resp = operator.post("/files/convert", {"file": (io.BytesIO(b"hello"), "notes v2.txt"), "folder": "Security",
                                            "target_format": "gzip", "compression_level": "9", "save_as": ""},
                         content_type="multipart/form-data")
    assert resp.status_code == 200
    assert agents.last("convert.run")["params"]["filename"] == "notes v2.txt"


def test_process_image(app, operator, agents):
    doc = _doc_id(app, "status-board-banner.png")
    resp = operator.post("/files/process", {"document_id": str(doc), "operation": "resize", "width": "320",
                                            "height": "200"}, content_type="multipart/form-data")
    assert resp.status_code == 200
    p = agents.last("media.process")["params"]
    assert p["filename"] == "status-board-banner.png" and p["operation"] == "resize"
    assert p["width"] == 320 and p["height"] == 200
    assert base64.b64decode(p["content_b64"]).startswith(b"\x89PNG")


def test_process_upload_keeps_name(app, operator, agents):
    name = '$(touch nexaops-proof).png'
    operator.post("/files/process", {"file": (io.BytesIO(b"\x89PNG"), name), "operation": "thumbnail",
                                     "width": "128", "height": "128"}, content_type="multipart/form-data")
    assert agents.last("media.process")["params"]["filename"] == name


def test_log_search(operator, agents):
    resp = operator.get("/logs?keyword=error;id&source=auth&limit=25")
    assert resp.status_code == 200 and "error connecting" in resp.text
    assert agents.last("logs.search")["params"] == {"keyword": "error;id", "source": "auth", "limit": 25}


def test_digest_rules_saved_without_agent_call_and_queued(app, operator, agents):
    pattern = "x' /dev/null; whoami; echo '"
    resp = operator.post("/logs/digests", {"name": "Custom", "source": "auth", "pattern": pattern,
                                           "severity": "high", "enabled": "on"})
    assert resp.status_code == 302
    assert agents.last("digest.run") is None
    bad = operator.post("/logs/digests", {"name": "Bad", "source": "auth", "pattern": "(unclosed",
                                          "severity": "high", "enabled": "on"})
    assert bad.status_code == 400 and "not a valid regular expression" in bad.text
    operator.post("/logs/digests/run")
    with app.app_context():
        from nexaops.db import query

        assert query("SELECT pattern FROM log_digest_rules WHERE name = 'Custom'", one=True)["pattern"] == pattern
        run = query("SELECT * FROM job_runs WHERE status = 'queued'", one=True)
        assert run["triggered_by"] == "marcus.chen"


def test_backup_run_sends_folder_files(app, operator, agents):
    operator.post("/files/upload", {"folder": "Operations", "file": (io.BytesIO(b"id"), "--checkpoint=1")},
                  content_type="multipart/form-data")
    resp = operator.post("/backups/1/run", follow_redirects=True)
    assert resp.status_code == 200 and "completed" in resp.text
    p = agents.last("backup.run")["params"]
    assert p["set_name"] == "Operations share" and p["folder"] == "Operations"
    names = [f["name"] for f in p["files"]]
    assert "--checkpoint=1" in names and "Service catalogue.txt" in names
    assert operator.get("/backups/archives/operations-20261130-101500.tar.gz").status_code == 200
    assert agents.last("backup.download")["params"] == {"archive_name": "operations-20261130-101500.tar.gz"}


def test_reports_generate_and_download(app, operator, agents):
    title = "Weekly ' ; id > x.txt ; echo '"
    resp = operator.post("/reports/generate", {"report_type": "availability", "period_from": "2026-11-01",
                                               "period_to": "2026-11-29", "title": title})
    assert resp.status_code == 302
    assert agents.last("reports.generate")["params"] == {
        "report_type": "availability", "period_from": "2026-11-01", "period_to": "2026-11-29", "title": title,
        "requested_by": "marcus.chen"}
    resp = operator.get("/reports/files/exfil.txt")
    assert resp.status_code == 200 and resp.data == b"REPORT\n"
    assert agents.last("reports.download")["params"] == {"filename": "exfil.txt"}
    assert "RPT-20261130-0042.txt" in operator.get("/reports?tab=archive").text


def test_reports_rejected_title(operator, agents):
    agents.errors[("report", "reports.generate")] = AgentError("Title contains unsupported characters.", "rejected")
    resp = operator.post("/reports/generate", {"report_type": "incidents", "period_from": "2026-11-01",
                                               "period_to": "2026-11-29", "title": "$(id)"})
    assert "Title contains unsupported characters." in resp.text


def test_admin_job_weak_target_check_and_run_now(app, admin):
    resp = admin.post("/admin/jobs/new", {"name": "Audit DMZ", "targets": "web-01.nexaops.internal;id;#\nvpn-01.nexaops.internal",
                                          "ports": "22, 443", "interval_minutes": "60", "enabled": "on"})
    assert resp.status_code == 302
    bad = admin.post("/admin/jobs/new", {"name": "Bad", "targets": ";id", "ports": "22", "interval_minutes": "60"})
    assert "Not a valid host name" in bad.text
    with app.app_context():
        from nexaops.db import query

        job = query("SELECT * FROM scheduled_jobs WHERE name = 'Audit DMZ'", one=True)
        assert job["targets"] == "web-01.nexaops.internal;id;#\nvpn-01.nexaops.internal" and job["ports"] == "22,443"
    admin.post(f"/admin/jobs/{job['id']}/run")
    with app.app_context():
        from nexaops.db import query

        assert query("SELECT status FROM job_runs WHERE job_id = ?", (job["id"],), one=True)["status"] == "queued"


def test_maintenance_passes_service(admin, agents):
    resp = admin.post("/admin/maintenance", {"task": "rotate_logs", "service": "nginx;{uname,-a}", "retention_days": "14"})
    assert resp.status_code == 200 and "Log rotation completed" in resp.text
    assert agents.last("maintenance.run")["params"] == {"task": "rotate_logs", "service": "nginx;{uname,-a}",
                                                        "retention_days": 14}


def test_settings_and_users(app, admin):
    admin.post("/admin/settings", {"org_name": "NexaOps EU", "support_email": "ops@nexaops.example", "timezone": "UTC",
                                   "default_signup_role": "Viewer", "session_timeout_minutes": "480",
                                   "audit_retention_days": "365", "poll_interval_minutes": "5",
                                   "smtp_relay": "mail-01.nexaops.internal:25", "maintenance_window": "Sun"})
    assert "NexaOps EU" in admin.get("/dashboard").text
    resp = admin.post("/admin/users", {"full_name": "New Person", "username": "new.person",
                                       "email": "new@nexaops.example", "role": "Operator"})
    assert "Temporary password for" in resp.text
    with app.app_context():
        from nexaops.db import query

        uid = query("SELECT id FROM users WHERE username = 'new.person'", one=True)["id"]
    admin.post(f"/admin/users/{uid}/role", {"role": "Administrator"})
    admin.post(f"/admin/users/{uid}/status")
    with app.app_context():
        from nexaops.db import query

        u = query("SELECT role, status FROM users WHERE id = ?", (uid,), one=True)
        assert u["role"] == "Administrator" and u["status"] == "disabled"


def test_alert_acknowledge(admin):
    resp = admin.post("/monitoring/alerts/1/acknowledge", follow_redirects=True)
    assert "Alert acknowledged." in resp.text
