"""Lab 54 soap-backup-catalog-label-chain, end to end through the NexaOps port (the gateway).

Checks the way in (an annotated catalog is out of date and GetCatalog's fault names the administrators' rebuild
route, which refuses the operator), runs the walkthrough's solution script — a $( ) label stored as the operator,
the rebuild with the administrator's key from My account, GetCatalog — and waits for the solve. Then runs the
script against the secure build, where it must fail without solving, checks that labels and rebuilds still work,
and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "soap-backup-catalog-label-chain"
NS = "urn:nexaops:agent:backupcatalog:v1"
REBUILD = "/api/v2/admin/backup-catalog/rebuild"
DETAIL = "The catalog is rebuilt nightly or by an administrator (POST /api/v2/admin/backup-catalog/rebuild)."


def annotate(api, set_id: str, label: str):
    return api.soap("BackupCatalog", NS, f"<t:AnnotateBackupSet><t:setId>{set_id}</t:setId><t:label>{label}"
                                         "</t:label></t:AnnotateBackupSet>", action=f"{NS}/AnnotateBackupSet")


def get_catalog(api):
    return api.soap("BackupCatalog", NS, "<t:GetCatalog/>", action=f"{NS}/GetCatalog")


def test_lab54_soap_backup_catalog_label_chain(api, admin_api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    sets = api.soap("BackupCatalog", NS, "<t:ListBackupSets/>", action=f"{NS}/ListBackupSets")
    assert sets.status_code == 200 and "<id>BS-1004</id>" in sets.text, sets.text
    current = get_catalog(api)
    assert current.status_code == 200 and "<item>BS-1002  PostgreSQL dumps db-01 and db-02</item>" in current.text
    refused = annotate(api, "BS-1001", "Ops shares; id")
    assert refused.status_code == 500 and "may not contain" in refused.text, refused.text
    noted = annotate(api, "BS-1003", "Core switch configs (ask network team)")
    assert noted.status_code == 200 and "<catalogStale>true</catalogStale>" in noted.text, noted.text
    stale = get_catalog(api)
    assert stale.status_code == 500 and DETAIL in stale.text, stale.text
    denied = api.post(REBUILD)
    assert denied.status_code == 403
    assert denied.json()["error"]["message"] == "Rebuilding the backup catalog is an administrator task."
    spec = api.get("/api/openapi.json", auth=False).json()["paths"]
    assert spec["/v2/admin/backup-catalog/rebuild"]["post"]["tags"] == ["Administration"]
    built = admin_api.post(REBUILD)
    assert built.status_code == 200 and built.json()["sets"] == 4, built.text
    assert "<item>BS-1003  Core switch configs (ask network team)</item>" in get_catalog(api).text
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"backup catalog signing key: bck-[0-9a-f]{24}", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)
    assert "<item>BS-1001  Operations file shares (files-01)</item>" in get_catalog(api).text   # put back

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0 and "label refused: label may contain" in blocked.stdout, blocked.stdout
        assert "bck-" not in blocked.stdout

    def still_works():
        labelled = annotate(api, "BS-1004", "mon-01 dashboards (ask the NOC)")
        assert labelled.status_code == 200, labelled.text
        assert admin_api.post(REBUILD).status_code == 200
        assert "<item>BS-1004  mon-01 dashboards (ask the NOC)</item>" in get_catalog(api).text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
