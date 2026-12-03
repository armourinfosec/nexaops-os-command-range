"""Lab 43 rest-report-schedule-patch-chain, end to end through the NexaOps port (the gateway).

Checks the way in (OPTIONS shows the undocumented PATCH, which wants a JSON merge patch), runs the walkthrough's
solution script — PATCH a schedule's archive name, run it with the ops console GraphQL, download the file it wrote
— and waits for the solve. Then runs the script against the secure build, where it must fail without solving,
checks that renaming and running still work, and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "rest-report-schedule-patch-chain"
MERGE = {"Content-Type": "application/merge-patch+json"}


def test_lab43_rest_report_schedule_patch_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    listed = api.get("/api/v2/reports/schedules")
    assert listed.status_code == 200 and [s["id"] for s in listed.json()["items"]] == ["RS-2041", "RS-2042", "RS-2043"]
    spec = api.get("/api/openapi.json", auth=False).json()["paths"]
    assert set(spec["/v2/reports/schedules/{id}"]) == {"get"}
    allowed = api.request("OPTIONS", "/api/v2/reports/schedules/RS-2041", auth=False)
    assert "PATCH" in allowed.headers["Allow"]
    as_json = api.request("PATCH", "/api/v2/reports/schedules/RS-2041", json={"archiveName": "x.tar.gz"})
    assert as_json.status_code == 415 and "application/merge-patch+json" in as_json.text

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    secret = re.search(r"report delivery key: (rdk-[0-9a-f]{24})", proc.stdout)
    assert secret, proc.stdout
    academy.wait_solved(LAB, 30)
    schedule = api.get("/api/v2/reports/schedules/RS-2041").json()
    assert schedule["archiveName"] == "weekly-capacity.tar.gz"            # the script put the name back

    def replay():
        refused = run_solution(LAB)
        assert refused.returncode != 0 and "PATCH refused (400)" in refused.stdout, refused.stdout
        assert "rdk-" not in refused.stdout

    def still_works():
        renamed = api.request("PATCH", "/api/v2/reports/schedules/RS-2041", headers=MERGE,
                              data='{"archiveName": "capacity-fra1.tar.gz"}')
        assert renamed.status_code == 200, renamed.text
        ran = api.graphql('mutation { runReportSchedule(id: "RS-2041") { status archiveName } }').json()
        assert ran["data"]["runReportSchedule"] == {"status": "ok", "archiveName": "capacity-fra1.tar.gz"}
        assert api.get("/api/v2/reports/exports/capacity-fra1.tar.gz").content[:2] == b"\x1f\x8b"

    secure_then_restore(academy, LAB, replay, still_works=still_works)
