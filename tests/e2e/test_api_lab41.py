"""Lab 41 rest-restore-options-abbrev, end to end through the NexaOps port (the gateway) with the operator's API key.

Resets the lab in vulnerable mode, checks a normal restore and the restore policy's refusals, then runs the
walkthrough's solution script (labs/rest-restore-options-abbrev/solve.py): tar's ambiguity error, then
--to-comm=whoami, which solves the lab. Replays the script against the secure build (it must fail there and the
lab stays unsolved) and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import run_solution, secure_then_restore

LAB = "rest-restore-options-abbrev"
ARCHIVE = "ops-config-20261129.tar.gz"
RESTORES = "/api/v2/backups/operations/restores"


def test_lab41_rest_restore_options_abbrev(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    def restore(options):
        return api.post(RESTORES, json={"archive": ARCHIVE, "options": options})

    archives = api.get("/api/v2/backups/operations/archives")
    assert archives.status_code == 200 and [a["archive"] for a in archives.json()["archives"]][-1] == ARCHIVE
    plain = restore(["--strip-components=1"])
    assert plain.status_code == 201 and plain.json()["files"] == ["cron/nexaops-backup", "haproxy/haproxy.cfg",
                                                                 "nginx/portal.conf"]
    denied = restore(["--to-command=whoami"])
    assert denied.status_code == 400
    assert denied.json()["error"]["message"] == \
        "Restore policy: --to-command is not allowed (it runs programs or changes paths)."
    assert restore(["-I", "whoami"]).json()["error"]["message"].startswith("Restore policy: options must be long")
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "is ambiguous" in proc.stdout and "--to-comm=whoami -> 201" in proc.stdout
    assert "    svc-agent" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "--to was not handed to tar" in blocked.stdout and "Unsupported option" in blocked.stdout
        assert restore(["--to-comm=whoami"]).status_code == 400

    def still_works():
        assert restore(["--strip-components=1", "--exclude=*.cfg"]).json()["files"] == ["cron/nexaops-backup",
                                                                                      "nginx/portal.conf"]

    secure_then_restore(academy, LAB, replay, still_works=still_works)
