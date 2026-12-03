"""Lab 42 rest-host-import-zip-entries, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, imports a normal archive, shows the upload checks and the entry-name rule, runs
the walkthrough's solution script (labs/<id>/solve.py) and waits for the worker to report the lab solved. Then it
runs the script against the secure build (it must fail without solving the lab), checks that imports still work
and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import io
import zipfile

from conftest import run_solution, secure_then_restore

LAB = "rest-host-import-zip-entries"
CSV = "hostname,site,role\napp-02.nexaops.internal,FRA1,application\n"


def archive(*names) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name in names:
            zf.writestr(name, CSV)
    return buffer.getvalue()


def upload(api, data, name="hosts.zip"):
    return api.post("/api/v2/inventory/imports", files={"archive": (name, data, "application/zip")})


def test_lab42_rest_host_import_zip_entries(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    ok = upload(api, archive("fra1-new-hosts.csv"))
    assert ok.status_code == 201, ok.text
    assert ok.json()["entries"] == [{"name": "fra1-new-hosts.csv", "rows": 1, "type": "text/csv"}]
    assert ok.json()["importId"] in [i["importId"] for i in api.get("/api/v2/inventory/imports").json()["imports"]]
    assert upload(api, archive("a.csv"), name="x;id.zip").json()["error"]["code"] == "invalid_file_name"
    assert upload(api, b"hostname,site\n").json()["error"]["code"] == "not_a_zip"
    for name in ("a;whoami.csv", "a$(whoami).csv", "a whoami.csv", "a|whoami.csv"):
        refused = upload(api, archive(name))
        assert refused.status_code == 400 and "is not allowed" in refused.json()["error"]["message"], name
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "whoami ran on import-api-01" in proc.stdout and ": svc-agent" in proc.stdout, proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0 and "import refused (400)" in blocked.stdout, blocked.stdout
        assert "may only contain letters, digits" in blocked.stdout

    def still_works():
        again = upload(api, archive("fra1-new-hosts.csv"))
        assert again.status_code == 201 and again.json()["entries"][0]["type"] == "text/csv"

    secure_then_restore(academy, LAB, replay, still_works=still_works)
