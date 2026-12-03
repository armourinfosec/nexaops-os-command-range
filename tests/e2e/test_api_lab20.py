"""Lab 20 rest-host-export-fields-bash, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, exports the inventory, sends the walkthrough's field list (backquotes and
bash brace expansion) and checks that the export key comes back in the error (which solves the lab), then
replays it against the secure build and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "rest-host-export-fields-bash"
PAYLOAD = "hostname,`{cat,conf/export.key}`"


def test_lab20_rest_host_export_fields_bash(api, academy):
    academy.fresh(LAB)

    def export(fields, **params):
        return api.get("/api/v2/hosts/export", params={"fields": fields, **params})

    ok = export("hostname,address", sort="hostname")
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["columns"] == ["hostname", "address"] and body["rows"] == 24
    assert body["content"].splitlines()[1] == "app-01,10.20.1.11" and body["signature"].startswith("sha256=")
    csv = export("hostname,site", format="csv")
    assert csv.headers["Content-Type"].startswith("text/csv") and csv.text.startswith("hostname,site\n")
    probe = export("hostname,ip")
    assert probe.status_code == 400 and "cut: invalid field value" in probe.json()["error"]["message"]

    exploit = export(PAYLOAD)
    assert exploit.status_code == 400, exploit.text
    assert "invalid field value ‘exk-" in exploit.json()["error"]["message"]
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = export(PAYLOAD)
        assert blocked.status_code == 400
        assert blocked.json()["error"]["message"].startswith("Unknown field '`{cat'.")

    def still_works():
        assert export("hostname,address").json()["content"] == body["content"]

    secure_then_restore(academy, LAB, replay, still_works=still_works)
