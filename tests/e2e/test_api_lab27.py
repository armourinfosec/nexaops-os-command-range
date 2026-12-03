"""Lab 27 soap-maintenance-note-charref, end to end through the NexaOps port (the gateway) with the API key from
My account: a note written with XML character references passes the raw-body filter, is stored, and runs when the
maintenance window is opened later.

The lab reset restores the three seeded windows, so windows booked here are gone afterwards.
"""
from __future__ import annotations

import re

from conftest import secure_then_restore

LAB = "soap-maintenance-note-charref"
NS = "urn:nexaops:agent:maintenance:v1"
PAYLOAD = 'x"&#x3b;whoami&#x3b;"'


def maint(api, operation, body):
    return api.soap("MaintenanceWindows", NS, body, action=f"{NS}/{operation}")


def book(api, note):
    return maint(api, "ScheduleWindow", "<t:ScheduleWindow><hostName>web-01.nexaops.internal</hostName>"
                                        "<start>2026-12-12T22:00:00Z</start><minutes>60</minutes>"
                                        f"<note>{note}</note></t:ScheduleWindow>")


def booked_id(response) -> str:
    assert response.status_code == 200, response.text
    return re.search(r"<id>(\d+)</id>", response.text).group(1)


def open_window(api, window_id):
    response = maint(api, "RunWindow", f"<t:RunWindow><windowId>{window_id}</windowId></t:RunWindow>")
    assert response.status_code == 200, response.text
    return response.text


def test_lab27_soap_maintenance_note_charref(api, academy):
    academy.fresh(LAB)

    listed = maint(api, "ListWindows", "<t:ListWindows/>")
    assert listed.status_code == 200 and re.findall(r"<id>(\d+)</id>", listed.text) == ["1001", "1002", "1003"]
    plain = booked_id(book(api, "Kernel patching (CHG-4502), drain first"))
    opened = open_window(api, plain)
    assert "<status>open</status>" in opened and "(60 min): Kernel patching (CHG-4502), drain first" in opened

    blocked = book(api, 'x";whoami;"')
    assert blocked.status_code == 500 and "blocked by XML threat protection" in blocked.text
    assert "Rule 932-SHELL" in blocked.text

    stored = booked_id(book(api, PAYLOAD))
    assert '<note>x";whoami;"</note>' in maint(api, "ListWindows", "<t:ListWindows/>").text.replace("&quot;", '"')
    assert not academy.status(LAB)["agent_solved"], "booking the window must not solve the lab"
    assert "<item>svc-agent</item>" in open_window(api, stored)
    academy.wait_solved(LAB, 10)

    def replay():
        refused = book(api, PAYLOAD)
        assert refused.status_code == 500 and "note may only contain" in refused.text, refused.text

    def still_works():
        window = booked_id(book(api, "Kernel patching (CHG-4502), drain first"))
        assert "<status>open</status>" in open_window(api, window)

    secure_then_restore(academy, LAB, replay, still_works=still_works)
