"""Lab 47 soap-log-rotation-xml-encoding, end to end through the NexaOps port (the gateway) with a UsernameToken.

Resets the lab in vulnerable mode, checks a normal rotation, the XML threat protection rules and the agent's own
check, then runs the walkthrough's solution script (labs/soap-log-rotation-xml-encoding/solve.py): a CDATA-split
command substitution whose output is redirected into the archive and read back with FetchArchivedLog, which solves
the lab. Replays the script against the secure build (it must fail there and the lab stays unsolved) and leaves
the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import run_solution, secure_then_restore

LAB = "soap-log-rotation-xml-encoding"
NS = "urn:nexaops:agent:logrotation:v1"


def test_lab47_soap_log_rotation_xml_encoding(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    def call(operation, body):
        return api.soap("LogRotation", NS, f"<t:{operation}>{body}</t:{operation}>", action=f"{NS}/{operation}")

    def rotate(suffix, log="syslog"):
        return call("RotateLog", f"<logName>{log}</logName><suffix>{suffix}</suffix>").text

    listed = call("ListLogs", "").text
    assert "<agent>rotate-agent-01</agent>" in listed and "<name>syslog.20261202</name>" in listed
    assert "<status>rotated</status>" in rotate("20261203")
    fetched = call("FetchArchivedLog", "<name>syslog.20261203</name>").text
    assert "adjusting local clock" in fetched
    assert "Rule 932-SHELL" in rotate("1;id") and "Rule 932-SHELL" in rotate("$(id)")
    assert "Rule 932-SHELL" in rotate("1 > archive/x") and "Rule 941-ENC" in rotate("&#x24;(id)")
    assert "suffix may not contain ; | &amp; or line breaks." in rotate("1 &amp;&amp; id")
    assert "<status>failed</status>" in rotate("1 $<![CDATA[(]]>id)")     # id runs, its output stays hidden
    assert "uid=" not in call("ListLogs", "").text
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "-> rotated" in proc.stdout and "FetchArchivedLog id.txt: uid=10001(svc-agent)" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "RotateLog was refused" in blocked.stdout and "sequence number" in blocked.stdout
        assert "Rule 932-SHELL" in rotate("$(id)")
        assert "<faultcode>soap:Client</faultcode>" in call("FetchArchivedLog", "<name>id.txt</name>").text

    def still_works():
        assert "<status>rotated</status>" in rotate("2026-12-03")
        assert "adjusting local clock" in call("FetchArchivedLog", "<name>syslog.2026-12-03</name>").text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
