"""Lab 49 soap-schedule-comment-dash-echo, end to end through the NexaOps port (the gateway) with a UsernameToken.

Resets the lab in vulnerable mode, checks a normal schedule, the note rules and dash's echo on a Windows path, then
runs the walkthrough's solution script (labs/soap-schedule-comment-dash-echo/solve.py): a note holding \\n becomes
a whoami line of the schedule file, and RunScheduledCheck runs it, which solves the lab. Replays the script against
the secure build (it must fail there and the lab stays unsolved) and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import run_solution, secure_then_restore

LAB = "soap-schedule-comment-dash-echo"
NS = "urn:nexaops:agent:schedules:v1"


def test_lab49_soap_schedule_comment_dash_echo(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    def call(operation, body=""):
        return api.soap("AgentSchedules", NS, f"<t:{operation}>{body}</t:{operation}>", action=f"{NS}/{operation}")

    def add(name, comment, check="disk-usage"):
        return call("AddScheduledCheck", f"<name>{name}</name><check>{check}</check><comment>{comment}</comment>").text

    def preview(name):
        return call("PreviewSchedule", f"<name>{name}</name>").text

    assert "<name>disk-usage</name>" in call("ListChecks").text
    assert "<name>loadwatch</name><check>load-average</check>" in call("ListSchedules").text
    assert "C:\\ProgramData\\NexaOps sync windows" in preview("loadwatch")
    assert "<status>scheduled</status><lines>3</lines>" in add("runner-disk", "Disk check for the runners (OPS-2301)")
    ran = call("RunScheduledCheck", "<name>runner-disk</name>").text
    assert "<exitCode>0</exitCode>" in ran and "<item>disk-usage " in ran
    for comment in ("x; whoami", "$(whoami)", "x' ; whoami '", "x &gt; y"):
        assert "comment may not contain" in add("bad", comment), comment
    assert "<lines>4</lines>" in add("win-paths", "Sync from C:\\new\\data")        # dash's echo: \n is a line break
    assert "<item># Sync from C:</item><item>ew\\data</item>" in preview("win-paths")
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "was written as '# probe a\\tb'" in proc.stdout and "    whoami" in proc.stdout
    assert "    svc-agent" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "writes the comment literally" in blocked.stdout
        add("ops-review", "requested by ops\\nwhoami")
        assert "<item># requested by ops\\nwhoami</item>" in preview("ops-review")
        assert "svc-agent" not in call("RunScheduledCheck", "<name>ops-review</name>").text

    def still_works():
        assert "<lines>3</lines>" in add("win-paths", "Sync from C:\\new\\data")
        assert "<item># Sync from C:\\new\\data</item>" in preview("win-paths")
        assert "<item>disk-usage " in call("RunScheduledCheck", "<name>win-paths</name>").text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
