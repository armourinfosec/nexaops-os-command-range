"""Lab 37 - graphql-fleet-suggestions-procfs, end to end through the NexaOps port (the gateway).

The fleet endpoint refuses introspection; a misspelt field gets "Did you mean 'agentDiagnostics'?". The hidden
field pastes its probe into a /bin/sh command line on fleet-gql-01, and the enrolment token lives only in the
environment of the long-running enrolment helper, which procfs shows to the same user.
"""
from __future__ import annotations

import re

from conftest import secure_then_restore

LAB = "graphql-fleet-suggestions-procfs"
FLEET = "/graphql/fleet"
DIAG = "query($p: String!) { agentDiagnostics(probe: $p) }"
EVERY_ENVIRON = "x; cat /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n' | grep ENROL_TOKEN #"
PROBE_MESSAGE = "probe must be one of: uptime, disk, memory, enrolment."


def diag(api, probe):
    response = api.graphql(DIAG, {"p": probe}, path=FLEET)
    assert response.status_code == 200, response.text
    return response.json()


def lines(api, probe) -> list[str]:
    body = diag(api, probe)
    assert "errors" not in body, body
    return body["data"]["agentDiagnostics"]


def test_lab37_graphql_fleet_suggestions_procfs(api, academy):
    academy.fresh(LAB)

    documented = api.graphql("{ fleetAgents { name enrolled } }", path=FLEET).json()
    assert {"name": "gqlfleet", "enrolled": True} in documented["data"]["fleetAgents"]
    blocked = api.graphql("{ __schema { queryType { fields { name } } } }", path=FLEET).json()
    assert "introspection has been disabled" in blocked["errors"][0]["message"]
    hint = api.graphql("{ diagnostics }", path=FLEET).json()
    assert "Did you mean 'agentDiagnostics'?" in hint["errors"][0]["message"]
    assert api.graphql("{ diagnostics }", path=FLEET, auth=False).status_code == 401

    assert any(line.startswith("load average: ") for line in lines(api, "uptime"))
    unknown = lines(api, "cpu")
    assert "probes/cpu.sh" in unknown[0] and unknown[-1] == "available probes: uptime, disk, memory, enrolment"
    enrolment = "\n".join(lines(api, "enrolment"))
    pid = re.search(r"enrolment helper: running \(pid (\d+)\)", enrolment).group(1)
    assert not any("ENROL_TOKEN" in line for line in lines(api, "x; env #")), "the token must not be in the gateway's environment"

    leaked = [line for line in lines(api, f"x; xargs -0 -n1 < /proc/{pid}/environ #")
              if line.startswith("NEXAOPS_ENROL_TOKEN=")]
    assert leaked and re.fullmatch(r"NEXAOPS_ENROL_TOKEN=enr_[0-9a-f]{32}", leaked[0]), leaked
    academy.wait_solved(LAB, 10)

    def replay():
        for probe in (EVERY_ENVIRON, "uptime; id"):
            refused = diag(api, probe)
            assert refused["data"] is None and refused["errors"][0]["message"] == PROBE_MESSAGE, refused

    def still_works():
        assert any(line.startswith("load average: ") for line in lines(api, "uptime"))
        assert any(line.startswith("enrolment helper: running") for line in lines(api, "enrolment"))

    secure_then_restore(academy, LAB, replay, still_works=still_works)


def test_lab37_reset_rotates_the_token(api, academy):
    academy.fresh(LAB)
    first = [line for line in lines(api, EVERY_ENVIRON) if line.startswith("NEXAOPS_ENROL_TOKEN=")]
    academy.fresh(LAB)
    second = [line for line in lines(api, EVERY_ENVIRON) if line.startswith("NEXAOPS_ENROL_TOKEN=")]
    assert len(first) == len(second) == 1 and first != second
    academy.fresh(LAB)
