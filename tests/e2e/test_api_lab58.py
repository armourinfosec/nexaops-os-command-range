"""Lab 58 graphql-resolver-test-dig-options, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, runs a normal and a signed resolver test, checks the resolver test policy's
refusals, then runs the walkthrough's solution script (labs/<id>/solve.py): -f as a setting of its own is refused,
-fconf/resolver.tsig makes dig print the key file and solves the lab. Replays the script against the secure build
(it must fail there and the lab stays unsolved) and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "graphql-resolver-test-dig-options"
TEST = "query ($i: ResolverTestInput!) { resolverTest(input: $i) { command exitCode output } }"
ADDRESS = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def resolver_test(api, options, signed=False):
    return api.graphql(TEST, {"i": {"name": "web-01.nexaops.internal", "server": "core-fra1", "options": options,
                                    "signed": signed}}).json()


def test_lab58_graphql_resolver_test_dig_options(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    resolvers = api.graphql("{ resolvers { name address keyName keyFile } }").json()["data"]["resolvers"]
    assert resolvers[0]["name"] == "core-fra1" and resolvers[0]["keyFile"] == "conf/resolver.tsig"
    address = resolvers[0]["address"]
    short = resolver_test(api, ["+short"])["data"]["resolverTest"]
    assert short["command"] == f"dig +time=1 +tries=1 +short @{address} web-01.nexaops.internal"
    assert any(ADDRESS.match(line) for line in short["output"]), short
    full = resolver_test(api, [])["data"]["resolverTest"]
    assert any("ANSWER SECTION" in line for line in full["output"]) and full["exitCode"] == 0
    signed = resolver_test(api, ["+short"], signed=True)["data"]["resolverTest"]
    assert "-k conf/resolver.tsig" in signed["command"] and any(ADDRESS.match(line) for line in signed["output"])
    for options, message in ((["-f", "conf/resolver.tsig"], "Resolver test policy: -f is not allowed"),
                             (["-k", "conf/resolver.tsig"], "Resolver test policy: -k is not allowed"),
                             (["tcp"], "options holds at most 6 dig settings"),
                             (["-t", "MX;id"], "The value 'MX;id' is not allowed.")):
        refused = resolver_test(api, options)
        assert refused["data"] is None and refused["errors"][0]["message"].startswith(message), options
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "-f conf/resolver.tsig as two settings -> Resolver test policy: -f is not allowed" in proc.stdout
    assert re.search(r"TSIG secret of resolver-test: [A-Za-z0-9+/]{43}=", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "-fconf/resolver.tsig was refused: Unsupported setting" in blocked.stdout, blocked.stdout

    def still_works():
        works = resolver_test(api, ["+short", "-t", "A"])["data"]["resolverTest"]
        assert any(ADDRESS.match(line) for line in works["output"]), works

    secure_then_restore(academy, LAB, replay, still_works=still_works)
