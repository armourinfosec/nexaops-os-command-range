"""Lab 53 soap-inventory-sync-grep-chain, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, follows the way in (a sync without a ticket names the ops console), finds the
ticket on the GraphQL Host type and takes one, checks the plain true/false answers and the key file a wrong
signature names, then runs the walkthrough's solution script (labs/<id>/solve.py): the whole chain, 48 yes/no
questions with the key file as one more grep filter and the confirmation. Then it runs the script against the
secure build (it must fail without solving the lab), checks that syncs still work and leaves the lab reset in
vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "soap-inventory-sync-grep-chain"
NS = "urn:nexaops:agent:inventory:v1"


def ticket(api, host="db-01"):
    reply = api.graphql("query($h: String!) { host(name: $h) { syncTicket { ticket host } } }", {"h": host})
    assert reply.status_code == 200, reply.text
    data = reply.json()["data"]["host"]["syncTicket"]
    assert data["host"] == host and re.fullmatch(r"IST-[0-9a-f]{16}", data["ticket"]), data
    return data["ticket"]


def sync(api, filters, tk=None):
    items = "".join(f"<item>{value}</item>" for value in filters)
    tk_xml = f"<ticket>{tk}</ticket>" if tk else ""
    return api.soap("InventorySync", NS, f"<t:SyncInventory>{tk_xml}<filters>{items}</filters></t:SyncInventory>",
                    action=f"{NS}/SyncInventory")


def in_sync(reply) -> bool:
    assert reply.status_code == 200, reply.text
    return "<inSync>true</inSync>" in reply.text


def test_lab53_soap_inventory_sync_grep_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    wsdl = api.get("/soap/InventorySync?wsdl", auth=False)
    assert wsdl.status_code == 200 and "issued per host by the ops console" in wsdl.text
    no_ticket = sync(api, ["postgresql"])
    assert no_ticket.status_code == 500 and "the ops console issues sync tickets per host" in no_ticket.text
    fields = api.graphql('{ __type(name: "Host") { fields { name } } }').json()["data"]["__type"]["fields"]
    assert "syncTicket" in [f["name"] for f in fields]
    tk = ticket(api)
    assert in_sync(sync(api, ["postgresql"], tk)) is True
    assert in_sync(sync(api, ["redis-server"], tk)) is False
    assert in_sync(sync(api, ["postgresql", "nginx"], tk)) is False
    bad = sync(api, ["x", "../conf/sync-signing.key"], tk)
    assert bad.status_code == 500 and "may not contain '..'" in bad.text
    assert "the ops console issues" in sync(api, ["postgresql"], "IST-0000000000000000").text
    windows = api.graphql('{ host(name: "win-ad-01") { syncTicket { ticket } } }').json()
    assert windows["data"]["host"]["syncTicket"] is None and "keeps no inventory" in windows["errors"][0]["message"]
    wrong = api.soap("InventorySync", NS, f"<t:ConfirmSync><ticket>{tk}</ticket><signature>000000000000</signature>"
                     "</t:ConfirmSync>", action=f"{NS}/ConfirmSync")
    assert wrong.status_code == 500 and "conf/sync-signing.key" in wrong.text
    pattern = "^[0-9a-f]" + "[0-9a-f]" * 11 + "$"
    assert in_sync(sync(api, ["-e", pattern, "conf/sync-signing.key"], tk)) is True
    assert in_sync(sync(api, ["-e", "^[xyz]" + "[0-9a-f]" * 11 + "$", "conf/sync-signing.key"], tk)) is False
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"sync signing key of sync-agent-01: [0-9a-f]{12} \(accepted", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0, blocked.stdout
        assert "may only contain letters, digits" in blocked.stdout
        assert "accepted by ConfirmSync" not in blocked.stdout

    def still_works():
        tk = ticket(api)
        assert in_sync(sync(api, ["postgresql"], tk)) is True
        assert in_sync(sync(api, ["redis-server", "postgresql"], tk)) is True

    secure_then_restore(academy, LAB, replay, still_works=still_works)
