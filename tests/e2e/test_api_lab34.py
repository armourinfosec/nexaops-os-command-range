"""Lab 34 graphql-port-check-aliases, end to end through the NexaOps port (the gateway) with the API key from My
account: portOpen's true/false answer is the exit status of a shell command line, so aliased portOpen fields read
the maintenance PIN one yes/no question at a time, all in one rate-limited request.

Port-check requests are limited to 10 a minute per API key; this test sends four.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "graphql-port-check-aliases"


def oracle_query() -> str:
    """60 aliases: for each PIN position, one yes/no question per digit."""
    fields = [f'p{position}d{digit}: portOpen(host: ";grep -q ^{"." * position}{digit} conf/maintenance.pin #", '
              f"port: 22)" for position in range(6) for digit in range(10)]
    return "{ " + " ".join(fields) + " }"


def test_lab34_graphql_port_check_aliases(api, academy):
    academy.fresh(LAB)

    legit = api.graphql('{ https: portOpen(host: "web-01.nexaops.internal", port: 443) '
                        'closed: portOpen(host: "web-01.nexaops.internal", port: 9) }')
    assert legit.status_code == 200 and legit.json() == {"data": {"https": True, "closed": False}}, legit.text

    answers = api.graphql(oracle_query(), timeout=120)
    assert answers.status_code == 200 and "errors" not in answers.json(), answers.text
    data = answers.json()["data"]
    pin = ""
    for position in range(6):
        digits = [str(d) for d in range(10) if data[f"p{position}d{d}"] is True]
        assert len(digits) == 1, (position, digits)
        pin += digits[0]
    assert not academy.status(LAB)["agent_solved"], "asking questions alone must not solve the lab"

    unlocked = api.graphql(f'mutation {{ unlockMaintenance(pin: "{pin}") {{ unlocked agent }} }}')
    assert unlocked.json()["data"]["unlockMaintenance"] == {"unlocked": True, "agent": "portcheck-gql-01"}, \
        unlocked.text
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = api.graphql('{ q: portOpen(host: ";true #", port: 22) }').json()
        assert blocked["data"] == {"q": None}
        assert blocked["errors"][0]["message"] == "host must be a host name or IP address."

    def still_works():
        ok = api.graphql('{ portOpen(host: "web-01.nexaops.internal", port: 443) }').json()
        assert ok == {"data": {"portOpen": True}}

    secure_then_restore(academy, LAB, replay, still_works=still_works)
