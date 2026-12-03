"""Lab 55 fields: probeSmtp answers open true/false through smtp-gql-01 under three limits (16 probes an operation,
5 operations a batch, 5 requests a minute per key, counted in the shared audit log); verifyRelayCredential."""
from datetime import datetime, timedelta, timezone

import pytest

from nexaops.api.graphql import smtp_probe
from nexaops.apikeys import api_key_for


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    now = [datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)]
    monkeypatch.setattr(smtp_probe, "_clock", lambda: now[0])
    return now


def post(app, body, user="marcus.chen"):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for(user)}"}
    return app.test_client().post("/graphql", json=body, headers=headers)


def gql(app, query, variables=None, user="marcus.chen"):
    return post(app, {"query": query, "variables": variables or {}}, user)


def aliases(n, host="smtp-relay-01.nexaops.internal"):
    return "{ " + " ".join(f'p{i}: probeSmtp(host: "{host}") {{ open }}' for i in range(n)) + " }"


def probes(agents):
    return [c for c in agents.calls if c["operation"] == "smtp.probe"]


def test_probe_answers_a_boolean_and_forwards_the_host(app, agents):
    agents.responses[("gqlsmtp", "smtp.probe")] = lambda p: {"host": p["host"], "port": 25, "open": "true" in p["host"],
                                                             "checked_at": "2026-12-03T10:00:00Z",
                                                             "gateway": "smtp-gql-01"}
    data = gql(app, '{ a: probeSmtp(host: "smtp-relay-01.nexaops.internal") { host port open gateway } '
                    'b: probeSmtp(host: "x;true #") { open } }').get_json()
    assert data == {"data": {"a": {"host": "smtp-relay-01.nexaops.internal", "port": 25, "open": False,
                                   "gateway": "smtp-gql-01"}, "b": {"open": True}}}
    call = agents.last("smtp.probe")
    assert call["agent"] == "gqlsmtp" and call["user"] == "marcus.chen" and call["params"] == {"host": "x;true #"}


def test_mail_relay_and_credential_check(app, agents):
    agents.responses[("gqlsmtp", "smtp.relay")] = {"gateway": "smtp-gql-01", "port": 25,
                                                   "relays": ["smtp-relay-01.nexaops.internal"],
                                                   "credential": {"source": "conf/smtp-relay.pass",
                                                                  "format": "8 lowercase hexadecimal characters"}}
    relay = gql(app, "{ mailRelay { gateway relays credentialSource credentialFormat } }").get_json()["data"]
    assert relay["mailRelay"]["credentialSource"] == "conf/smtp-relay.pass"
    agents.responses[("gqlsmtp", "smtp.verify")] = lambda p: {"valid": p["secret"] == "3fa9c0d1",
                                                              "gateway": "smtp-gql-01"}
    check = gql(app, 'mutation { verifyRelayCredential(secret: "3fa9c0d1") { valid gateway } }').get_json()
    assert check == {"data": {"verifyRelayCredential": {"valid": True, "gateway": "smtp-gql-01"}}}
    from nexaops.agents import AgentError
    agents.errors[("gqlsmtp", "smtp.verify")] = AgentError("secret must be 8 hexadecimal characters.", "rejected")
    wrong = gql(app, 'mutation { verifyRelayCredential(secret: "xyz") { valid } }').get_json()
    assert wrong["data"] is None and wrong["errors"][0]["message"] == "secret must be 8 hexadecimal characters."


def test_an_operation_may_hold_16_probes(app, agents):
    agents.responses[("gqlsmtp", "smtp.probe")] = {"open": False}
    assert "errors" not in gql(app, aliases(16)).get_json() and len(probes(agents)) == 16
    refused = gql(app, aliases(17))
    assert refused.status_code == 400
    assert refused.get_json()["errors"][0]["message"] == "An operation may contain at most 16 SMTP probes."
    assert len(probes(agents)) == 16


def test_a_batch_with_probes_may_hold_5_operations(app, agents):
    agents.responses[("gqlsmtp", "smtp.probe")] = {"open": False}
    five = post(app, [{"query": aliases(16)} for _ in range(5)])
    assert five.status_code == 200 and len(five.get_json()) == 5 and len(probes(agents)) == 80
    six = post(app, [{"query": aliases(1)}] + [{"query": "{ me { username } }"} for _ in range(5)])
    assert six.status_code == 400
    assert six.get_json()["errors"][0]["message"] == "A batch that contains SMTP probes may hold at most 5 operations."
    assert post(app, [{"query": "{ me { username } }"} for _ in range(10)]).status_code == 200   # no probes, no cap


def test_five_requests_a_minute_per_key_counted_in_the_audit_log(app, agents, clock):
    agents.responses[("gqlsmtp", "smtp.probe")] = {"open": False}
    for second in range(5):
        clock[0] += timedelta(seconds=second and 5)
        assert gql(app, aliases(2)).status_code == 200
    refused = gql(app, aliases(1))
    assert refused.status_code == 400
    assert refused.get_json()["errors"][0]["message"] == (
        "Rate limit exceeded: SMTP probes are limited to 5 requests a minute per API key. Retry in 41 s.")
    assert len(probes(agents)) == 10
    assert gql(app, "{ me { username } }").status_code == 200                       # other fields are not limited
    assert gql(app, aliases(1), user="dana.whitfield").status_code == 200             # per key
    with app.app_context():
        from nexaops.db import query
        rows = query("SELECT actor, details FROM audit_log WHERE action = 'graphql.smtp.probe'")
    assert [(r["actor"], r["details"]) for r in rows][:2] == [("marcus.chen", "2 probes")] * 2
    clock[0] += timedelta(seconds=41)
    assert gql(app, aliases(1)).status_code == 200


def test_the_limits_ignore_other_fields(app, agents):
    agents.responses[("gqldns", "gql.dns")] = {"answers": ["172.30.40.9"]}
    many = "{ " + " ".join(f'd{i}: dnsLookup(name: "web-01") {{ answers }}' for i in range(20)) + " }"
    for _ in range(6):
        assert "errors" not in gql(app, many).get_json()
    assert post(app, [{"query": many} for _ in range(6)]).status_code == 200
