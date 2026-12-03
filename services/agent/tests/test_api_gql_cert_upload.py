"""Lab 56 - graphql-cert-upload-multipart-name (ops console certificate store, Debian, bash)."""
import pytest

from conftest import audit_commands, b64, debian_only, rejected, run

pytestmark = debian_only
OP = "certs.upload"
EXPLOIT = "a'$(whoami)'.crt"
PEM = """-----BEGIN CERTIFICATE-----
MIICJjCCAcugAwIBAgIUAWjvH2+XzPI1BhzpvoC44UddsKowCgYIKoZIzj0EAwIw
aDELMAkGA1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwT
UGxhdGZvcm0gT3BlcmF0aW9uczEkMCIGA1UEAwwbZWRnZS1ndy0wMS5uZXhhb3Bz
LmludGVybmFsMB4XDTI2MTEyMDEwMDAwMFoXDTI3MTEyMDEwMDAwMFowaDELMAkG
A1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwTUGxhdGZv
cm0gT3BlcmF0aW9uczEkMCIGA1UEAwwbZWRnZS1ndy0wMS5uZXhhb3BzLmludGVy
bmFsMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWTHscxPLN4h38FgC3yvFKLcP
62yj0uT7khDKe0NWr2aOE4J7wj2VrOnr/oC6nwRm9CnooKdsTp0OcuMYZb9yKqNT
MFEwHQYDVR0OBBYEFKSRJG4in3wMsLkYbE8ySjIiMpr1MB8GA1UdIwQYMBaAFKSR
JG4in3wMsLkYbE8ySjIiMpr1MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID
SQAwRgIhAKtRwGLJUeKMCmuoBGHM/beliey5JeiM3xNysozGwIKvAiEAlGlChy2E
fKz4FgmGcGuqHFpySQEKohEFU+NrWrpgUdc=
-----END CERTIFICATE-----
"""
SUBJECT = "C=DE, O=NexaOps GmbH, OU=Platform Operations, CN=edge-gw-01.nexaops.internal"


def params(name, data=PEM, label="Edge gateway FRA1"):
    return {"name": name, "label": label, "content_b64": b64(data.encode() if isinstance(data, str) else data)}


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_cert_upload")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_upload_reads_the_certificate_and_lists_it(agent, mode):
    agent.set_mode(mode)
    seeded = run(agent, "certs.list", {})["certificates"]
    assert [c["name"] for c in seeded] == ["mail-01.nexaops.internal.pem", "api.nexaops.internal.crt",
                                           "portal.nexaops.internal.pem"]
    result = run(agent, OP, params("edge-gw-01 fra1.pem"))
    assert result["name"] == "edge-gw-01 fra1.pem" and result["label"] == "Edge gateway FRA1"
    assert result["type"] == "PEM certificate" and result["subject"] == SUBJECT
    assert result["not_after"] == "Nov 20 10:00:00 2027 GMT" and result["fingerprint"].startswith("05:4F:30:99")
    assert run(agent, "certs.list", {})["certificates"][0]["name"] == "edge-gw-01 fra1.pem"
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_names_and_contents_are_checked(agent, mode):
    agent.set_mode(mode)
    for name in ("edge.txt", "../edge.crt", "dir/edge.crt", "a\\b.pem", ".hidden.pem", "x" * 97 + ".pem", ""):
        assert rejected(agent, OP, params(name)).startswith("A certificate file name ends with .crt or .pem")
    assert rejected(agent, OP, params("edge.pem", data=b"MIIC")) == \
        "The file is not PEM encoded (it must start with -----BEGIN)."
    assert rejected(agent, OP, params("edge.pem", data="-----BEGIN NOTHING-----\nabc\n")).startswith("edge.pem is not")
    assert audit_commands(agent) == []


def test_the_store_rule_of_the_vulnerable_build(agent):
    for name in ("a;whoami.crt", "a&whoami.crt", "a|id.crt", "a`id`.crt", "a>b.crt", "a\nwhoami.crt"):
        assert rejected(agent, OP, params(name)) == "Certificate file names may not contain ; & | ` < > or line breaks."
    assert audit_commands(agent) == []


@pytest.mark.parametrize("name", [EXPLOIT, "x'$(whoami)'.pem", "edge-'$(whoami)'-fra1.pem"])
def test_a_quote_and_command_substitution_in_the_file_name_complete_the_lab(agent, name):
    message = rejected(agent, OP, params(name))
    assert "svc-agent" in message and "cannot open" in message, message
    assert "whoami" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] is True and "multipart request" in status["evidence"][0]["summary"]


def test_whoami_outside_an_upload_does_not_count(agent):
    from nexaops_agent.core import OpContext

    OpContext(agent, "other", "t", "interactive").shell("whoami", shell="/bin/bash")
    run(agent, OP, params("edge.pem"))
    assert agent.status()["solved"] is False


def test_secure_build_keeps_the_name_as_data(agent):
    agent.set_mode("secure")
    result = run(agent, OP, params(EXPLOIT))
    assert result["name"] == EXPLOIT and result["stored"] == "cert-0001.pem" and result["subject"] == SUBJECT
    assert run(agent, OP, params("x'$(whoami)'.pem"))["stored"] == "cert-0002.pem"
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False
    assert not any("svc-agent" in p.name for p in (agent.workspace / "certs").iterdir())


def test_reset_restores_the_store(agent):
    run(agent, OP, params("edge.pem"))
    agent.reset()
    assert [c["name"] for c in run(agent, "certs.list", {})["certificates"]][0] == "mail-01.nexaops.internal.pem"
    assert not (agent.workspace / "certs" / "edge.pem").exists()
