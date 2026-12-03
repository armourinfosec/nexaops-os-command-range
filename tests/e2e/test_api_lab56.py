"""Lab 56 graphql-cert-upload-multipart-name, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, uploads a certificate with a GraphQL multipart request, checks the screening
policy and the name rules, runs the walkthrough's solution script (labs/<id>/solve.py) and waits for the worker to
report the lab solved. Then it runs the script against the secure build (it must fail without solving the lab),
checks that uploads still work and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import json

from conftest import run_solution, secure_then_restore

LAB = "graphql-cert-upload-multipart-name"
UPLOAD = "mutation ($file: Upload!, $label: String) { uploadCertificate(file: $file, label: $label) { name type subject } }"
PEM = (b"-----BEGIN CERTIFICATE-----\n"
       b"MIICJjCCAcugAwIBAgIUAWjvH2+XzPI1BhzpvoC44UddsKowCgYIKoZIzj0EAwIw\n"
       b"aDELMAkGA1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwT\n"
       b"UGxhdGZvcm0gT3BlcmF0aW9uczEkMCIGA1UEAwwbZWRnZS1ndy0wMS5uZXhhb3Bz\n"
       b"LmludGVybmFsMB4XDTI2MTEyMDEwMDAwMFoXDTI3MTEyMDEwMDAwMFowaDELMAkG\n"
       b"A1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwTUGxhdGZv\n"
       b"cm0gT3BlcmF0aW9uczEkMCIGA1UEAwwbZWRnZS1ndy0wMS5uZXhhb3BzLmludGVy\n"
       b"bmFsMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWTHscxPLN4h38FgC3yvFKLcP\n"
       b"62yj0uT7khDKe0NWr2aOE4J7wj2VrOnr/oC6nwRm9CnooKdsTp0OcuMYZb9yKqNT\n"
       b"MFEwHQYDVR0OBBYEFKSRJG4in3wMsLkYbE8ySjIiMpr1MB8GA1UdIwQYMBaAFKSR\n"
       b"JG4in3wMsLkYbE8ySjIiMpr1MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID\n"
       b"SQAwRgIhAKtRwGLJUeKMCmuoBGHM/beliey5JeiM3xNysozGwIKvAiEAlGlChy2E\n"
       b"fKz4FgmGcGuqHFpySQEKohEFU+NrWrpgUdc=\n"
       b"-----END CERTIFICATE-----\n")
SUBJECT = "C=DE, O=NexaOps GmbH, OU=Platform Operations, CN=edge-gw-01.nexaops.internal"


def upload(api, filename, label="Edge gateway FRA1"):
    operations = json.dumps({"query": UPLOAD, "variables": {"file": None, "label": label}})
    return api.post("/graphql", data={"operations": operations, "map": json.dumps({"0": ["variables.file"]})},
                    files={"0": (filename, PEM, "application/x-pem-file")})


def error(response) -> str:
    return response.json()["errors"][0]["message"]


def test_lab56_graphql_cert_upload_multipart_name(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    listed = api.graphql("{ certificates { name type } }").json()["data"]["certificates"]
    assert [c["name"] for c in listed] == ["mail-01.nexaops.internal.pem", "api.nexaops.internal.crt",
                                           "portal.nexaops.internal.pem"]
    ok = upload(api, "edge-gw-01.pem")
    assert ok.status_code == 200 and ok.json()["data"]["uploadCertificate"] == {
        "name": "edge-gw-01.pem", "type": "PEM certificate", "subject": SUBJECT}, ok.text
    screened = upload(api, "edge.pem", label="x$(id)")
    assert screened.status_code == 400 and error(screened).startswith("Request screening: a value given to uploadCertificate")
    as_json = api.graphql(UPLOAD, {"file": {"filename": "edge.pem", "content": PEM.decode()}})
    assert error(as_json).startswith("file must be a file part of a multipart/form-data request")
    assert error(upload(api, "edge.txt")).startswith("The file must be a .crt or .pem certificate")
    for name in ("a;whoami.crt", "a|id.crt", "a`id`.crt", "a>b.crt"):
        assert error(upload(api, name)) == "Certificate file names may not contain ; & | ` < > or line breaks.", name
    assert "unexpected EOF while looking for matching" in error(upload(api, "a'b.pem"))   # the bash fingerprint
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "whoami ran on certs-gql-01: svc-agent" in proc.stdout, proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "the store kept the file name as data" in blocked.stdout, blocked.stdout

    def still_works():
        again = upload(api, "edge-gw-01.pem")
        assert again.json()["data"]["uploadCertificate"]["subject"] == SUBJECT
        names = [c["name"] for c in api.graphql("{ certificates { name } }").json()["data"]["certificates"]]
        assert names[0] == "edge-gw-01.pem" and "a'$(whoami)'.crt" in names

    secure_then_restore(academy, LAB, replay, still_works=still_works)
