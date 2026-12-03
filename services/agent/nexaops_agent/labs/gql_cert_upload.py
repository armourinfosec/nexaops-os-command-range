"""Ops console GraphQL: the TLS certificate store (certs-gql-01, Debian, bash).

Platform engineers upload the certificates of internal services through the ops console's GraphQL backend
(``uploadCertificate(file: Upload!)``, a multipart request). The store keeps each certificate under the file name it
was uploaded with, identifies it with ``file`` and reads its subject, expiry and fingerprint with ``openssl``.
``certificates`` lists the store.
"""
from __future__ import annotations

import json
import re

from ..core import b64decode_param, str_param, utcnow
from ..errors import UserError

LAB_ID = "graphql-cert-upload-multipart-name"

OPERATIONS = {
    "certs.list": ("list_certificates", "list_certificates"),
    "certs.upload": ("vulnerable_upload", "secure_upload"),
}

MAX_NAME = 100
MAX_CERT = 64 * 1024
MAX_LABEL = 80
KEEP = 40
SUFFIXES = (".crt", ".pem")
NAME_RULE = "A certificate file name ends with .crt or .pem, has no directory part and at most 100 characters."
# The store's own rule (vulnerable build): none of the characters that separate commands or redirect.
BLOCKED_IN_NAME = re.compile(r"[;&|`<>\r\n]")
BLOCKED_RULE = "Certificate file names may not contain ; & | ` < > or line breaks."

SEEDED = {
    "portal.nexaops.internal.pem": ("Customer portal (FRA1 load balancer)", "2026-04-15T09:41:07Z", """\
-----BEGIN CERTIFICATE-----
MIICHTCCAcOgAwIBAgIUSojmYtAJWzp7mBUUmII13cz0nT8wCgYIKoZIzj0EAwIw
ZDELMAkGA1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwT
UGxhdGZvcm0gT3BlcmF0aW9uczEgMB4GA1UEAwwXcG9ydGFsLm5leGFvcHMuaW50
ZXJuYWwwHhcNMjYwNDE1MDkzMDAwWhcNMjcwNDE1MDkzMDAwWjBkMQswCQYDVQQG
EwJERTEVMBMGA1UECgwMTmV4YU9wcyBHbWJIMRwwGgYDVQQLDBNQbGF0Zm9ybSBP
cGVyYXRpb25zMSAwHgYDVQQDDBdwb3J0YWwubmV4YW9wcy5pbnRlcm5hbDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABNfqr5/mnulrYNmpEATGeUsiesf9JzKU7/5e
y3WU17mWibc+Eycocmrjrvsyzl60zuBNncPrixlmb3yFTiN5dWajUzBRMB0GA1Ud
DgQWBBTg1USxZCk9KpJYY17b6svqglE4/TAfBgNVHSMEGDAWgBTg1USxZCk9KpJY
Y17b6svqglE4/TAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQC8
CyDvgVWCxgZFH8DWM7jT+UBxwCgDhUmqAKBrh5eyLgIgLaqqoo2R1omZ30CKKFe0
NaXHepjB+5ZAYoTiM/spTc4=
-----END CERTIFICATE-----
"""),
    "api.nexaops.internal.crt": ("Automation API (api.nexaops.internal)", "2026-09-02T12:05:51Z", """\
-----BEGIN CERTIFICATE-----
MIICFjCCAb2gAwIBAgIUHrgOCy5e4GXwrYRXsxzc+by4UpAwCgYIKoZIzj0EAwIw
YTELMAkGA1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwT
UGxhdGZvcm0gT3BlcmF0aW9uczEdMBsGA1UEAwwUYXBpLm5leGFvcHMuaW50ZXJu
YWwwHhcNMjYwOTAyMTIwMDAwWhcNMjcwOTAyMTIwMDAwWjBhMQswCQYDVQQGEwJE
RTEVMBMGA1UECgwMTmV4YU9wcyBHbWJIMRwwGgYDVQQLDBNQbGF0Zm9ybSBPcGVy
YXRpb25zMR0wGwYDVQQDDBRhcGkubmV4YW9wcy5pbnRlcm5hbDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABC95S+mg66BzXU/ZIIVp7rZhKPBAZIq6Q4YUEaWD/2Mk
D1jpJB/ePy3RKQSWoPltL00SoL3GJCXVtsn9Q2J0cOCjUzBRMB0GA1UdDgQWBBT0
5zTTx7ZDKRL9kwjPsB2Erk2/pTAfBgNVHSMEGDAWgBT05zTTx7ZDKRL9kwjPsB2E
rk2/pTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIERL8gftAHAV
bK1IXuVlGnpZlDhLLppEaf4be9m1tf56AiBEqYZ6Zq3z9BtM3kruw6AgapfbIJD9
fxfs9MeteX4O1w==
-----END CERTIFICATE-----
"""),
    "mail-01.nexaops.internal.pem": ("Mail relay (SMTP STARTTLS)", "2025-12-10T08:12:30Z", """\
-----BEGIN CERTIFICATE-----
MIICHzCCAcWgAwIBAgIUYr4tPcG+xlSw9H3tTl4Nfc+8poowCgYIKoZIzj0EAwIw
ZTELMAkGA1UEBhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwT
UGxhdGZvcm0gT3BlcmF0aW9uczEhMB8GA1UEAwwYbWFpbC0wMS5uZXhhb3BzLmlu
dGVybmFsMB4XDTI1MTIxMDA4MDAwMFoXDTI2MTIzMTA4MDAwMFowZTELMAkGA1UE
BhMCREUxFTATBgNVBAoMDE5leGFPcHMgR21iSDEcMBoGA1UECwwTUGxhdGZvcm0g
T3BlcmF0aW9uczEhMB8GA1UEAwwYbWFpbC0wMS5uZXhhb3BzLmludGVybmFsMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAES7gdy8/W3Ul8fwSlTbJY7TP7IfupjPur
uSw0uM/DX8vnKFbwFTrFi1kyu2+cW/jnakWesICzM/PkIhCAZGEJXKNTMFEwHQYD
VR0OBBYEFIQonB/acUCSrrjJWGj7OAkssFGXMB8GA1UdIwQYMBaAFIQonB/acUCS
rrjJWGj7OAkssFGXMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIh
AIZNqO29YOUgT7Qo6bvR6VB2/dmMd4suTVA7SJXvOHkeAiA5Ti34OsgXQ4vbW6YT
FdVexVOzGXCXLdFz0dY+Ah4Zvw==
-----END CERTIFICATE-----
"""),
}


def _index(ctx) -> list:
    try:
        return json.loads(ctx.path("certs", "index.json").read_text("utf-8"))
    except (OSError, ValueError):
        return []


def _save_index(ctx, items: list) -> None:
    ctx.path("certs", "index.json").write_text(json.dumps(items[-KEEP:], indent=1) + "\n", "utf-8")


def _inputs(params) -> tuple[str, str, bytes]:
    name = str_param(params, "name").strip()
    if (not name or len(name) > MAX_NAME or not name.lower().endswith(SUFFIXES) or "/" in name or "\\" in name
            or name.startswith(".")):
        raise UserError(NAME_RULE)
    label = " ".join(str_param(params, "label").split())[:MAX_LABEL]
    data = b64decode_param(params, "content_b64", limit=MAX_CERT)
    if not data.lstrip().startswith(b"-----BEGIN"):
        raise UserError("The file is not PEM encoded (it must start with -----BEGIN).")
    return name, label, data


def _details(ctx, path: str) -> dict:
    """Subject, expiry and fingerprint, read by openssl from the stored file (argument vector)."""
    res = ctx.run(["openssl", "x509", "-noout", "-subject", "-enddate", "-fingerprint", "-sha256", "-in", path],
                  timeout=10)
    info = {"subject": None, "not_after": None, "fingerprint": None}
    for line in res.stdout.splitlines():
        if line.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = line.split("=", 1)[1].strip()
        elif "Fingerprint=" in line:
            info["fingerprint"] = line.split("=", 1)[1].strip()
    return info


def _store(ctx, name: str, stored: str, label: str, file_type: str) -> dict:
    details = _details(ctx, f"certs/{stored}")
    if not details["subject"]:
        ctx.path("certs", stored).unlink(missing_ok=True)
        raise UserError(f"{name} is not a readable X.509 certificate.")
    entry = {"name": name, "stored": stored, "label": label, "type": file_type, **details,
             "uploaded_by": ctx.user, "uploaded_at": utcnow()}
    items = [item for item in _index(ctx) if item["stored"] != stored]
    items.append(entry)
    _save_index(ctx, items)
    return {**entry, "node": ctx.agent_name}


def vulnerable_upload(params, ctx):
    name, label, data = _inputs(params)
    if BLOCKED_IN_NAME.search(name):
        raise UserError(BLOCKED_RULE)
    ctx.path("certs", name).write_bytes(data)                  # stored under the uploaded file name
    # SINK: the uploaded file name sits between single quotes in a bash command line. The name rules block
    # ; & | ` < > and line breaks, not a quote or $( ): a ' ends the quoting and $(…) is expanded by bash.
    res = ctx.shell(f"file -b 'certs/{name}'", shell="/bin/bash", timeout=10, merge_stderr=True)
    file_type = " ".join(res.output.split())[:300]
    if "PEM certificate" not in file_type:
        ctx.path("certs", name).unlink(missing_ok=True)
        raise UserError(f"{name} is not a PEM certificate (file: {file_type or 'no answer'}).")
    return _store(ctx, name, name, label, file_type)


def secure_upload(params, ctx):
    name, label, data = _inputs(params)
    items = _index(ctx)
    number = 1 + max([0] + [int(m.group(1)) for item in items
                            if (m := re.fullmatch(r"cert-(\d+)\.pem", item["stored"]))])
    stored = f"cert-{number:04d}.pem"                          # a generated name: the uploaded one is only data
    ctx.path("certs", stored).write_bytes(data)
    res = ctx.run(["file", "-b", "--", f"certs/{stored}"], timeout=10, merge_stderr=True)
    file_type = " ".join(res.output.split())[:300]
    if "PEM certificate" not in file_type:
        ctx.path("certs", stored).unlink(missing_ok=True)
        raise UserError(f"{name} is not a PEM certificate (file: {file_type or 'no answer'}).")
    return _store(ctx, name, stored, label, file_type)


def list_certificates(params, ctx):
    return {"certificates": list(reversed(_index(ctx))), "node": ctx.agent_name}


def seed(ws):
    certs = ws / "certs"
    certs.mkdir(parents=True, exist_ok=True)
    index = []
    details = {
        "portal.nexaops.internal.pem": ("C=DE, O=NexaOps GmbH, OU=Platform Operations, CN=portal.nexaops.internal",
                                        "Apr 15 09:30:00 2027 GMT"),
        "api.nexaops.internal.crt": ("C=DE, O=NexaOps GmbH, OU=Platform Operations, CN=api.nexaops.internal",
                                     "Sep  2 12:00:00 2027 GMT"),
        "mail-01.nexaops.internal.pem": ("C=DE, O=NexaOps GmbH, OU=Platform Operations, CN=mail-01.nexaops.internal",
                                         "Dec 31 08:00:00 2026 GMT"),
    }
    fingerprints = {
        "portal.nexaops.internal.pem": "B0:3F:86:7C:85:91:0F:55:EB:FF:62:0D:87:0D:1C:31:13:46:57:2B:97:CE:3F:FB:ED:49:6E:BB:A7:42:0C:DB",
        "api.nexaops.internal.crt": "6F:6D:BA:65:F3:88:22:FF:3D:05:DE:21:9D:D9:3C:DD:05:C2:43:49:4A:90:B9:1A:B5:1F:52:8A:96:1F:49:16",
        "mail-01.nexaops.internal.pem": "8D:7F:84:CF:08:3F:3A:68:CB:8E:AC:20:04:62:5D:01:CE:BD:A1:1D:0A:AA:A9:52:5E:3D:1B:C8:6E:B7:4E:EC",
    }
    for name, (label, uploaded_at, pem) in SEEDED.items():
        (certs / name).write_text(pem)
        subject, not_after = details[name]
        index.append({"name": name, "stored": name, "label": label, "type": "PEM certificate",
                      "subject": subject, "not_after": not_after, "fingerprint": fingerprints[name],
                      "uploaded_by": "dana.whitfield", "uploaded_at": uploaded_at})
    (certs / "index.json").write_text(json.dumps(index, indent=1) + "\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "certs.upload" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} through the file name of a certificate uploaded with a GraphQL "
                "multipart request")
    return None
