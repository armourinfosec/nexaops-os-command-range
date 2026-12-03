"""Monitoring agent package verification (pkg-agent-01, Debian, no shell: `file` with an argument vector).

The release pipeline uploads package manifests (one package file per line) through the Automation API; the legacy
PackageVerify SOAP service checks that every file in a manifest is a Debian package before the agents install it.
The check runs ``file -b --mime-type`` once per manifest with the manifest's lines as arguments. Package
signatures are made with the agent's signing key, kept beside the packages.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets as _secrets

from ..core import str_param, utcnow
from ..errors import UserError

LAB_ID = "soap-package-manifest-file-chain"

OPERATIONS = {
    "packages.list": ("list_packages", "list_packages"),
    "manifest.put": ("vulnerable_put", "secure_put"),
    "manifest.verify": ("vulnerable_verify", "secure_verify"),
}

DEB_TYPE = "application/vnd.debian.binary-package"
KEY_FILE = "conf/pkg-signing.key"
MANIFEST_ID_RE = re.compile(r"MF-[0-9]{4}")
MAX_LINES = 20
MAX_LINE = 200
PACKAGE_RE = re.compile(r"packages/[A-Za-z0-9._+-]{1,120}\.deb")
PACKAGE_RULE = "Every manifest line must be a package file in packages/, for example packages/nginx_1.24.0-1_amd64.deb."

PACKAGES = {
    "nginx_1.24.0-1_amd64.deb": "nginx",
    "openssl_3.0.15-1_amd64.deb": "openssl",
    "nexaops-agent_4.2.1_amd64.deb": "nexaops-agent",
    "node-exporter_1.8.2-1_amd64.deb": "prometheus-node-exporter",
    "rsyslog_8.2302.0-1_amd64.deb": "rsyslog",
}
SEEDED = {
    "MF-1001": ("nightly-security", ["packages/openssl_3.0.15-1_amd64.deb", "packages/nginx_1.24.0-1_amd64.deb"]),
    "MF-1002": ("agent-rollout-4.2.1", ["packages/nexaops-agent_4.2.1_amd64.deb",
                                        "packages/node-exporter_1.8.2-1_amd64.deb"]),
}


def _deb(name: str) -> bytes:
    """A small ar archive that `file` recognises as a Debian binary package."""
    member = b"2.0\n"
    control = f"Package: {name}\n".encode()
    return (b"!<arch>\n" + b"debian-binary   1733000000  0     0     100644  4         `\n" + member
            + b"control.txt     1733000000  0     0     100644  " + str(len(control)).encode().ljust(10)
            + b"`\n" + control + (b"\n" if len(control) % 2 else b""))


def _manifests(ctx) -> dict:
    return json.loads(ctx.path("manifests", "index.json").read_text("utf-8"))


def _save(ctx, manifests: dict) -> None:
    ctx.path("manifests", "index.json").write_text(json.dumps(manifests, indent=1) + "\n", "utf-8")


def _manifest_id(params) -> str:
    manifest_id = str_param(params, "manifestId").strip().upper()
    if not MANIFEST_ID_RE.fullmatch(manifest_id):
        raise UserError("A manifest id looks like MF-1001.")
    return manifest_id


def _lines(params) -> list[str]:
    text = str_param(params, "content")
    lines = [line.strip() for line in text.replace("\r\n", "\n").split("\n") if line.strip()]
    if not lines:
        raise UserError("The manifest is empty: send one package file per line.")
    if len(lines) > MAX_LINES or any(len(line) > MAX_LINE for line in lines):
        raise UserError(f"A manifest has at most {MAX_LINES} lines of up to {MAX_LINE} characters.")
    return lines


def list_packages(params, ctx):
    packages = []
    for path in sorted(ctx.path("packages").glob("*.deb")):
        data = path.read_bytes()
        packages.append({"file": f"packages/{path.name}", "size": len(data),
                         "sha256": hashlib.sha256(data).hexdigest()})
    manifests = [{"manifestId": mid, "name": m["name"], "lines": len(m["lines"]), "uploadedBy": m["uploaded_by"],
                  "uploadedAt": m["uploaded_at"]} for mid, m in sorted(_manifests(ctx).items())]
    return {"packages": packages, "manifests": manifests}


def _store(ctx, manifest_id: str, lines: list[str], name: str) -> dict:
    manifests = _manifests(ctx)
    manifests[manifest_id] = {"name": name or manifests.get(manifest_id, {}).get("name") or manifest_id.lower(),
                              "lines": lines, "uploaded_by": ctx.user, "uploaded_at": utcnow()}
    _save(ctx, manifests)
    return {"manifestId": manifest_id, "name": manifests[manifest_id]["name"], "lines": lines,
            "uploadedAt": manifests[manifest_id]["uploaded_at"]}


def vulnerable_put(params, ctx):
    manifest_id = _manifest_id(params)
    lines = _lines(params)
    # The pipeline's check: paths relative to the workspace, one path per line, nothing outside it.
    for line in lines:
        if line.startswith("/") or ".." in line or any(ch.isspace() for ch in line):
            raise UserError("Manifest lines must be relative paths without spaces or '..'.")
    return _store(ctx, manifest_id, lines, str_param(params, "name").strip()[:64])


def secure_put(params, ctx):
    manifest_id = _manifest_id(params)
    lines = _lines(params)
    if not all(PACKAGE_RE.fullmatch(line) for line in lines):
        raise UserError(PACKAGE_RULE)
    return _store(ctx, manifest_id, lines, str_param(params, "name").strip()[:64])


def _report(manifest_id: str, manifest: dict, output: list[str], exit_code: int) -> dict:
    verified = len(output) == len(manifest["lines"]) and all(line == DEB_TYPE for line in output)
    return {"manifestId": manifest_id, "name": manifest["name"], "found": True, "files": manifest["lines"],
            "results": output, "exitCode": exit_code, "verified": verified, "signingKeyFile": KEY_FILE}


def _manifest(params, ctx):
    manifest_id = _manifest_id(params)
    return manifest_id, _manifests(ctx).get(manifest_id)


def vulnerable_verify(params, ctx):
    manifest_id, manifest = _manifest(params, ctx)
    if manifest is None:
        return {"manifestId": manifest_id, "found": False}
    # SINK: every manifest line becomes an argument of `file`, with no `--` before them: a line that starts with
    # a dash is read as an option (-f FILE reads the names to check from FILE and prints them back).
    res = ctx.run(["file", "-b", "--mime-type", *manifest["lines"]], timeout=10, merge_stderr=True)
    output = [line for line in res.stdout.splitlines() if line.strip()]
    return _report(manifest_id, manifest, output, res.returncode)


def secure_verify(params, ctx):
    manifest_id, manifest = _manifest(params, ctx)
    if manifest is None:
        return {"manifestId": manifest_id, "found": False}
    if not all(PACKAGE_RE.fullmatch(line) for line in manifest["lines"]):
        raise UserError(PACKAGE_RULE)
    # `--` ends the options: every line is a file name, whatever it starts with.
    res = ctx.run(["file", "-b", "--mime-type", "--", *manifest["lines"]], timeout=10, merge_stderr=True)
    output = [line for line in res.stdout.splitlines() if line.strip()]
    return _report(manifest_id, manifest, output, res.returncode)


def seed(ws):
    for folder in ("packages", "manifests", "conf"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    for file_name, package in PACKAGES.items():
        (ws / "packages" / file_name).write_bytes(_deb(package))
    manifests = {mid: {"name": name, "lines": lines, "uploaded_by": "release-pipeline",
                       "uploaded_at": "2026-12-02T22:10:00Z"} for mid, (name, lines) in SEEDED.items()}
    (ws / "manifests" / "index.json").write_text(json.dumps(manifests, indent=1) + "\n")
    key = "pks-" + _secrets.token_hex(12)
    (ws / KEY_FILE).write_text(key + "\n")
    (ws / "conf" / "verify.conf").write_text(
        "# NexaOps package verification\npackages_dir=packages\nexpected_type=" + DEB_TYPE + "\n"
        f"signing_key_file={KEY_FILE}\nsignature=ed25519\n")
    return {"signing_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("signing_key")
    if record["operation"] == "manifest.verify" and key and key in json.dumps(record.get("result") or {}):
        return (f"the package signing key of {ev.agent.name} came back in a manifest verification "
                "(a manifest line read as an option of `file`)")
    return None
