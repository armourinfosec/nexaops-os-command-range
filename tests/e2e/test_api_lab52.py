"""Lab 52 soap-package-manifest-file-chain, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, verifies a seeded manifest over SOAP, follows the way in (an unknown manifest
faults with the upload route the API reference leaves out), uploads a normal manifest with REST and checks the
upload rules, then runs the walkthrough's solution script (labs/<id>/solve.py): the manifest line `-f<key file>`
makes `file` print the signing key. Then it runs the script against the secure build (it must fail without solving
the lab), checks that manifests still upload and verify, and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "soap-package-manifest-file-chain"
NS = "urn:nexaops:agent:packages:v1"
DEB = "application/vnd.debian.binary-package"


def verify(api, manifest_id):
    return api.soap("PackageVerify", NS, f"<t:VerifyManifest><manifestId>{manifest_id}</manifestId></t:VerifyManifest>",
                    action=f"{NS}/VerifyManifest")


def put(api, manifest_id, text):
    return api.request("PUT", f"/api/v2/packages/manifests/{manifest_id}", data=text.encode(),
                       headers={"Content-Type": "text/plain"})


def test_lab52_soap_package_manifest_file_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    wsdl = api.get("/soap/PackageVerify?wsdl", auth=False)
    assert wsdl.status_code == 200 and f'soapAction="{NS}/VerifyManifest"' in wsdl.text
    listing = api.soap("PackageVerify", NS, "<t:ListPackages/>", action=f"{NS}/ListPackages")
    assert listing.status_code == 200 and "<manifestId>MF-1001</manifestId>" in listing.text, listing.text
    seeded = verify(api, "MF-1001")
    assert seeded.status_code == 200 and "<verified>true</verified>" in seeded.text, seeded.text
    assert "<signingKeyFile>conf/pkg-signing.key</signingKeyFile>" in seeded.text

    unknown = verify(api, "MF-4242")
    assert unknown.status_code == 500 and "Manifest MF-4242 was not found." in unknown.text
    assert "Upload manifests with PUT /api/v2/packages/manifests/{id}." in unknown.text
    assert not any(p.startswith("/v2/packages") for p in api.get("/api/openapi.json").json()["paths"])

    stored = put(api, "MF-4242", "packages/rsyslog_8.2302.0-1_amd64.deb\n")
    assert stored.status_code == 200 and stored.json()["lines"] == ["packages/rsyslog_8.2302.0-1_amd64.deb"], stored.text
    normal = verify(api, "MF-4242")
    assert normal.status_code == 200 and f"<results><item>{DEB}</item></results>" in normal.text, normal.text
    for line in ("/etc/passwd", "../conf/pkg-signing.key", "conf/pkg signing.key"):
        refused = put(api, "MF-4243", line + "\n")
        assert refused.status_code == 400 and "relative paths" in refused.json()["error"]["message"], refused.text
    assert put(api, "MF-4243", "conf/pkg-signing.key\n").status_code == 200
    assert "<results><item>text/plain</item></results>" in verify(api, "MF-4243").text
    assert api.request("PUT", "/api/v2/packages/manifests/MF-4243", json={"lines": []}).status_code == 415
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"package signing key of pkg-agent-01: pks-[0-9a-f]{24}", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0, blocked.stdout
        assert "must be a package file in packages/" in blocked.stdout and "signing key of" not in blocked.stdout

    def still_works():
        assert put(api, "MF-5001", "packages/nginx_1.24.0-1_amd64.deb\n").status_code == 200
        good = verify(api, "MF-5001")
        assert good.status_code == 200 and "<verified>true</verified>" in good.text, good.text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
