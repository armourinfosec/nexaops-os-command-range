"""Lab 52 - soap-package-manifest-file-chain (PackageVerify SOAP + manifest upload, Debian, `file` argv)."""
import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
DEB = "application/vnd.debian.binary-package"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_package_verify")


def put(agent, manifest_id, content, name=""):
    return run(agent, "manifest.put", {"manifestId": manifest_id, "content": content, "name": name})


def verify(agent, manifest_id):
    return run(agent, "manifest.verify", {"manifestId": manifest_id})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_manifests_are_listed_and_verified(agent, mode):
    agent.set_mode(mode)
    listing = run(agent, "packages.list", {})
    assert {p["file"] for p in listing["packages"]} >= {"packages/nginx_1.24.0-1_amd64.deb",
                                                        "packages/openssl_3.0.15-1_amd64.deb"}
    assert [m["manifestId"] for m in listing["manifests"]] == ["MF-1001", "MF-1002"]
    seeded = verify(agent, "MF-1001")
    assert seeded["found"] is True and seeded["verified"] is True and seeded["results"] == [DEB, DEB]
    assert seeded["signingKeyFile"] == "conf/pkg-signing.key"
    stored = put(agent, "mf-2001", "packages/rsyslog_8.2302.0-1_amd64.deb\r\n\npackages/nginx_1.24.0-1_amd64.deb\n",
                 name="weekly")
    assert stored["manifestId"] == "MF-2001" and stored["name"] == "weekly" and len(stored["lines"]) == 2
    assert verify(agent, "MF-2001")["results"] == [DEB, DEB]
    missing = put(agent, "MF-2002", "packages/none_1.0_amd64.deb")
    report = verify(agent, "MF-2002")
    assert missing["lines"] == ["packages/none_1.0_amd64.deb"] and report["verified"] is False
    assert "cannot open" in report["results"][0]
    assert verify(agent, "MF-9999") == {"manifestId": "MF-9999", "found": False}
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_ids_and_sizes_are_checked(agent, mode):
    agent.set_mode(mode)
    assert rejected(agent, "manifest.verify", {"manifestId": "1001"}) == "A manifest id looks like MF-1001."
    assert rejected(agent, "manifest.put", {"manifestId": "MF-1", "content": "x"}) == \
        "A manifest id looks like MF-1001."
    assert rejected(agent, "manifest.put", {"manifestId": "MF-3001", "content": "\n \n"}).startswith(
        "The manifest is empty")
    lines = "\n".join(f"packages/p{i}.deb" for i in range(21))
    assert rejected(agent, "manifest.put", {"manifestId": "MF-3001", "content": lines}).startswith(
        "A manifest has at most 20 lines")


def test_the_upload_check_refuses_paths_outside(agent):
    for line in ("/etc/passwd", "../conf/pkg-signing.key", "packages/a b.deb"):
        assert rejected(agent, "manifest.put", {"manifestId": "MF-3001", "content": line}) == \
            "Manifest lines must be relative paths without spaces or '..'."


def test_a_line_read_as_an_option_returns_the_signing_key(agent):
    key = agent.state["secrets"]["signing_key"]
    assert key.startswith("pks-") and len(key) == 28
    stored = put(agent, "MF-4242", "packages/nginx_1.24.0-1_amd64.deb\n-fconf/pkg-signing.key\n")
    assert stored["lines"][1] == "-fconf/pkg-signing.key"
    assert agent.status()["solved"] is False                  # uploading alone is not enough
    report = verify(agent, "MF-4242")
    assert any(key in line for line in report["results"])
    status = agent.status()
    assert status["solved"] is True and "signing key" in status["evidence"][0]["summary"]


def test_the_seeded_conf_file_is_not_the_key(agent):
    put(agent, "MF-4243", "-fconf/verify.conf")
    report = verify(agent, "MF-4243")
    assert any("packages_dir=packages" in line for line in report["results"])
    assert agent.status()["solved"] is False


def test_secure_build_refuses_option_lines(agent):
    agent.set_mode("secure")
    key = agent.state["secrets"]["signing_key"]
    for content in ("-fconf/pkg-signing.key", "packages/nginx_1.24.0-1_amd64.deb\n-f\nconf/pkg-signing.key",
                    "conf/pkg-signing.key", "packages/-f.deb.txt"):
        assert rejected(agent, "manifest.put", {"manifestId": "MF-4242", "content": content}).startswith(
            "Every manifest line must be a package file in packages/")
    assert verify(agent, "MF-1002")["verified"] is True
    assert key not in str(verify(agent, "MF-1001"))
    assert agent.status()["solved"] is False


def test_secure_build_does_not_run_a_manifest_stored_before_the_switch(agent):
    put(agent, "MF-4242", "-fconf/pkg-signing.key")
    agent.set_mode("secure")
    assert rejected(agent, "manifest.verify", {"manifestId": "MF-4242"}).startswith(
        "Every manifest line must be a package file in packages/")
    assert agent.status()["solved"] is False


def test_secure_build_treats_a_dash_name_as_a_file(agent, tmp_path):
    agent.set_mode("secure")
    (agent.workspace / "packages" / "-fconf.deb").write_bytes(b"plain text\n")
    put(agent, "MF-4244", "packages/-fconf.deb")
    assert verify(agent, "MF-4244")["results"] == ["text/plain"]


def test_reset_rotates_the_key_and_drops_uploads(agent):
    key = agent.state["secrets"]["signing_key"]
    put(agent, "MF-4242", "-fconf/pkg-signing.key")
    agent.reset()
    assert agent.state["secrets"]["signing_key"] != key
    assert verify(agent, "MF-4242") == {"manifestId": "MF-4242", "found": False}
    assert (agent.workspace / "conf" / "pkg-signing.key").read_text().strip() == agent.state["secrets"]["signing_key"]
