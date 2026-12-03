"""Lab 46 - rest-config-bundle-v1-chain (configuration bundles: v1 paths become tar options, no shell)."""
import base64
import io
import tarfile

import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only


def payload(agent, long=False):
    """The walkthrough's paths; in the container the workspace is /srv/agent, here it is a temporary folder."""
    conf = agent.workspace / "conf"
    return [f"--directory={conf}" if long else f"-C{conf}", "bundle-signing.key"]


@pytest.fixture
def agent(make_agent):
    return make_agent("api_config_bundles")


def unpack(fetched: dict) -> dict:
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(fetched["content_b64"])), mode="r:gz") as tar:
        return {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers() if m.isfile()}


def key_of(agent) -> str:
    return agent.state["secrets"]["signing_key"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_presets_and_fetch(agent, mode):
    agent.set_mode(mode)
    created = run(agent, "bundles.create", {"preset": "agent"})
    assert created["id"] == "CB-1001" and created["files"] == ["nexaops-agent/agent.yaml"]
    assert "FetchBundle" in created["download"] and created["config_root"] == "/srv/agent/etc"
    files = unpack(run(agent, "bundles.fetch", {"bundleId": "CB-1001"}))
    # The agent configuration names the signing key file, outside the configuration root.
    assert "signing_key_file: /srv/agent/conf/bundle-signing.key" in files["nexaops-agent/agent.yaml"]
    logging = run(agent, "bundles.create", {"preset": "logging"})
    assert logging["files"] == ["rsyslog/rsyslog.conf", "logrotate/nexaops"]
    listed = run(agent, "bundles.list", {})
    assert [b["id"] for b in listed["bundles"]] == ["CB-1001", "CB-1002"] and "nginx" in listed["presets"]
    assert run(agent, "bundles.get", {"bundleId": "cb-1002"})["source"] == "preset:logging"
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_v1_paths_still_work(agent, mode):
    agent.set_mode(mode)
    created = run(agent, "bundles.create.v1", {"paths": ["nginx/sites", "haproxy/haproxy.cfg"]})
    assert sorted(created["files"]) == ["haproxy/haproxy.cfg", "nginx/sites/portal.conf", "nginx/sites/status.conf"]
    assert created["source"] == "v1:paths"


def test_v1_check_refuses_absolute_paths_and_dot_dot(agent):
    for path in ("/srv/agent/conf/bundle-signing.key", "../conf/bundle-signing.key", "nginx/../../conf"):
        message = rejected(agent, "bundles.create.v1", {"paths": [path]})
        assert message.startswith("Paths must be relative to the configuration root")
    assert rejected(agent, "bundles.create.v1", {"paths": ["-C", "/srv/agent/conf"]}).startswith("Paths must be")


def test_missing_path_shows_tar_message(agent):
    message = rejected(agent, "bundles.create.v1", {"paths": ["nginx/missing.conf"]})
    assert message.startswith("The bundle could not be built: tar: nginx/missing.conf: Cannot stat")


def test_directory_option_adds_the_signing_key(agent):
    created = run(agent, "bundles.create.v1", {"paths": payload(agent)})
    assert created["files"] == ["bundle-signing.key"]
    assert agent.status()["solved"] is False          # built, not yet returned to anyone
    fetched = run(agent, "bundles.fetch", {"bundleId": created["id"]})
    assert unpack(fetched)["bundle-signing.key"].strip() == key_of(agent)
    status = agent.status()
    assert status["solved"] is True and "signing key" in status["evidence"][0]["summary"]
    assert audit_commands(agent) == []


def test_long_directory_option_works_too(agent):
    created = run(agent, "bundles.create.v1", {"paths": payload(agent, long=True)})
    run(agent, "bundles.fetch", {"bundleId": created["id"]})
    assert agent.status()["solved"] is True


def test_secure_blocks_the_options(agent):
    agent.set_mode("secure")
    for paths in (payload(agent), payload(agent, long=True), ["nginx", "-C/srv/agent"], ["-C/srv/agent/conf", "x"],
                  ["bundle-signing.key"], ["nginx/missing.conf"]):
        assert rejected(agent, "bundles.create.v1", {"paths": paths}).startswith("Unknown configuration path")
    assert run(agent, "bundles.list", {})["bundles"] == [] and agent.status()["solved"] is False


def test_fetch_in_secure_mode_never_solves(agent):
    created = run(agent, "bundles.create.v1", {"paths": payload(agent)})
    agent.set_mode("secure")
    run(agent, "bundles.fetch", {"bundleId": created["id"]})
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "bundles.create", {"preset": "etc"}) == "preset must be one of agent, haproxy, logging, nginx."
    for paths in (None, [], "nginx", ["nginx"] * 9):
        assert rejected(agent, "bundles.create.v1", {"paths": paths}).startswith("paths must be a list of 1 to 8")
    assert rejected(agent, "bundles.create.v1", {"paths": [""]}) == "paths must be a list of non-empty strings."
    for bundle_id in ("", "CB-9999", "../conf", "index"):
        assert rejected(agent, "bundles.fetch", {"bundleId": bundle_id}).startswith("Unknown bundle.")


def test_reset_rotates_the_key_and_clears_bundles(agent):
    run(agent, "bundles.create", {"preset": "nginx"})
    before = key_of(agent)
    agent.reset()
    assert key_of(agent) != before and key_of(agent).startswith("bsk-")
    assert run(agent, "bundles.list", {})["bundles"] == []
    assert agent.workspace.joinpath("conf", "bundle-signing.key").read_text().strip() == key_of(agent)
