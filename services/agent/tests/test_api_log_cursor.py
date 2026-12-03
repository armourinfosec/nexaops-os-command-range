"""Lab 19 - rest-log-cursor-file (a forged pagination cursor's file name reaches dash)."""
import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
OP = "logs.entries"
BAD = "The cursor is not valid for this log."


@pytest.fixture
def agent(make_agent):
    return make_agent("api_log_cursor")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_paging_through_the_archive(agent, mode):
    agent.set_mode(mode)
    first = run(agent, OP, {"source": "application", "limit": 50})
    assert first["file"] == "application-2026-11-30.log" and first["count"] == 50
    assert first["next"] == {"file": "application-2026-11-30.log", "offset": 51}
    last = run(agent, OP, {"source": "application", "file": "application-2026-11-30.log", "offset": 101,
                           "limit": 50})
    assert last["count"] == 20 and last["next"] == {"file": "application-2026-11-29.log", "offset": 1}
    older = run(agent, OP, {"source": "auth", "file": "auth-2026-11-28.log", "offset": 1, "limit": 200})
    assert older["count"] == 120 and older["next"] is None
    assert first["entries"][0] != older["entries"][0]
    assert agent.status()["solved"] is False


def test_both_modes_return_the_same_page(tmp_path):
    from nexaops_agent.core import Agent

    vulnerable = Agent("api_log_cursor", workspace=tmp_path / "a", name="a")
    secure = Agent("api_log_cursor", workspace=tmp_path / "b", name="b")
    secure.set_mode("secure")
    params = {"source": "network", "file": "network-2026-11-29.log", "offset": 7, "limit": 9}
    assert run(vulnerable, OP, params)["entries"] == run(secure, OP, params)["entries"]


def test_forged_cursor_file_returns_the_signing_key(agent):
    key = agent.state["secrets"]["signing_key"]
    result = run(agent, OP, {"source": "application", "file": 'x";cd conf;cat archive-signing.key;"', "offset": 1})
    assert key in result["entries"]
    status = agent.status()
    assert status["solved"] is True and "archive signing key" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("name", ["x$(cd conf;cat archive-signing.key)", "x`cd conf;cat archive-signing.key`"])
def test_substitution_inside_the_quotes_leaks_through_the_error(agent, name):
    # tail names the file it could not open, and the error reaches the API client.
    key = agent.state["secrets"]["signing_key"]
    message = rejected(agent, OP, {"source": "application", "file": name, "offset": 1})
    assert message.startswith("The log archive could not be read: tail:") and key in message
    status = agent.status()
    assert status["solved"] is True and "archive signing key" in status["evidence"][0]["summary"]


def test_slash_is_refused_so_traversal_alone_does_not_work(agent):
    assert rejected(agent, OP, {"source": "application", "file": "../conf/archive-signing.key"}) == BAD
    assert rejected(agent, OP, {"source": "application", "file": "..", "offset": 1}).startswith(
        "The log archive could not be read: tail:")
    assert agent.status()["solved"] is False


def test_secure_only_reads_indexed_files(agent):
    agent.set_mode("secure")
    for name in ('x";cd conf;cat archive-signing.key;"', "x$(cd conf;cat archive-signing.key)",
                 "../conf/archive-signing.key", "index.json", "auth-2026-11-30.log"):
        assert rejected(agent, OP, {"source": "application", "file": name, "offset": 1}) == BAD
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"source": "kernel"}) == "Unknown log source."
    assert rejected(agent, OP, {"source": "auth", "offset": "1;id"}) == BAD
    assert rejected(agent, OP, {"source": "auth", "limit": 500}) == "limit must be between 1 and 200."
