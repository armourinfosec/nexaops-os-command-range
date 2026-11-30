"""Lab 12 - env-linux-log-search."""
import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
OP = "logs.search"


@pytest.fixture
def agent(make_agent):
    return make_agent("log_search")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_search(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"keyword": "INFO", "source": "application", "limit": 10})
    assert result["matches"] == 10 and result["output"].splitlines()[0].split(":", 1)[0].isdigit()


def test_filters(agent):
    assert rejected(agent, OP, {"keyword": "a b", "source": "application"}) == "Keyword must be a single word."
    for word in ("error;printenv", "error;env", "x;cat${IFS}/etc/passwd", "x;cat</proc/self/environ", "x;sh"):
        assert rejected(agent, OP, {"keyword": word, "source": "application"}) == "Keyword contains a blocked term."


@pytest.mark.parametrize("payload", ["error;pr''intenv;#", "error;e\\nv;#", "error;/usr/bin/print?nv${IFS}LOG_SHIPPER_TOKEN;#"])
def test_quote_and_glob_bypass_discloses_token(agent, payload):
    token = agent.state["secrets"]["shipper_token"]
    result = run(agent, OP, {"keyword": payload, "source": "application", "limit": 10})
    assert token in result["output"]
    assert agent.status()["solved"] is True


def test_secure_searches_literally(agent):
    agent.set_mode("secure")
    result = run(agent, OP, {"keyword": "error;pr''intenv;#", "source": "application", "limit": 10})
    assert result["matches"] == 0 and result["output"] == ""
    assert agent.status()["solved"] is False
