"""Lab 34 - graphql-port-check-aliases (port checks as a boolean oracle, dash)."""
import pytest

from conftest import closed_port, debian_only, rejected, run

pytestmark = debian_only


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_port_checks")


def pin_of(agent) -> str:
    return agent.state["secrets"]["maintenance_pin"]


def probe(agent, condition: str) -> bool:
    """One boolean question, as one aliased portOpen field would ask it."""
    return run(agent, "ports.check", {"host": f";{condition} #", "port": 22})["open"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_open_and_closed_ports(agent, listener, mode):
    agent.set_mode(mode)
    assert run(agent, "ports.check", {"host": "127.0.0.1", "port": listener})["open"] is True
    assert run(agent, "ports.check", {"host": "127.0.0.1", "port": closed_port()})["open"] is False
    assert agent.status()["solved"] is False


def test_pin_is_seeded_rotated_and_never_returned(agent):
    pin = pin_of(agent)
    assert len(pin) == 6 and pin.isdigit()
    assert (agent.workspace / "conf" / "maintenance.pin").read_text().strip() == pin
    agent.reset()
    assert len(pin_of(agent)) == 6        # a new PIN each reset (equal only by a 1-in-a-million chance)
    answer = run(agent, "ports.check", {"host": "127.0.0.1", "port": 9})
    assert pin_of(agent) not in str(answer)


def test_the_answer_is_one_bit_from_the_shell(agent):
    assert probe(agent, "true") is True and probe(agent, "false") is False


def test_recover_the_pin_and_unlock(agent):
    pin = pin_of(agent)
    recovered = ""
    for position in range(6):
        digits = [d for d in "0123456789" if probe(agent, f"grep -q '^{'.' * position}{d}' conf/maintenance.pin")]
        assert len(digits) == 1
        recovered += digits[0]
    assert recovered == pin
    assert agent.status()["solved"] is False          # knowing the PIN is not enough: it has to be used
    opened = run(agent, "maintenance.unlock", {"pin": recovered})
    assert opened["unlocked"] is True and opened["opened_by"] == "marcus.chen"
    status = agent.status()
    assert status["solved"] is True and "maintenance PIN" in status["evidence"][0]["summary"]


def test_secure_blocks_the_oracle(agent):
    agent.set_mode("secure")
    for host in (";true #", "127.0.0.1;grep -q 1 conf/maintenance.pin", "$(true)", "-e /bin/sh"):
        assert rejected(agent, "ports.check", {"host": host, "port": 22}) == "host must be a host name or IP address."
    assert agent.status()["solved"] is False


def test_unlock_in_secure_mode_does_not_solve(agent):
    agent.set_mode("secure")
    assert run(agent, "maintenance.unlock", {"pin": pin_of(agent)})["unlocked"] is True
    assert agent.status()["solved"] is False


def test_wrong_pins_lock_the_switch_in_both_modes(agent):
    pin = pin_of(agent)
    wrong = f"{(int(pin) + 1) % 10**6:06d}"
    for left in (4, 3, 2, 1):
        assert rejected(agent, "maintenance.unlock", {"pin": wrong}) == \
            f"Wrong maintenance PIN. {left} attempt{'s' if left != 1 else ''} left."
    agent.set_mode("secure")
    assert rejected(agent, "maintenance.unlock", {"pin": wrong}) == "Wrong maintenance PIN. 0 attempts left."
    agent.set_mode("vulnerable")
    assert rejected(agent, "maintenance.unlock", {"pin": pin}).startswith("The maintenance switch is locked")
    assert agent.status()["solved"] is False
    agent.reset()
    assert run(agent, "maintenance.unlock", {"pin": pin_of(agent)})["unlocked"] is True


def test_validation(agent):
    assert rejected(agent, "ports.check", {"host": "", "port": 22}) == "host must be a host name or IP address."
    assert rejected(agent, "ports.check", {"host": "127.0.0.1", "port": 0}) == "port must be between 1 and 65535."
    assert rejected(agent, "ports.check", {"host": "127.0.0.1", "port": "x"}) == "port must be between 1 and 65535."
    assert rejected(agent, "maintenance.unlock", {"pin": "12345"}) == "pin must be six digits."
    assert rejected(agent, "maintenance.unlock", {"pin": "12a456"}) == "pin must be six digits."
