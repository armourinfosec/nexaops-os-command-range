"""Lab 44 - rest-login-banner-prompt-chain (Automation API login banners, bash): bash prompt expansion
(${template@P}) decodes \\044 into "$" and then runs the command substitution it spells."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
TARGET = {"site": "FRA1", "host": "app-01", "fqdn": "app-01.nexaops.internal"}
PAYLOAD = r"Authorised use only \044(cat conf/banner-signing.key)"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_login_banners")


def key(agent) -> str:
    return agent.state["secrets"]["signing_key"]


def render(agent, **target):
    return run(agent, "banners.render", {**TARGET, **target})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_preview_get_and_edit(agent, mode):
    agent.set_mode(mode)
    lines = render(agent)["lines"]
    assert lines[0] == "NexaOps managed host app-01 (app-01.nexaops.internal)"
    assert lines[1] == "Frankfurt Data Center - authorised use only" and lines[2].startswith("Banner checked ")
    template = run(agent, "banners.get", {"site": "fra1"})
    assert template["template"].startswith(r"NexaOps managed host \h (\H)\n")
    assert template["editableBy"] == "Administrator"
    edited = run(agent, "banners.update", {"site": "FRA1", "template": r"\h: maintenance tonight 22:00\nThanks"},
                 user="dana.whitfield")
    assert edited["updatedBy"] == "dana.whitfield"
    assert render(agent)["lines"] == ["app-01: maintenance tonight 22:00", "Thanks"]
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "banners.render", {**TARGET, "site": "AMS9"}) == "Unknown site."
    assert rejected(agent, "banners.render", {**TARGET, "host": "app 01"}) == "Unknown host."
    assert rejected(agent, "banners.update", {"site": "FRA1", "template": " "}) == "template is required."
    assert rejected(agent, "banners.update", {"site": "FRA1", "template": "x" * 301}).startswith("A banner template is at most")


@pytest.mark.parametrize("template", ["$(cat conf/banner-signing.key)", "`id`", "x; id", "x | id", "x && id",
                                      "x > y", "a\nb"])
def test_the_filter_refuses_the_obvious(agent, template):
    assert rejected(agent, "banners.update", {"site": "FRA1", "template": template}).startswith(
        "A banner template may not contain")


def test_octal_escape_spells_a_command_substitution(agent):
    stored = run(agent, "banners.update", {"site": "FRA1", "template": PAYLOAD}, user="dana.whitfield")
    assert stored["template"] == PAYLOAD and agent.status()["solved"] is False
    lines = render(agent)["lines"]
    assert lines == [f"Authorised use only {key(agent)}"]
    status = agent.status()
    assert status["solved"] is True and "signing key" in status["evidence"][0]["summary"]


def test_any_command_runs_inside_the_preview(agent):
    run(agent, "banners.update", {"site": "DFW1", "template": r"\h \044(whoami)"})
    assert render(agent, site="DFW1", host="db-01", fqdn="db-01.nexaops.internal")["lines"] == ["db-01 svc-agent"]
    assert audit_commands(agent) == ["whoami"] and agent.status()["solved"] is False


def test_dash_would_not_have_it(agent):
    # The same text in a POSIX sh is just text: only bash's prompt expansion turns it into a command.
    res = __import__("subprocess").run(["dash", "-c", r'printf "%s\n" "\044(whoami)"'], capture_output=True,
                                       text=True)
    assert res.stdout.strip() == r"\044(whoami)"


def test_secure_refuses_escapes_and_renders_literally(agent):
    agent.set_mode("secure")
    assert rejected(agent, "banners.update", {"site": "FRA1", "template": PAYLOAD}).startswith(
        "A banner template is printable text")
    assert rejected(agent, "banners.update", {"site": "FRA1", "template": "$HOME"}).startswith(
        "A banner template is printable text")
    # A template stored before the fix is rendered as text, never expanded.
    agent.set_mode("vulnerable")
    run(agent, "banners.update", {"site": "FRA1", "template": PAYLOAD})
    agent.set_mode("secure")
    assert render(agent)["lines"] == [r"Authorised use only \044(cat conf/banner-signing.key)"]
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_reset_restores_templates_and_rotates_the_key(agent):
    before = key(agent)
    run(agent, "banners.update", {"site": "FRA1", "template": PAYLOAD})
    agent.reset()
    assert key(agent) != before and key(agent).startswith("lbk-") and len(key(agent)) == 28
    assert run(agent, "banners.get", {"site": "FRA1"})["template"].startswith(r"NexaOps managed host \h")
    assert (agent.workspace / "conf" / "banner-signing.key").read_text().strip() == key(agent)
