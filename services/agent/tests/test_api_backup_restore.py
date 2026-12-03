"""Lab 41 - rest-restore-options-abbrev (backup restores, tar options past a denylist, no shell)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
ARCHIVE = "ops-config-20261129.tar.gz"
FILES = ["ops-config/cron/nexaops-backup", "ops-config/haproxy/haproxy.cfg", "ops-config/nginx/portal.conf"]


@pytest.fixture
def agent(make_agent):
    return make_agent("api_backup_restore")


def restore(agent, options, archive=ARCHIVE, backup_set="operations"):
    return run(agent, "restore.run", {"set": backup_set, "archive": archive, "options": options})


def test_seeded_archives(agent):
    listed = run(agent, "backups.archives", {"set": "operations"})
    assert [a["archive"] for a in listed["archives"]] == ["ops-config-20261128.tar.gz", ARCHIVE]
    assert listed["archives"][1]["files"] == 3
    network = run(agent, "backups.archives", {"set": "network"})["archives"]
    assert [a["archive"] for a in network] == ["edge-routers-20261129.tar.gz"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_restore_with_documented_options(agent, mode):
    agent.set_mode(mode)
    plain = restore(agent, [])
    assert plain["files"] == FILES and plain["exit_code"] == 0
    assert plain["restored_to"].startswith("/srv/agent/restore/RST-")
    stripped = restore(agent, ["--strip-components=1", "--exclude=*.cfg"])
    assert stripped["files"] == ["cron/nexaops-backup", "nginx/portal.conf"]
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_policy_refuses_the_known_exec_options(agent):
    for option in ("--to-command=whoami", "--checkpoint-action=exec=whoami", "--use-compress-program=whoami",
                   "--info-script=whoami", "--rsh-command=whoami", "--directory=/tmp"):
        message = rejected(agent, "restore.run", {"set": "operations", "archive": ARCHIVE, "options": [option]})
        assert message.startswith("Restore policy: --") and "is not allowed" in message
    for option in ("-I", "-Iwhoami", "--to-command whoami", "--x=$(id)", "--to-comm=who ami"):
        assert rejected(agent, "restore.run", {"set": "operations", "archive": ARCHIVE, "options": [option]}) \
            .startswith("Restore policy: options must be long options")
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_tar_names_the_ambiguous_option(agent):
    # The fingerprint: an abbreviation tar cannot resolve comes back with the full option names.
    message = rejected(agent, "restore.run", {"set": "operations", "archive": ARCHIVE, "options": ["--to"]})
    assert message.startswith("The restore failed: tar: option '--to' is ambiguous; possibilities:")
    assert "'--to-command'" in message and "'--to-stdout'" in message


def test_abbreviated_to_command_runs_whoami(agent):
    result = restore(agent, ["--to-comm=whoami"])
    assert result["exit_code"] == 0 and result["files"] == []          # tar piped every file to the command
    assert result["output"].count("svc-agent") == 3
    assert audit_commands(agent).count("whoami") == 3
    status = agent.status()
    assert status["solved"] is True and "whoami executed by tar" in status["evidence"][0]["summary"]


def test_other_abbreviations_also_work(agent):
    result = restore(agent, ["--to-co=whoami"])
    assert "svc-agent" in result["output"] and agent.status()["solved"] is True


def test_secure_blocks_the_abbreviation(agent):
    agent.set_mode("secure")
    for option in ("--to-comm=whoami", "--to-co=whoami", "--to", "--checkpoint-act=exec=whoami", "--strip-components=9"):
        message = rejected(agent, "restore.run", {"set": "operations", "archive": ARCHIVE, "options": [option]})
        assert message.startswith("Unsupported option") and "--strip-components=0-3" in message
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_validation(agent):
    for backup_set in ("", "../operations", "databases", "Operations"):
        assert rejected(agent, "backups.archives", {"set": backup_set}).startswith("Unknown backup set.")
    for archive in ("", "../network/edge-routers-20261129.tar.gz", "--to-comm=whoami", "missing.tar.gz"):
        assert rejected(agent, "restore.run", {"set": "operations", "archive": archive, "options": []}) \
            .startswith("Unknown archive.")
    assert rejected(agent, "restore.run", {"set": "operations", "archive": ARCHIVE, "options": "--wildcards"}) == \
        "options must be a list of at most 4 tar options."
    assert rejected(agent, "restore.run", {"set": "operations", "archive": ARCHIVE, "options": ["--wildcards"] * 5}) \
        == "options must be a list of at most 4 tar options."


def test_whoami_outside_a_restore_does_not_count(agent):
    from nexaops_agent.core import OpContext

    ctx = OpContext(agent, "unrelated", "t", "interactive")
    ctx.run(["whoami"])
    run(agent, "backups.archives", {"set": "operations"})
    assert agent.status()["solved"] is False


def test_reset_clears_restores(agent):
    restore(agent, [])
    assert any(agent.workspace.joinpath("restore").iterdir())
    agent.reset()
    assert not any(agent.workspace.joinpath("restore").iterdir())
    assert len(run(agent, "backups.archives", {"set": "operations"})["archives"]) == 2
