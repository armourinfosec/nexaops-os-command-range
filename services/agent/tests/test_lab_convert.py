"""Lab 6 - argument-file-conversion (zip, no shell)."""
import base64
import gzip
import io
import zipfile

import pytest

from conftest import audit_commands, b64, debian_only, rejected, run

pytestmark = debian_only
OP = "convert.run"
DOC = b"hostname,owner\napp-01,Platform Engineering\n" * 40


@pytest.fixture
def agent(make_agent):
    return make_agent("file_conversion")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_zip(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"filename": "Server list Q4.csv", "content_b64": b64(DOC), "target_format": "zip",
                             "compression_level": 9, "save_as": "server-list"})
    assert result["output_filename"] == "server-list.zip"
    archive = zipfile.ZipFile(io.BytesIO(base64.b64decode(result["output_b64"])))
    assert archive.namelist() == ["Server_list_Q4.csv"] and archive.read("Server_list_Q4.csv") == DOC


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_gzip(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"filename": "notes.txt", "content_b64": b64(DOC), "target_format": "gzip",
                             "compression_level": 6})
    assert result["output_filename"] == "notes.txt.gz"
    assert gzip.decompress(base64.b64decode(result["output_b64"])) == DOC


@pytest.mark.parametrize("save_as", ["bundle.zip -T -TT=id;#", "bundle.zip -T -TT id x.zip",
                                     "bundle.zip -T --unzip-command=id;#"])
def test_option_injection_runs_id(agent, save_as):
    result = run(agent, OP, {"filename": "notes.txt", "content_b64": b64(DOC), "target_format": "zip",
                             "compression_level": 6, "save_as": save_as})
    assert result["output_b64"] is None
    assert "id" in audit_commands(agent)
    assert agent.status()["solved"] is True


def test_semicolon_alone_is_inert_without_a_shell(agent):
    result = run(agent, OP, {"filename": "notes.txt", "content_b64": b64(DOC), "target_format": "zip",
                             "compression_level": 6, "save_as": "bundle.zip;id"})
    assert "id" not in audit_commands(agent)
    assert result["output_filename"] == "bundle.zip;id.zip"
    assert agent.status()["solved"] is False


def test_secure_rejects_extra_arguments(agent):
    agent.set_mode("secure")
    msg = rejected(agent, OP, {"filename": "notes.txt", "content_b64": b64(DOC), "target_format": "zip",
                               "compression_level": 6, "save_as": "bundle.zip -T -TT=id;#"})
    assert msg.startswith("Use letters, digits")
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False
