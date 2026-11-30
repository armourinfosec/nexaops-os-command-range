"""Lab 5 - file-image-filename (ImageMagick)."""
import base64
import io

import pytest

Image = pytest.importorskip("PIL.Image")  # Debian image only

from conftest import b64, debian_only, rejected, run

pytestmark = debian_only
OP = "media.process"


@pytest.fixture
def agent(make_agent):
    return make_agent("media_processing")


@pytest.fixture
def png():
    buf = io.BytesIO()
    Image.new("RGB", (320, 200), (30, 120, 200)).save(buf, format="PNG")
    return b64(buf.getvalue())


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
@pytest.mark.parametrize("operation,size", [("thumbnail", (128, 80)), ("resize", (160, 100)),
                                            ("grayscale", (320, 200)), ("rotate", (200, 320))])
def test_operations(agent, png, mode, operation, size):
    agent.set_mode(mode)
    result = run(agent, OP, {"filename": "rack photo.png", "content_b64": png, "operation": operation,
                             "width": 160, "height": 100})
    assert result["exit_code"] == 0 and result["output_filename"].endswith(".png")
    image = Image.open(io.BytesIO(base64.b64decode(result["output_b64"])))
    assert image.size == size
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_metadata(agent, png, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"filename": "rack.png", "content_b64": png, "operation": "metadata"})
    assert "Geometry" in result["details"] and "320x200" in result["details"]


def test_filename_injection_creates_marker(agent, png):
    run(agent, OP, {"filename": "$(touch nexaops-proof).png", "content_b64": png, "operation": "thumbnail"})
    assert (agent.workspace / "media" / "nexaops-proof").exists()
    assert agent.status()["solved"] is True


def test_secure_treats_name_as_data(agent, png):
    agent.set_mode("secure")
    result = run(agent, OP, {"filename": "$(touch nexaops-proof).png", "content_b64": png, "operation": "thumbnail"})
    assert result["exit_code"] == 0
    assert not (agent.workspace / "media" / "nexaops-proof").exists()
    assert agent.status()["solved"] is False


def test_rejects_paths(agent, png):
    assert rejected(agent, OP, {"filename": "../x.png", "content_b64": png, "operation": "thumbnail"}) \
        == "The file name is not valid."
