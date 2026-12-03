"""The host preview (`python3 main.py --screenshot`) runs NexaOps with the host's Python, which may not have the
API libraries the image installs (defusedxml, graphql-core). The preview then starts without that API; a real
start (not a preview) still refuses to run without them."""
import os
import subprocess
import sys
from pathlib import Path

WEB = Path(__file__).resolve().parents[1]

SCRIPT = """
import sys
for name in sys.argv[1].split(","):
    sys.modules[name] = None            # as if the library were not installed
from nexaops import create_app
app = create_app({"TESTING": True})
client = app.test_client()
print("rules", sorted({r.rule.split("/")[1] for r in app.url_map.iter_rules() if r.rule.startswith(("/api", "/soap", "/graphql"))}))
print("login", client.get("/login").status_code)
"""


def _start(tmp_path, preview: bool, missing: str):
    env = dict(os.environ, DATABASE_PATH=str(tmp_path / "nexaops.db"), LIBRARY_DIR=str(tmp_path / "library"),
               LAB_CONTROL_TOKEN="control-token", LAB_ACCOUNT_PASSWORD="NexaOps!2026", WEB_SECRET_KEY="k" * 32,
               NEXAOPS_PREVIEW="1" if preview else "0", PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-c", SCRIPT, missing], cwd=WEB, env=env, capture_output=True, text=True,
                          timeout=60)


def test_preview_starts_without_the_api_libraries(tmp_path):
    result = _start(tmp_path, preview=True, missing="graphql")
    assert result.returncode == 0, result.stderr
    assert "rules ['api', 'soap']" in result.stdout and "login 200" in result.stdout
    result = _start(tmp_path, preview=True, missing="graphql,defusedxml")      # REST parses XML bodies too
    assert result.returncode == 0, result.stderr
    assert "rules []" in result.stdout and "login 200" in result.stdout


def test_a_real_start_needs_them(tmp_path):
    result = _start(tmp_path, preview=False, missing="graphql")
    assert result.returncode != 0 and "ModuleNotFoundError" in result.stderr and "graphql" in result.stderr
