"""OpsRange Academy tests: catalog, manifests, hints, reset, completion, mode switch, code view."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from academy import create_app  # noqa: E402
from academy.catalog import REQUIRED_KEYS, Catalog, validate_manifest, ManifestError  # noqa: E402
from academy.clients import ServiceError  # noqa: E402
from academy.codeview import extract_function, render_function  # noqa: E402
from academy.config import agent_env_name, load_settings  # noqa: E402
from academy import mdrender  # noqa: E402


def _labs_dir() -> Path:
    for candidate in (Path("/srv/labs"), HERE.parent.parent.parent / "labs"):
        if candidate.is_dir():
            return candidate
    pytest.skip("lab manifests not available")


SAMPLE_MODULE = '''
import subprocess

LAB_ID = "sample"

def vulnerable_run(params, ctx):
    target = params["target"]
    # SINK: shell string
    return ctx.shell(f"ping -c 1 {target}")


def secure_run(params, ctx):
    return ctx.run(["ping", "-c", "1", "--", params["target"]])
'''


class FakeAgent:
    def __init__(self, deployed=True, online=True):
        self.deployed = deployed
        self.online = online
        self.mode = "vulnerable"
        self.solved = False
        self.calls: list[tuple] = []

    def _state(self):
        return {"lab_id": "x", "agent": "fake", "mode": self.mode, "solved": self.solved,
                "solved_at": "2026-11-30T12:00:00Z" if self.solved else None,
                "evidence": [{"at": "2026-11-30T12:00:00Z", "summary": "whoami executed", "detail": "audit"}]
                if self.solved else [], "last_reset_at": "2026-11-30T11:00:00Z", "operations": 3}

    def _check(self):
        if not self.deployed:
            raise ServiceError("not deployed on this host")
        if not self.online:
            raise ServiceError("unreachable")

    def status(self):
        self._check()
        self.calls.append(("status",))
        return self._state()

    def health(self):
        self._check()
        return {"ok": True}

    def info(self):
        self._check()
        return {"agent": "fake", "user": "svc-agent", "uid": 10001, "gid": 10001, "read_only_root": True,
                "cap_eff": "0000000000000000", "no_new_privs": True, "pids_max": "96", "memory_max": "201326592",
                "cpu_max": "50000 100000", "internet_reachable": False, "host_reachable": False,
                "os": "Debian GNU/Linux 13", "shell": "/bin/sh -> dash"}

    def reset(self):
        self._check()
        self.calls.append(("reset",))
        self.solved = False
        return self._state()

    def set_mode(self, mode):
        self._check()
        self.calls.append(("mode", mode))
        self.mode = mode
        return self._state()


class FakeWeb:
    def __init__(self):
        self.restored: list[list[str]] = []

    def health(self):
        return {"ok": True}

    def restore(self, datasets):
        self.restored.append(list(datasets))
        return {"ok": True, "restored": list(datasets)}


@pytest.fixture()
def env(tmp_path):
    src = tmp_path / "agent-src"
    src.mkdir()
    (src / "diagnostics_core.py").write_text(SAMPLE_MODULE.replace("sample", "basic-diagnostics-separators"))
    settings = load_settings(database_path=tmp_path / "academy.db", labs_dir=_labs_dir(),
                             agent_source_dir=src, secret_key="test", control_token="tok")
    settings.overrides = {"agent-win": ""}
    agents: dict[str, FakeAgent] = {}
    web = FakeWeb()

    def agent_factory(name):
        if name not in agents:
            agents[name] = FakeAgent(deployed=(name != "agent-win"))
        return agents[name]

    app = create_app(settings, agent_factory=agent_factory, web_factory=lambda: web)
    app.config["TESTING"] = True
    return app, agents, web


def _csrf(client, path="/"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    if match:
        return match.group(1)
    with client.session_transaction() as sess:
        return sess["csrf_token"]


# ---------------------------------------------------------------------------
def test_manifests_validate_and_are_complete():
    catalog = Catalog(_labs_dir())
    assert len(catalog.labs) == 62
    assert [lab.number for lab in catalog.labs] == list(range(1, 63))
    for lab in catalog.labs:
        for key in REQUIRED_KEYS:
            assert key in lab.data, (lab.id, key)
        assert lab.walkthrough_md.strip(), f"{lab.id} has no walkthrough"
        assert lab.cwe["primary"] == "CWE-78"
        assert len(lab.hints) >= 3
        assert lab.application["route"].startswith("/")
        assert "/cmd" not in lab.application["route"] and ".php" not in lab.application["route"]
    categories = {lab.category for lab in catalog.labs}
    assert {"basic", "blind", "output-redirection", "file-based", "argument-injection",
            "second-order", "environment-specific"} <= categories
    assert {lab.cwe["primary"] for lab in catalog.labs} == {"CWE-78"}
    assert any("CWE-88" in lab.cwe["related"] for lab in catalog.labs)
    assert any("CWE-77" in lab.cwe["related"] for lab in catalog.labs)


def _repo_dir() -> Path:
    """The repository checkout whose test files the manifests name: REPO_DIR in the test container (./nexaops test
    mounts the test folders there read-only), else the checkout around this file."""
    root = Path(os.environ.get("REPO_DIR") or HERE.parent.parent.parent)
    assert (root / "services" / "agent" / "tests").is_dir() and (root / "tests" / "e2e").is_dir(), (
        f"the repository's test folders are not available under {root}")
    return root


def test_every_regression_test_exists_and_exercises_its_lab():
    root = _repo_dir()
    for lab in Catalog(_labs_dir()).labs:
        path, _, name = lab.data["regression_test"].partition("::")
        test_file = root / path
        assert test_file.is_file(), f"lab {lab.number} ({lab.id}): {path} does not exist"
        text = test_file.read_text(encoding="utf-8")
        assert lab.id in text or re.search(rf"\b[Ll]ab {lab.number}\b", text), (
            f"lab {lab.number} ({lab.id}): {path} names neither the lab's id nor its number")
        if name:
            assert re.search(rf"^\s*def {re.escape(name)}\(", text, re.M), f"lab {lab.number}: no test {name} in {path}"


def test_manifest_validation_rejects_missing_keys():
    with pytest.raises(ManifestError):
        validate_manifest({"id": "x"})


def test_api_lab_manifests_need_api_technique_and_entry_point():
    import copy

    import yaml

    base = yaml.safe_load((_labs_dir() / "basic-diagnostics-separators" / "lab-manifest.yaml").read_text())
    validate_manifest(base)                                            # an existing lab: no api, no technique
    api = copy.deepcopy(base)
    api.update(category="rest-api", api="rest", technique="basic")
    api["application"]["entry_point"] = "/api/v2"
    validate_manifest(api)
    for change, message in (({"api": "soap"}, "api must be 'rest'"), ({"technique": "rest-api"}, "technique"),
                            ({"technique": None}, "technique")):
        broken = {**copy.deepcopy(api), **change}
        with pytest.raises(ManifestError, match=message):
            validate_manifest(broken)
    no_entry = copy.deepcopy(api)
    del no_entry["application"]["entry_point"]
    with pytest.raises(ManifestError, match="entry_point"):
        validate_manifest(no_entry)
    with pytest.raises(ManifestError, match="API labs only"):
        validate_manifest({**copy.deepcopy(base), "technique": "basic"})


def test_two_levels_above_advanced():
    import copy

    import yaml

    from academy.catalog import DIFFICULTIES, DIFFICULTY_LABELS, HIDDEN_INPUT_LEVELS

    assert DIFFICULTIES == ("beginner", "intermediate", "advanced", "very-hard", "insane")
    assert [DIFFICULTY_LABELS[d] for d in DIFFICULTIES] == ["Beginner", "Intermediate", "Advanced", "Very Hard",
                                                            "Insane"]
    assert HIDDEN_INPUT_LEVELS == ("very-hard", "insane")
    base = yaml.safe_load((_labs_dir() / "basic-diagnostics-separators" / "lab-manifest.yaml").read_text())
    for level in ("very-hard", "insane"):
        validate_manifest({**copy.deepcopy(base), "difficulty": level})
    for wrong in ("hard", "Very Hard", "expert"):
        with pytest.raises(ManifestError, match="unknown difficulty"):
            validate_manifest({**copy.deepcopy(base), "difficulty": wrong})


def test_hard_level_labs_are_api_labs_that_do_not_name_their_input():
    catalog = Catalog(_labs_dir())
    hard = [lab for lab in catalog.labs if lab.difficulty in ("very-hard", "insane")]
    assert hard, "no Very Hard or Insane labs"
    for lab in hard:
        assert lab.is_api, lab.id
        parameter = lab.application["vulnerable_parameter"]
        assert parameter not in lab.summary and parameter not in lab.objective, lab.id
        assert (lab.path / "solve.py").is_file(), f"{lab.id} has no solution script"
        script = (lab.path / "solve.py").read_text(encoding="utf-8").strip()
        # The walkthrough ends with the complete solution script, identical to solve.py.
        tail = lab.walkthrough_md.rstrip()
        assert tail.endswith("```"), lab.id
        block = tail[:-3].rstrip().rsplit("```python\n", 1)[-1].strip()
        assert block == script, f"{lab.id}: the walkthrough's solution script differs from solve.py"


def test_agent_env_names():
    assert agent_env_name("agent-diag") == "AGENT_DIAG_URL"
    assert agent_env_name("agent-logsearch") == "AGENT_LOGSEARCH_URL"
    assert agent_env_name("agent-win") == "AGENT_WIN_URL"


LAB_CARD = 'class="card lab-card"'
HARD_LABS = {"very-hard": 12, "insane": 12}    # 4 + 4 for each of REST, SOAP and GraphQL


def test_catalog_renders_all_labs(env):
    app, _, _ = env
    client = app.test_client()
    html = client.get("/").get_data(as_text=True)
    assert html.count(LAB_CARD) == 62
    assert "Intentionally vulnerable training environment" in html
    assert "Unavailable" in html  # Windows lab on a Linux host
    filtered = client.get("/?category=argument-injection").get_data(as_text=True)
    assert filtered.count(LAB_CARD) == 2
    advanced = client.get("/?difficulty=beginner").get_data(as_text=True)
    assert advanced.count(LAB_CARD) == 10                # labs 1, 2, REST 14-16, SOAP 23-25, GraphQL 31-32


def test_catalog_uses_shared_academy_layout(env):
    app, _, _ = env
    client = app.test_client()
    html = client.get("/").get_data(as_text=True)
    # page shell
    assert '<div class="warning-bar" role="note">' in html
    assert '<header class="topbar">' in html and 'class="brand"' in html
    # The Armour Infosec logo, a divider, then the lab's own name (shared page shell); the old glyph is gone.
    brand = html.split('<a class="brand" href="/">', 1)[1].split("</a>", 1)[0]
    assert brand.strip().startswith(BRAND_LOGO) and '<span class="brand-sep" aria-hidden="true"></span>' in brand
    assert brand.index(BRAND_LOGO) < brand.index("brand-sep") < brand.index("OpsRange Academy<small>")
    assert "brand-mark" not in html and "favicon.svg" not in html
    assert '<nav class="top-links"' in html and 'class="active">Labs</a>' in html
    assert '<div class="env">' in html and "NexaOps: online" in html and "Lab workers: 61/61 online" in html
    assert "Open NexaOps ↗" in html and '<main class="container">' in html and '<footer class="footer container">' in html
    # hero, filters and one flat grid in lab order (no per-category headings)
    assert '<section class="hero">' in html and 'class="ring"' in html and html.count('class="bar-line"') == 10 + 5   # 7 categories + 3 API categories, 5 difficulties
    assert 'class="chip on"' in html and "Argument injection (2)" in html
    assert 'id="f-difficulty"' in html and 'id="f-status"' in html and 'placeholder="Search labs, routes, CWE…"' in html
    assert '<div class="grid labs" id="lab-grid">' in html and "category-head" not in html
    numbers = re.findall(r'<span class="lab-num">LAB (\d\d)</span>', html)
    assert numbers == [f"{n:02d}" for n in range(1, 63)]
    assert 'class="badge b-not_started">Not started' in html and 'class="badge b-unavailable">Unavailable' in html
    assert 'class="badge b-cwe">CWE-78' in html and 'class="badge b-beginner">Beginner' in html


def test_catalog_shows_the_two_hard_levels(env):
    app, _, _ = env
    client = app.test_client()
    html = client.get("/").get_data(as_text=True)
    hero = html.split('<section class="hero">', 1)[1].split("</section>", 1)[0]
    levels = re.findall(r'<div class="bar-line"><span>([^<]+)</span>', hero)[-5:]
    assert levels == ["Beginner", "Intermediate", "Advanced", "Very Hard", "Insane"]
    options = re.findall(r'<option value="([a-z-]+)"\s*>([^<]+)</option>',
                         html.split('id="f-difficulty"', 1)[1].split("</select>", 1)[0])
    assert options == [("beginner", "Beginner"), ("intermediate", "Intermediate"), ("advanced", "Advanced"),
                       ("very-hard", "Very Hard"), ("insane", "Insane")]
    for level, label in (("very-hard", "Very Hard"), ("insane", "Insane")):
        page = client.get(f"/?difficulty={level}").get_data(as_text=True)
        assert page.count(LAB_CARD) == HARD_LABS[level]
        assert page.count(f'class="badge b-{level}">{label}</span>') == HARD_LABS[level]
        assert f'<option value="{level}" selected>{label}</option>' in page
    progress = client.get("/progress").get_data(as_text=True)
    assert 'class="badge b-very-hard">Very Hard' in progress and 'class="badge b-insane">Insane' in progress


def test_hard_level_lab_page_hides_the_vulnerable_input(env):
    app, _, _ = env
    client = app.test_client()
    catalog = Catalog(_labs_dir())
    for lab in catalog.labs:
        html = client.get(f"/labs/{lab.id}").get_data(as_text=True)
        facts = html.split("<h2>Lab details</h2>", 1)[1].split("</dl>", 1)[0]
        if lab.difficulty in ("very-hard", "insane"):
            assert lab.application["vulnerable_parameter"] not in facts, lab.id
            assert "Found during the lab" in facts, lab.id
            label = {"very-hard": "Very Hard", "insane": "Insane"}[lab.difficulty]
            assert f'class="badge b-{lab.difficulty}">{label}</span>' in html
        else:
            assert "Found during the lab" not in facts, lab.id


def test_catalog_status_and_search_filters(env):
    app, agents, _ = env
    client = app.test_client()
    agents_status = client.get("/api/labs/basic-diagnostics-separators/status")  # creates the fake agent
    assert agents_status.status_code == 200
    agents["agent-diag"].solved = True
    client.get("/api/labs/basic-diagnostics-separators/status")
    solved = client.get("/?status=solved").get_data(as_text=True)
    assert solved.count(LAB_CARD) == 1 and "LAB 01" in solved
    found = client.get("/?q=brace").get_data(as_text=True)
    assert found.count(LAB_CARD) >= 1 and "LAB 10" in found
    assert client.get("/?q=no-such-lab-xyz").get_data(as_text=True).count(LAB_CARD) == 0


def test_lab_page_shows_content_and_code(env):
    app, _, _ = env
    html = app.test_client().get("/labs/basic-diagnostics-separators").get_data(as_text=True)
    assert "Make the diagnostics probe execute <code>whoami</code>" in html
    assert "marcus.chen" in html and "NexaOps!2026" in html
    assert "vulnerable_run" in html and "ln sink" in html
    assert "Solution walkthrough" in html


def test_lab_page_uses_shared_academy_layout(env):
    app, _, _ = env
    html = app.test_client().get("/labs/basic-diagnostics-separators").get_data(as_text=True)
    assert '<div class="lab-head">' in html and '<div class="crumbs">' in html and "/ LAB 01" in html
    assert '<div class="grid cols-2">' in html and 'class="card card-pad stack sticky"' in html
    order = ["<h2>Scenario</h2>", "<h2>Lab details</h2>", "<h2>Learning objectives</h2>", "<h2>Prerequisites</h2>",
             "<h2>Accounts</h2>", "<summary>Hints (3)</summary>", "<summary>Solution walkthrough</summary>",
             "<summary>Source-to-sink data flow</summary>", "<summary>Root cause and remediation</summary>",
             "<summary>Vulnerable and secure implementation (source)</summary>",
             "<summary>Reset procedure and manifest</summary>", "Next lab →"]
    positions = [html.index(marker) for marker in order]
    assert positions == sorted(positions)
    assert '<details class="section" id="hints" open>' in html and '<dl class="facts">' in html
    assert '<table class="tbl">' in html and "dana.whitfield" in html
    assert 'class="code-block code-vulnerable"' in html and "diagnostics_core.py:" in html
    for label in ("Lab environment", "Launch lab", "Run against the patched build", "Reset lab", "Check your solution"):
        assert label in html
    assert 'class="btn btn-danger btn-block"' in html and 'id="check-result"' in html
    assert "← Previous lab" not in html  # first lab
    middle = app.test_client().get("/labs/blind-host-monitoring-timing").get_data(as_text=True)
    assert "← Previous lab" in middle and "Next lab →" in middle


def test_hints_reveal_progressively(env):
    app, _, _ = env
    client = app.test_client()
    token = _csrf(client, "/labs/basic-dns-substitution")
    for expected in (1, 2, 3, 3):
        client.post("/labs/basic-dns-substitution/hints", data={"csrf_token": token})
        progress = app.extensions["store"].progress("basic-dns-substitution")
        assert progress["hints_revealed"] == expected
    assert progress["status"] == "in_progress"


def test_post_requires_csrf(env):
    app, _, _ = env
    client = app.test_client()
    client.get("/")
    assert client.post("/labs/basic-dns-substitution/hints").status_code == 400


def test_reset_calls_agent_and_web(env):
    app, agents, web = env
    client = app.test_client()
    token = _csrf(client, "/labs/argument-backup-filenames")
    resp = client.post("/labs/argument-backup-filenames/reset", data={"csrf_token": token})
    assert resp.status_code == 302
    assert ("reset",) in agents["agent-backup"].calls
    assert web.restored == [["library", "backups"]]
    progress = app.extensions["store"].progress("argument-backup-filenames")
    assert progress["resets"] == 1


def test_solved_is_recorded_from_agent_status(env):
    app, agents, _ = env
    client = app.test_client()
    data = client.get("/api/labs/basic-diagnostics-separators/status").get_json()
    assert data["agent_online"] and not data["agent_solved"]
    assert data["progress_status"] == "not_started"
    agents["agent-diag"].solved = True
    data = client.get("/api/labs/basic-diagnostics-separators/status").get_json()
    assert data["agent_solved"] and data["newly_solved"]
    assert data["progress_status"] == "solved"
    again = client.get("/api/labs/basic-diagnostics-separators/status").get_json()
    assert not again["newly_solved"]
    progress = client.get("/progress").get_data(as_text=True)
    assert "Solved" in progress
    assert '<h1>Progress</h1>' in progress and "Reset all progress" in progress
    assert '<table class="tbl">' in progress and 'class="badge b-solved">Solved' in progress
    assert "Reset all lab environments" in progress and "Recent activity" in progress


def test_secure_mode_toggle(env):
    app, agents, _ = env
    client = app.test_client()
    token = _csrf(client, "/labs/basic-diagnostics-separators")
    client.post("/labs/basic-diagnostics-separators/mode", data={"csrf_token": token, "mode": "secure"})
    assert ("mode", "secure") in agents["agent-diag"].calls
    assert client.post("/labs/basic-diagnostics-separators/mode",
                       data={"csrf_token": token, "mode": "bogus"}).status_code == 400


def test_windows_lab_unavailable(env):
    app, agents, web = env
    client = app.test_client()
    html = client.get("/labs/env-windows-probe").get_data(as_text=True)
    assert "Unavailable on this host" in html
    data = client.get("/api/labs/env-windows-probe/status").get_json()
    assert data["deployed"] is False
    token = _csrf(client, "/labs/env-windows-probe")
    client.post("/labs/env-windows-probe/reset", data={"csrf_token": token})
    assert web.restored == []


def test_agent_offline_is_graceful(env):
    app, agents, _ = env
    agents["agent-dns"] = FakeAgent(online=False)
    client = app.test_client()
    html = client.get("/labs/basic-dns-substitution").get_data(as_text=True)
    assert "Agent offline" in html
    assert client.get("/api/labs/basic-dns-substitution/status").get_json()["agent_online"] is False


def test_environment_and_docs_pages(env):
    app, _, _ = env
    client = app.test_client()
    html = client.get("/environment").get_data(as_text=True)
    assert "./nexaops down" in html and "agent-diag" in html
    assert client.get("/docs").status_code == 200
    assert client.get("/docs/../../etc/passwd").status_code == 404
    assert client.get("/healthz").get_json()["labs"] == 62


def test_code_extraction_and_missing_module(tmp_path):
    found = extract_function(SAMPLE_MODULE, "vulnerable_run")
    assert found and "ctx.shell" in found[0]
    (tmp_path / "mod.py").write_text(SAMPLE_MODULE)
    rendered = render_function(tmp_path, "mod", "vulnerable_run")
    assert rendered["available"] and any(line["sink"] for line in rendered["lines"])
    assert not render_function(tmp_path, "missing", "vulnerable_run")["available"]
    assert not render_function(tmp_path, "mod", "nope")["available"]


def test_markdown_fallback_renderer():
    html = mdrender.render_fallback("# Title\n\nSome `code` and **bold**.\n\n```\n<b>x</b>\n```\n\n- a\n- b\n")
    assert "<h1>Title</h1>" in html and "<code>code</code>" in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html and "<li>a</li>" in html


BRAND_LOGO = ('<img class="brand-logo" src="/static/brand/armour-infosec-on-dark-320.png" alt="Armour Infosec" '
              'width="157" height="24">')
SHIELD_LINKS = (
    '<link rel="icon" type="image/png" sizes="32x32" href="/static/brand/armour-infosec-shield-32.png">',
    '<link rel="icon" type="image/png" sizes="192x192" href="/static/brand/armour-infosec-shield-192.png">',
)

# ---------------------------------------------------------------------------
# Light and dark themes (shared academy layout)
# ---------------------------------------------------------------------------
ACADEMY_PKG = Path(__file__).resolve().parent.parent / "academy"
THEME_PAGES = ["/", "/labs/basic-diagnostics-separators", "/labs/env-windows-probe", "/progress", "/environment",
               "/docs", "/docs/architecture", "/no-such-page"]
HEX_COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b")
FUNC_COLOUR = re.compile(r"\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(", re.I)
NAMED_COLOUR = re.compile(r"(?<![-\w])(?:white|black|red|green|blue|gray|grey|silver|orange|purple|yellow|transparent)(?![-\w])", re.I)


def test_every_page_loads_theme_script_and_toggle(env):
    app, _, _ = env
    client = app.test_client()
    for path in THEME_PAGES:
        response = client.get(path)
        html = response.get_data(as_text=True)
        head = html.split("</head>", 1)[0]
        script = '<script src="/static/theme.js"></script>'
        assert script in head, path
        assert head.index(script) < head.index('rel="stylesheet" href="/static/academy.css"'), path
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), f"inline script on {path}"
        assert not re.search(r'<script[^>]*theme\.js[^>]*\b(?:defer|async)\b', html), path
        env_block = html.split('<div class="env">', 1)[1].split("</header>", 1)[0]
        assert env_block.count("data-theme-toggle") == 1, path
        toggle = env_block.index('<button type="button" class="theme-toggle" data-theme-toggle aria-pressed="false"')
        assert toggle > env_block.index("Open NexaOps ↗"), path
        assert env_block.rstrip().endswith("</button>\n    </div>") or env_block.rstrip().endswith("</button>\n</div>") \
            or re.search(r"</button>\s*</div>\s*$", env_block), f"toggle is not the last item in div.env on {path}"
        assert 'class="i-moon"' in env_block and 'class="i-sun"' in env_block, path
        csp = response.headers.get("Content-Security-Policy", "")
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp, path


def test_no_hard_coded_colours_outside_token_block():
    files = sorted((ACADEMY_PKG / "templates").glob("*.html")) + [ACADEMY_PKG / "static" / "academy.js"]
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert not HEX_COLOUR.search(text), f"hex colour in {path.name}: {HEX_COLOUR.search(text).group(0)}"
        assert not FUNC_COLOUR.search(text), f"colour function in {path.name}"
        assert not re.search(r'\b(?:fill|stroke|color)="(?!none"|currentColor")', text), f"colour attribute in {path.name}"
    css = (ACADEMY_PKG / "static" / "academy.css").read_text(encoding="utf-8")
    assert css.count("/* lab-specific */") == 1
    lab_css = css.split("/* lab-specific */", 1)[1]
    assert not HEX_COLOUR.search(lab_css) and not FUNC_COLOUR.search(lab_css.replace("color-mix(", "mix("))
    declarations = re.findall(r":\s*([^;{}]+);", re.sub(r"/\*.*?\*/", "", lab_css, flags=re.S))
    assert not any(NAMED_COLOUR.search(value) for value in declarations), "named colour in lab-specific CSS"
    catalog = (ACADEMY_PKG / "templates" / "catalog.html").read_text(encoding="utf-8")
    assert 'class="ring-track"' in catalog and 'class="ring-fill"' in catalog
    assert re.search(r"<text(?![^>]*\bfill=)[^>]*>", catalog)



def _shared_template_roots() -> list[Path]:
    """The harness's shared templates folder: SHARED_TEMPLATES_DIR (the test container gets it mounted
    read-only by ./nexaops test), else a `templates` folder above this checkout."""
    roots = [Path(os.environ["SHARED_TEMPLATES_DIR"])] if os.environ.get("SHARED_TEMPLATES_DIR") else []
    return roots + [parent / "templates" for parent in Path(__file__).resolve().parents]

def test_shared_theme_files_are_unchanged_copies():
    candidates = [root / "academy-layout" for root in _shared_template_roots()]
    templates = next((c for c in candidates if (c / "academy.css").is_file()), None)
    if templates is None:
        pytest.skip("shared templates folder not available (set SHARED_TEMPLATES_DIR; ./nexaops test mounts it)")
    shared_css = (templates / "academy.css").read_text(encoding="utf-8")
    css = (ACADEMY_PKG / "static" / "academy.css").read_text(encoding="utf-8")
    assert css.startswith(shared_css.rstrip("\n") + "\n")
    assert (ACADEMY_PKG / "static" / "theme.js").read_bytes() == (templates / "theme.js").read_bytes()


def test_pages_carry_no_inline_styles(env):
    """The CSP is style-src 'self': inline style attributes would be blocked and logged as errors."""
    app, _, _ = env
    client = app.test_client()
    slugs = [m for m in ("architecture", "installation", "lab-catalog", "command-injection-fundamentals",
                         "linux-shell-behavior", "windows-command-injection", "remediation", "security-model",
                         "troubleshooting")]
    labs = [lab.id for lab in app.extensions["catalog"].labs]
    for path in THEME_PAGES + [f"/docs/{s}" for s in slugs] + [f"/labs/{lab}" for lab in labs]:
        html = client.get(path).get_data(as_text=True)
        assert " style=" not in html and "<style" not in html, f"inline style on {path}"


def test_markdown_table_alignment_uses_classes():
    html = mdrender.render("| a | b |\n|:-:|--:|\n| 1 | 2 |\n")
    assert "style=" not in html
    if mdrender._markdown is not None:
        assert 'class="align-center"' in html and 'class="align-right"' in html


# ---------------------------------------------------------------------------
# Armour Infosec brand (academy only; the NexaOps target app is checked in tests/e2e)
# ---------------------------------------------------------------------------
BRAND_FILES = ("armour-infosec-on-dark-320.png", "armour-infosec-shield-32.png", "armour-infosec-shield-192.png")


def test_every_page_shows_logo_and_shield_favicon(env):
    app, _, _ = env
    client = app.test_client()
    for path in THEME_PAGES:
        html = client.get(path).get_data(as_text=True)
        head, body = html.split("</head>", 1)
        topbar = body.split('<header class="topbar">', 1)[1].split("</header>", 1)[0]
        assert BRAND_LOGO in topbar and 'alt="Armour Infosec"' in topbar, path
        for link in SHIELD_LINKS:
            assert link in head, f"{path}: missing {link}"
        assert head.count('rel="icon"') == 2, f"{path}: an older icon link is still present"
    for name in BRAND_FILES:
        response = client.get(f"/static/brand/{name}")
        assert response.status_code == 200 and response.mimetype == "image/png", name
        assert response.get_data()[:8] == b"\x89PNG\r\n\x1a\n", name
        response.close()


def test_brand_files_are_unchanged_copies():
    candidates = [root / "brand" for root in _shared_template_roots()]
    source = next((c for c in candidates if (c / BRAND_FILES[0]).is_file()), None)
    if source is None:
        pytest.skip("shared brand folder not available (set SHARED_TEMPLATES_DIR; ./nexaops test mounts it)")
    for name in BRAND_FILES:
        assert (ACADEMY_PKG / "static" / "brand" / name).read_bytes() == (source / name).read_bytes(), name


# ---------------------------------------------------------------------------
# Published address (./nexaops up [address]): links from the Academy to NexaOps follow it
# ---------------------------------------------------------------------------
def test_links_to_nexaops_follow_the_published_address(env):
    app, _, _ = env
    app.extensions["settings"].public_app_url = "http://192.168.1.7:8480"
    client = app.test_client()
    page = client.get("/labs/argument-backup-filenames").get_data(as_text=True)
    assert 'href="http://192.168.1.7:8480/login"' in page
    assert "http://192.168.1.7:8480/files/upload" in page and "localhost:8480" not in page
    launch = client.get("/labs/basic-diagnostics-separators/open")
    assert launch.status_code == 302
    assert launch.headers["Location"] == "http://192.168.1.7:8480/monitoring/diagnostics"
    environment = client.get("/environment").get_data(as_text=True)
    assert "published on <code>192.168.1.7</code> only" in environment and "./nexaops up</code> returns" in environment


def test_default_address_is_loopback(env):
    app, _, _ = env
    app.extensions["settings"].public_app_url = "http://127.0.0.1:8480"
    client = app.test_client()
    assert 'href="http://127.0.0.1:8480/login"' in client.get("/").get_data(as_text=True)
    assert "published on <code>127.0.0.1</code> only" in client.get("/environment").get_data(as_text=True)


# ---------------------------------------------------------------------------
# Solve notification (templates/solve-notification.md): the academy's half
# ---------------------------------------------------------------------------
from academy import solve as solve_module  # noqa: E402

NOTIFY_TAG = '<script src="/__solve/notify.js" data-surface="academy"'


def test_every_page_loads_the_solve_script(env):
    app, _, _ = env
    client = app.test_client()
    for path in THEME_PAGES:
        head = client.get(path).get_data(as_text=True).split("</head>", 1)[0]
        assert NOTIFY_TAG in head, path
        assert head.index('src="/static/theme.js"') < head.index(NOTIFY_TAG), path
    lab_head = client.get("/labs/basic-diagnostics-separators").get_data(as_text=True).split("</head>", 1)[0]
    assert NOTIFY_TAG + ' data-lab="basic-diagnostics-separators" defer></script>' in lab_head
    for path in ("/labs/basic-diagnostics-separators", "/progress"):
        page = client.get(path).get_data(as_text=True)
        assert 'class="solve-switch" data-solve-switch role="group" aria-label="Solve message in NexaOps"' in page
        assert 'data-solve-value="on" aria-pressed="true">On</button>' in page and "data-solve-desktop" in page


def test_solve_settings_contract_and_restart(env, tmp_path):
    app, _, _ = env
    client = app.test_client()
    assert client.get("/__solve/settings").get_json() == {"in_app": True}
    form = client.post("/__solve/settings", data={"in_app": "false"})            # a plain form, no CSRF token
    assert form.status_code == 415 and client.get("/__solve/settings").get_json() == {"in_app": True}
    assert client.post("/__solve/settings", json={"in_app": "off"}).status_code == 400
    assert client.post("/__solve/settings", json=[]).status_code == 400
    assert client.post("/__solve/settings", json={"in_app": False}).status_code == 204
    assert client.get("/__solve/settings").get_json() == {"in_app": False}
    # A restart of the academy (a new process on the same store) keeps the switch.
    restarted = create_app(app.extensions["settings"], agent_factory=lambda name: FakeAgent(), web_factory=FakeWeb)
    assert restarted.test_client().get("/__solve/settings").get_json() == {"in_app": False}
    assert client.get("/__solve/nope").status_code == 404
    assert client.post("/__solve/notify.js").status_code == 404


def test_shared_solve_files_are_served_unchanged(env):
    app, _, _ = env
    client = app.test_client()
    for name, ctype in (("notify.js", "text/javascript"), ("notify-worker.js", "text/javascript"),
                        ("notify.css", "text/css")):
        response = client.get(f"/__solve/{name}")
        assert response.status_code == 200 and response.headers["Content-Type"].startswith(ctype)
        assert response.headers["Cache-Control"] == "max-age=3600"
        assert response.get_data() == (ACADEMY_PKG / "solve" / name).read_bytes()
        response.close()
    candidates = [root / "solve-notification" for root in _shared_template_roots()]
    source = next((c for c in candidates if (c / "notify.js").is_file()), None)
    if source is None:
        pytest.skip("shared templates folder not available (set SHARED_TEMPLATES_DIR; ./nexaops test mounts it)")
    for name in ("notify.js", "notify-worker.js", "notify.css"):
        assert (ACADEMY_PKG / "solve" / name).read_bytes() == (source / name).read_bytes(), name


def _read_events(response, count):
    """The first `count` events of a /__solve/events response."""
    events, buffer = [], ""
    for chunk in response.response:
        buffer += chunk.decode() if isinstance(chunk, bytes) else chunk
        while "\n\n" in buffer:
            block, buffer = buffer.split("\n\n", 1)
            lines = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(":"))
            if "event" in lines:
                events.append((lines["event"], json.loads(lines["data"])))
        if len(events) >= count:
            break
    response.close()
    return events


def test_events_stream_replays_recent_solves_with_every_field(env):
    app, _, _ = env
    app.config["SOLVE_POLL_SECONDS"] = 0.05
    feed = app.extensions["solve_feed"]
    feed.record("basic-diagnostics-separators", "Network diagnostics: command separators", "r1", "2026-12-02T08:24:51+00:00")
    response = app.test_client().get("/__solve/events", headers={"Host": "192.168.1.7:8480"}, buffered=False)
    assert response.headers["Content-Type"].startswith("text/event-stream")
    assert response.headers["Cache-Control"] == "no-cache"
    settings_event, solved_event = _read_events(response, 2)
    assert settings_event == ("settings", {"in_app": True})
    assert solved_event == ("solved", {"lab": "basic-diagnostics-separators",
                                       "title": "Network diagnostics: command separators", "generation": 1,
                                       "solved_at": "2026-12-02T08:24:51Z",
                                       "academy_url": "http://192.168.1.7:8490/labs/basic-diagnostics-separators"})


def _next_events(chunks, count):
    """The next `count` events from an open /__solve/events response (each chunk is one whole event)."""
    events = []
    while len(events) < count:
        chunk = next(chunks)
        block = chunk.decode() if isinstance(chunk, bytes) else chunk
        lines = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(":"))
        if "event" in lines:
            events.append((lines["event"], json.loads(lines["data"])))
    return events


@pytest.mark.parametrize("switch_first", [True, False], ids=["switch-then-solve", "solve-then-switch"])
def test_stream_sends_a_switch_change_and_a_solve_in_the_order_they_happened(env, switch_first):
    """A page judges a solve by the switch as the stream last told it. When the switch changes and a lab is solved
    between two polls of a stream, the stream must send them in the order they happened: a solve made after the
    learner switched On is not filed as 'dealt with while Off', and a solve made while Off stays one."""
    app, _, _ = env
    app.config["SOLVE_POLL_SECONDS"] = 0.05
    feed = app.extensions["solve_feed"]
    feed.set_in_app(False)
    response = app.test_client().get("/__solve/events", buffered=False)
    chunks = iter(response.response)
    assert _next_events(chunks, 1) == [("settings", {"in_app": False})]
    # The stream runs only when read, so both changes land in its next poll.
    switch = lambda: feed.set_in_app(True)                                          # noqa: E731
    solve = lambda: feed.record("basic-diagnostics-separators", "Lab 1", "r1", "2026-12-02T08:00:00Z")  # noqa: E731
    for step in ((switch, solve) if switch_first else (solve, switch)):
        step()
    received = _next_events(chunks, 2)
    response.close()
    expected = ["settings", "solved"] if switch_first else ["solved", "settings"]
    assert [name for name, _ in received] == expected
    assert dict(received)["settings"] == {"in_app": True}


def test_server_side_check_announces_a_solve_with_no_page_open(env):
    app, agents, _ = env
    agent = FakeAgent()
    agents["agent-diag"] = agent
    feed = app.extensions["solve_feed"]
    assert solve_module.check_once(app) == 61           # every deployed lab (the Windows probe is not deployed)
    assert feed.recent()[0] == []
    agent.solved = True
    solve_module.check_once(app)                          # no request to any academy page
    events, _ = feed.recent()
    assert [(e["lab_id"], e["generation"]) for e in events] == [("basic-diagnostics-separators", 1)]
    assert app.extensions["store"].progress("basic-diagnostics-separators")["status"] == "solved"
    solve_module.check_once(app)                          # the same solve is announced once
    assert len(feed.recent()[0]) == 1
    # Reset and solve again: a new generation.
    state = agent._state()
    agent._state = lambda: {**state, "last_reset_at": "2026-12-02T09:00:00Z", "solved": True}
    solve_module.check_once(app)
    assert [e["generation"] for e in feed.after(0)] == [1, 2]       # both solves were announced
    assert [e["generation"] for e in feed.recent()[0]] == [2]       # a replay sends the lab's latest only


def test_replay_sends_each_labs_latest_current_solve_with_a_stable_time(env):
    app, _, _ = env
    feed = app.extensions["solve_feed"]
    feed.record("basic-diagnostics-separators", "Lab 1", "r1", "2026-12-02T08:00:00+00:00")
    feed.record("basic-dns-substitution", "Lab 2", "d1", "2026-12-02T08:01:00Z")
    feed.record("basic-diagnostics-separators", "Lab 1", "r2", "2026-12-02T08:05:00Z")
    first = [(e["lab_id"], e["generation"], e["solved_at"]) for e in feed.recent()[0]]
    assert first == [("basic-dns-substitution", 1, "2026-12-02T08:01:00Z"),
                     ("basic-diagnostics-separators", 2, "2026-12-02T08:05:00Z")]
    assert [(e["lab_id"], e["generation"], e["solved_at"]) for e in feed.recent()[0]] == first   # same every time
    feed.observe("basic-diagnostics-separators", "r3")             # the lab was reset since its solve
    assert [e["lab_id"] for e in feed.recent()[0]] == ["basic-dns-substitution"]


def test_academy_reset_drops_the_solve_from_replay(env):
    app, agents, _ = env
    agent = FakeAgent()
    agents["agent-diag"] = agent
    agent.solved = True
    solve_module.check_once(app)
    feed = app.extensions["solve_feed"]
    assert [e["lab_id"] for e in feed.recent()[0]] == ["basic-diagnostics-separators"]
    state = agent._state()
    marker = {"value": state["last_reset_at"]}
    agent._state = lambda: {**state, "solved": agent.solved, "last_reset_at": marker["value"]}
    reset = agent.reset

    def reset_with_new_marker():                                    # as a real worker: a reset is a new generation
        marker["value"] = "2026-12-02T10:00:00Z"
        return reset()
    agent.reset = reset_with_new_marker
    client = app.test_client()
    token = _csrf(client, "/labs/basic-diagnostics-separators")
    assert client.post("/labs/basic-diagnostics-separators/reset", data={"csrf_token": token}).status_code == 302
    assert feed.recent()[0] == []                                   # a new page is not congratulated again
    app.config["SOLVE_POLL_SECONDS"] = 0.05
    response = app.test_client().get("/__solve/events", buffered=False)
    assert _read_events(response, 1) == [("settings", {"in_app": True})]


def test_solve_recorded_by_another_process_reaches_an_open_stream(env):
    """The stream reads the shared store: a solve written by a separate OS process (as another gunicorn worker
    or the watcher's process would) reaches a stream held by this one."""
    app, _, _ = env
    app.config.update(SOLVE_POLL_SECONDS=0.05, SOLVE_KEEPALIVE_SECONDS=0.2)
    response = app.test_client().get("/__solve/events", headers={"Host": "127.0.0.1:8490"}, buffered=False)
    chunks = iter(response.response)
    first = next(chunks)
    assert b"event: settings" in (first if isinstance(first, bytes) else first.encode())
    db = str(app.extensions["settings"].database_path)
    writer = subprocess.run(
        [sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from academy.solve import SolveFeed; "
         "SolveFeed(sys.argv[2]).record('basic-dns-substitution', 'DNS lookup', 'other-process', '2026-12-02T09:30:00Z')",
         str(ACADEMY_PKG.parent), db], capture_output=True, text=True, timeout=60)
    assert writer.returncode == 0, writer.stderr
    deadline, received = time.time() + 10, ""
    while time.time() < deadline and "event: solved" not in received:
        chunk = next(chunks)
        received += chunk.decode() if isinstance(chunk, bytes) else chunk
    response.close()
    assert '"lab": "basic-dns-substitution"' in received and '"solved_at": "2026-12-02T09:30:00Z"' in received
    assert '"academy_url": "http://127.0.0.1:8490/labs/basic-dns-substitution"' in received


def test_solve_routes_set_no_cookie_and_no_cors(env):
    app, _, _ = env
    client = app.test_client()
    responses = [client.get("/__solve/settings"), client.post("/__solve/settings", json={"in_app": True}),
                 client.post("/__solve/settings", data={"in_app": "x"}), client.get("/__solve/notify.js"),
                 client.get("/__solve/notify-worker.js"), client.get("/__solve/nope")]
    for response in responses:
        assert "Set-Cookie" not in response.headers, response.request.path
        assert not [h for h in response.headers.keys() if h.lower().startswith("access-control-")]
        response.close()
