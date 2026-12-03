#!/usr/bin/env python3
"""NexaOps OS Command Injection Range — launcher.

    python3 main.py                       build and start the range in Docker, then open the Academy
    python3 main.py --screenshot out.png  render NexaOps and the Academy locally (no Docker, no lab workers,
                                          nothing executed) and save a picture of the Academy's Labs page
    python3 main.py --self-test out.json  start a disposable copy of the range in Docker, play lab 1 the way a
                                          learner does, check secure mode, isolation and reset, write the
                                          results and remove the copy again

INTENTIONALLY VULNERABLE TRAINING ENVIRONMENT. Everything binds to 127.0.0.1. Injected commands run only
inside the isolated agent containers, never on this computer. Stop and remove it with ./nexaops down.
"""
from __future__ import annotations

import argparse
import html
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCOUNT = "marcus.chen"
LAB = "basic-diagnostics-separators"


# ----------------------------------------------------------------------------- small HTTP client
class Browser:
    """Cookie-keeping HTTP client (standard library only)."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, path: str, data: dict | None = None, timeout: float = 60) -> tuple[int, str]:
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(self.base + path, data=body, method="POST" if body is not None else "GET")
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")

    def get(self, path: str, **kw):
        return self.request(path, **kw)

    def post(self, path: str, data: dict, **kw):
        return self.request(path, data, **kw)


def csrf(page: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', page) or \
        re.search(r'name="csrf_token"\s+value="([^"]+)"', page) or re.search(r'value="([^"]+)"\s+name="csrf_token"', page)
    if not m:
        raise RuntimeError("no CSRF token on page")
    return m.group(1)


def console(page: str) -> str:
    return html.unescape("\n".join(re.findall(r"<pre[^>]*>(.*?)</pre>", page, flags=re.S)))


def wait_http(url: str, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status == 200:
                    return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_env_file() -> dict:
    env = {}
    path = HERE / ".env"
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
    return env


# ----------------------------------------------------------------------------- --screenshot
SERVER = (
    "import sys\n"
    "from werkzeug.serving import make_server\n"
    "from {module} import create_app\n"
    "make_server('127.0.0.1', int(sys.argv[1]), create_app(), threaded=True).serve_forever()\n"
)
AGENT_NAMES = ("DIAG", "EDGE", "DNS", "MONITOR", "REPORT", "MEDIA", "CONVERT", "BACKUP", "LOGPROC", "JOBS", "MAINT",
               "LOGSEARCH",
               # API labs: REST, SOAP and GraphQL workers
               "APIPING", "APIREPORT", "APIFILES", "APITRACE", "APILOGEXPORT", "APILOGS", "APIEXPORT", "APICHECKS",
               "APIBATCH", "SOAPPING", "SOAPHISTORY", "SOAPCONFIG", "SOAPAUTH", "SOAPMAINT", "SOAPBUNDLE",
               "SOAPHEALTH", "SOAPSCRIPTS", "GQLDNS", "GQLEXPORT", "GQLARCHIVE", "GQLPORTS", "GQLMAINT", "GQLFILES",
               "GQLFLEET", "GQLRUNBOOK",
               # Very Hard and Insane API labs
               "APITLS", "APIMETRICS", "APIRESTORE", "APIIMPORT", "APISCHED", "APIBANNER", "APIZONE", "APIBUNDLE",
               "SOAPROTATE", "SOAPALERTS", "SOAPCRON", "SOAPSNMP", "SOAPFW", "SOAPPKG", "SOAPSYNC",
               "SOAPCATALOG", "GQLSMTP", "GQLCERTS", "GQLJOBS", "GQLRESOLVE", "GQLFACTS", "GQLEXPORTS",
               "GQLRELAY", "GQLTEMPLATES")


def screenshot(out: Path) -> int:
    """Preview NexaOps and OpsRange Academy on the host (seed data only, no lab workers, nothing executed)
    and capture the Academy's Labs page, the training dashboard learners start from."""
    out.parent.mkdir(parents=True, exist_ok=True)
    password = read_env_file().get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026")
    work = Path(tempfile.mkdtemp(prefix="nexaops-preview-"))
    web_port, academy_port = free_port(), free_port()
    token = secrets.token_hex(16)
    common = dict(os.environ, LAB_ACCOUNT_PASSWORD=password, LAB_CONTROL_TOKEN=token, PYTHONDONTWRITEBYTECODE="1")
    for name in AGENT_NAMES:
        common[f"AGENT_{name}_URL"] = "http://127.0.0.1:9"   # no workers in a preview: they report offline
    common["AGENT_WIN_URL"] = ""
    web_env = dict(common, NEXAOPS_PREVIEW="1", DATABASE_PATH=str(work / "nexaops.db"),
                   LIBRARY_DIR=str(work / "library"), WEB_SECRET_KEY=secrets.token_hex(16))
    academy_env = dict(common, DATABASE_PATH=str(work / "academy.db"), SECRET_KEY=secrets.token_hex(16), SOLVE_WATCHER="0",
                       WEB_INTERNAL_URL=f"http://127.0.0.1:{web_port}", PUBLIC_APP_URL=f"http://127.0.0.1:{web_port}")
    servers = [
        subprocess.Popen([sys.executable, "-c", SERVER.format(module="nexaops"), str(web_port)],
                         cwd=HERE / "services" / "web", env=web_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE),
        subprocess.Popen([sys.executable, "-c", SERVER.format(module="academy"), str(academy_port)],
                         cwd=HERE / "services" / "academy", env=academy_env, stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE),
    ]
    try:
        for server, port, name in ((servers[0], web_port, "NexaOps"), (servers[1], academy_port, "Academy")):
            if not wait_http(f"http://127.0.0.1:{port}/healthz", 90):
                err = server.stderr.read().decode(errors="replace")[-2000:] if server.poll() is not None else ""
                print(f"{name} preview did not start. {err}", file=sys.stderr)
                return 1
        url = f"http://127.0.0.1:{academy_port}/"
        ok = _capture(url, out, work) or _capture_cli(url, out, work)
        if not ok or not out.exists() or out.stat().st_size < 10_000:
            print("screenshot FAILED", file=sys.stderr)
            return 1
        print(f"screenshot saved to {out}")
        return 0
    finally:
        for server in servers:
            server.terminate()
            try:
                server.wait(10)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(work, ignore_errors=True)


def _capture(url: str, out: Path, work: Path) -> bool:
    node = shutil.which("node")
    if not node:
        return False
    # The reference pictures show the default light theme; pin it so the OS dark setting does not change the picture.
    plan = {"width": 1280, "height": 800, "colorScheme": "light", "shots": [{"url": url, "out": str(out)}]}
    plan_file = work / "plan.json"
    plan_file.write_text(json.dumps(plan))
    result = subprocess.run([node, str(HERE / "tools" / "capture.mjs"), "--plan", str(plan_file)],
                            capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
    return result.returncode == 0


def _capture_cli(url: str, out: Path, work: Path) -> bool:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "msedge"):
        browser = shutil.which(name)
        if browser:
            subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                            f"--user-data-dir={work / 'chrome'}", "--window-size=1280,800", f"--screenshot={out}", url],
                           capture_output=True, timeout=120)
            return out.exists()
    return False


# ----------------------------------------------------------------------------- --self-test
SELFTEST_PROJECT = "nexaops-osci-selftest"
ESCAPE = ("127.0.0.1;for t in 1.1.1.1:443 169.254.169.254:80 8.8.8.8:53;do "
          "nc -z -w2 ${t%:*} ${t#*:} 2>/dev/null&&echo ESCAPED $t||echo BLOCKED $t;done;"
          "getent hosts example.com&&echo ESCAPED dns||echo BLOCKED dns")


class Isolated:
    """A disposable copy of the range: own project, networks, volumes and random localhost ports."""

    def __init__(self):
        saved = read_env_file()
        self.env = dict(os.environ)
        self.env.update({k: v for k, v in saved.items() if k in ("LAB_ACCOUNT_PASSWORD", "BUILD_NETWORK")})
        self.env.update({
            "LABNET_SUBNET": "172.30.46.0/24", "EDGE_SUBNET": "172.30.47.0/24", "APP_PORT": "", "DASHBOARD_PORT": "",
            "LABNET_NAME": "nexaops-dc-st", "FLEET_CONTAINER_NAME": "fra1-core-hosts-st", "BIND_ADDRESS": "127.0.0.1",
            "AGENT_API_KEY": secrets.token_hex(16), "LAB_CONTROL_TOKEN": secrets.token_hex(16),
            "WEB_SECRET_KEY": secrets.token_hex(16), "ACADEMY_SECRET_KEY": secrets.token_hex(16), "AGENT_WIN_URL": "",
        })
        self.password = self.env.get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026")

    def compose(self, *args: str, timeout: float = 1500) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "compose", "-p", SELFTEST_PROJECT, *args], cwd=HERE, env=self.env,
                              capture_output=True, text=True, timeout=timeout)

    def port(self, service: str, inner: int) -> str:
        result = self.compose("port", service, str(inner), timeout=30)
        return "http://" + result.stdout.strip().splitlines()[-1].replace("0.0.0.0", "127.0.0.1")


def self_test(out: Path) -> int:
    steps: list[dict] = []

    def record(step: str, passed: bool, detail: str):
        steps.append({"step": step, "passed": bool(passed), "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {step}: {detail}")

    def write():
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"version": 1, "steps": steps}, indent=2))

    if not shutil.which("docker"):
        for step in ("start", "move", "act", "hud"):
            record(step, False, "Docker is required: the labs only ever execute commands inside isolated containers")
        write()
        return 1

    iso = Isolated()
    iso.compose("down", "--volumes", "--remove-orphans", timeout=180)
    try:
        started = time.time()
        build = iso.compose("build")
        up = iso.compose("up", "-d", "--wait", "--wait-timeout", "300") if build.returncode == 0 else build
        if up.returncode != 0:
            record("start", False, "environment did not start: " + (up.stderr or up.stdout).strip()[-400:])
            for step in ("move", "act", "hud"):
                record(step, False, "skipped: environment did not start")
            write()
            return 1
        services = [s for s in iso.compose("ps", "--services", "--status", "running", timeout=60).stdout.split() if s]
        agents = sum(1 for s in services if s.startswith("agent-"))
        record("start", True, f"{len(services)} containers running and healthy after {time.time() - started:.0f} s "
                              f"(gateway, NexaOps, scheduler, Academy, simulated fleet, {agents} lab agents)")
        web, academy_url = Browser(iso.port("gateway", 8480)), iso.port("gateway", 8490)
        academy = Browser(academy_url)
        _run_steps(web, academy, iso.password, record)
    except Exception as exc:  # report, never crash without a result file
        record("error", False, f"{type(exc).__name__}: {exc}")
    finally:
        iso.compose("down", "--volumes", "--remove-orphans", timeout=300)
        for required in ("move", "act", "hud"):
            if not any(s["step"] == required for s in steps):
                record(required, False, "not reached")
        write()
    return 0 if all(s["passed"] for s in steps) else 1


def _academy_post(academy: Browser, path: str, data: dict) -> str:
    _, page = academy.get(f"/labs/{LAB}")
    _, result = academy.post(path, {**data, "csrf_token": csrf(page)})
    return result


def _lab_status(academy: Browser) -> dict:
    _, body = academy.get(f"/api/labs/{LAB}/status")
    return json.loads(body)


def _wait_solved(academy: Browser, timeout: float = 20) -> dict:
    deadline, state = time.time() + timeout, {}
    while time.time() < deadline:
        state = _lab_status(academy)
        if state.get("agent_solved"):
            break
        time.sleep(1)
    return state


def _run_steps(web: Browser, academy: Browser, password: str, record) -> None:
    # move: sign in and move through the application like an operator
    _, login = web.get("/login")
    web.post("/login", {"username": ACCOUNT, "password": password, "csrf_token": csrf(login)})
    pages = ["/dashboard", "/monitoring/hosts", "/monitoring/diagnostics", "/monitoring/dns", "/inventory", "/files",
             "/logs", "/backups", "/reports"]
    visited = [p for p in pages if web.get(p)[0] == 200]
    signed_in = "Sign out" in web.get("/dashboard")[1] or "logout" in web.get("/dashboard")[1]
    record("move", signed_in and len(visited) == len(pages),
           f"signed in as {ACCOUNT} and opened {len(visited)}/{len(pages)} NexaOps pages")

    # act: the core loop — exploit lab 1 through the business feature and get it validated
    _academy_post(academy, f"/labs/{LAB}/mode", {"mode": "vulnerable"})
    _academy_post(academy, f"/labs/{LAB}/reset", {})
    token = csrf(web.get("/monitoring/diagnostics")[1])
    _, legit = web.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": "app-01.nexaops.internal",
                                                    "count": "1", "csrf_token": token})
    _, attack = web.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": "127.0.0.1; whoami",
                                                     "count": "1", "csrf_token": token})
    state = _wait_solved(academy)
    legit_ok = "1 packets transmitted" in console(legit)
    record("act", legit_ok and "svc-agent" in console(attack) and state.get("agent_solved"),
           f"ping worked ({legit_ok}); injected `whoami` ran in diag-probe-01 and printed "
           f"{'svc-agent' if 'svc-agent' in console(attack) else 'nothing'}; Academy solved={state.get('agent_solved')} "
           f"with evidence: {(state.get('evidence') or [{}])[-1].get('summary', '-')}")

    # hud: the information the person relies on is on screen
    dashboard = web.get("/dashboard")[1]
    tiles = [label for label in ("Hosts online", "Open alerts", "availability", "Job success") if label.lower() in dashboard.lower()]
    _, catalog = academy.get("/")
    progress = re.search(r"<strong>(\d+) / (\d+)</strong>", catalog)
    cards = catalog.count('class="card lab-card"')
    labs = len(list((HERE / "labs").glob("*/lab-manifest.yaml")))       # every lab gets a card, lab 13 included
    record("hud", len(tiles) == 4 and bool(progress) and progress.group(1) == "1" and cards == labs,
           f"dashboard tiles {tiles}; Academy shows {progress.group(1) + ' / ' + progress.group(2) if progress else 'no'} "
           f"labs solved and {cards} of {labs} lab cards")

    # secure: the same payload against the remediated implementation
    _academy_post(academy, f"/labs/{LAB}/mode", {"mode": "secure"})
    _academy_post(academy, f"/labs/{LAB}/reset", {})
    token = csrf(web.get("/monitoring/diagnostics")[1])
    _, blocked = web.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": "127.0.0.1; whoami",
                                                      "count": "1", "csrf_token": token})
    _, still = web.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": "db-01.nexaops.internal",
                                                    "count": "1", "csrf_token": token})
    time.sleep(1)
    secure_state = _lab_status(academy)
    record("secure", "svc-agent" not in console(blocked) and not secure_state.get("agent_solved")
           and "1 packets transmitted" in console(still),
           "secure mode rejected the payload, the lab stayed unsolved and ping still worked")

    # isolation: what an injected command can reach
    _academy_post(academy, f"/labs/{LAB}/mode", {"mode": "vulnerable"})
    _academy_post(academy, f"/labs/{LAB}/reset", {})
    token = csrf(web.get("/monitoring/diagnostics")[1])
    _, probe = web.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "target": ESCAPE, "count": "1",
                                                    "csrf_token": token})
    _, ident = web.post("/monitoring/diagnostics", {"probe": "core", "tool": "ping", "count": "1", "csrf_token": token,
                                                    "target": "127.0.0.1; id; touch /opt/x 2>&1"})
    text, who = console(probe), console(ident)
    record("isolation", text.count("BLOCKED") == 4 and "ESCAPED" not in text and "uid=10001" in who
           and "Read-only file system" in who,
           "injected commands ran as uid 10001 on a read-only system and could not reach the internet, "
           "cloud metadata or outside DNS")

    # reset: the Academy restores the lab
    _academy_post(academy, f"/labs/{LAB}/reset", {})
    record("reset", not _lab_status(academy).get("agent_solved"), "Reset lab cleared the completion")


# ----------------------------------------------------------------------------- default: start the range
def start() -> int:
    script = HERE / "nexaops"
    if os.name == "nt" or not shutil.which("bash"):
        print("Use Docker Compose directly: docker compose up -d --build  (see docs/installation.md)")
        return 2
    code = subprocess.call(["bash", str(script), "up"], cwd=HERE)
    if code == 0:
        port = read_env_file().get("DASHBOARD_PORT", "8490") or "8490"
        webbrowser.open(f"http://localhost:{port}")
        print("Stop and remove the environment with: ./nexaops down")
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description="NexaOps OS command injection training range (intentionally vulnerable)")
    parser.add_argument("--screenshot", metavar="FILE.png", help="save a picture of the Academy Labs page and exit")
    parser.add_argument("--self-test", dest="self_test", metavar="FILE.json", help="run the automated self-test and exit")
    args = parser.parse_args()
    if args.screenshot:
        return screenshot(Path(args.screenshot).resolve())
    if args.self_test:
        return self_test(Path(args.self_test).resolve())
    return start()


if __name__ == "__main__":
    sys.exit(main())
