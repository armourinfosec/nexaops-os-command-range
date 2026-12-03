"""Tests for `./nexaops up [address]` (templates/launcher-address.md).

The launcher runs in a throwaway copy of the repository with stub `docker` and `curl` commands
first on PATH, so nothing is built or started and the real .env is never touched. The stubs record
every call together with the BIND_ADDRESS compose would see. The interface list comes from the
real `ip -4 -o addr show` of this machine.

Run: python3 -m unittest discover -s tests/launcher -q   (also part of ./nexaops test)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]

DOCKER_STUB = r"""#!/usr/bin/env bash
echo "docker $*|BIND_ADDRESS=${BIND_ADDRESS-unset}|APP_PORT=${APP_PORT-unset}" >> "$STUB_LOG"
case "$1" in
  version) echo "28.5.2"; exit 0 ;;
esac
for arg in "$@"; do
  # Test containers (docker run / compose run): report one passing test, as pytest would.
  if [ "$arg" = run ]; then echo "1 passed in 0.01s"; exit 0; fi
done
if [ "$1" = compose ]; then
  # `docker compose config --services`: the services the real compose file defines (see STUB_SERVICES).
  case " $* " in
    *" config "*"--services"*) [ -n "${STUB_SERVICES:-}" ] && cat "$STUB_SERVICES"; exit 0 ;;
  esac
  for arg in "$@"; do
    if [ "$arg" = port ]; then
      case "$*" in
        *" gateway 8480"*) [ -n "${STUB_WEB_ENDPOINT:-}" ] && echo "$STUB_WEB_ENDPOINT" ;;
        *" gateway 8490"*) [ -n "${STUB_ACADEMY_ENDPOINT:-}" ] && echo "$STUB_ACADEMY_ENDPOINT" ;;
      esac
      exit 0
    fi
  done
fi
exit 0
"""

CURL_STUB = r"""#!/usr/bin/env bash
echo "curl $*" >> "$STUB_LOG"
exit 0
"""

BAD_ADDRESSES = ["0.0.0.0", "999.1.1.1", "example.com", "203.0.113.77", "192.168.001.7", "1.2.3", "10.0.0.256"]


def local_ipv4() -> list[str]:
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.split()[3].split("/")[0] for line in out.splitlines() if len(line.split()) > 3]


class LauncherAddressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nexaops-launcher-"))
        for name in ("nexaops", ".env.example", "docker-compose.yml", "tools/suite_totals.py"):
            (self.tmp / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(APP / name, self.tmp / name)
        shutil.copy2(APP / ".env.example", self.tmp / ".env")
        self.bin = self.tmp / "stub-bin"
        self.bin.mkdir()
        for name, body in (("docker", DOCKER_STUB), ("curl", CURL_STUB)):
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o755)
        self.log = self.tmp / "calls.log"
        self.log.write_text("")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_launcher(self, *args, extra_env=None):
        env = {k: v for k, v in os.environ.items() if k not in ("BIND_ADDRESS", "APP_PORT", "DASHBOARD_PORT")}
        env.update({"PATH": f"{self.bin}:{env.get('PATH', '/usr/bin:/bin')}", "STUB_LOG": str(self.log)})
        env.update(extra_env or {})
        return subprocess.run(["bash", str(self.tmp / "nexaops"), *args], capture_output=True, text=True,
                              env=env, timeout=120)

    def calls(self) -> list[str]:
        return [line for line in self.log.read_text().splitlines() if line]

    def file_digests(self) -> dict[str, str]:
        return {str(path.relative_to(self.tmp)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(self.tmp.rglob("*")) if path.is_file() and path != self.log}

    def env_digest(self) -> str:
        return hashlib.sha256((self.tmp / ".env").read_bytes()).hexdigest()

    # -------------------------------------------------------------------- no address: loopback, as before
    def test_no_address_binds_loopback(self):
        before = self.env_digest()
        result = self.run_launcher("up")
        self.assertEqual(result.returncode, 0, result.stderr)
        compose_calls = [c for c in self.calls() if c.startswith("docker compose")]
        self.assertTrue(any(" build|" in c for c in compose_calls), compose_calls)
        self.assertTrue(any(" up -d|" in c for c in compose_calls), compose_calls)
        self.assertTrue(all("|BIND_ADDRESS=127.0.0.1|" in c for c in compose_calls), compose_calls)
        self.assertIn("curl -fsS -o /dev/null http://127.0.0.1:8480/healthz", self.calls())
        self.assertIn("http://127.0.0.1:8480", result.stdout)
        self.assertIn("http://127.0.0.1:8490", result.stdout)
        self.assertNotIn("WARNING", result.stderr)
        self.assertEqual(before, self.env_digest())

    def test_localhost_means_loopback(self):
        result = self.run_launcher("up", "localhost")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all("|BIND_ADDRESS=127.0.0.1|" in c for c in self.calls() if c.startswith("docker compose")))

    def test_address_in_environment_does_not_leak_into_plain_up(self):
        result = self.run_launcher("up", extra_env={"BIND_ADDRESS": "10.9.9.9"})
        self.assertEqual(result.returncode, 0, result.stderr)
        compose_calls = [c for c in self.calls() if c.startswith("docker compose")]
        self.assertTrue(compose_calls and all("|BIND_ADDRESS=127.0.0.1|" in c for c in compose_calls), compose_calls)

    # -------------------------------------------------------------------- bad addresses: refused, nothing runs
    def test_bad_addresses_are_refused_before_anything_starts(self):
        for address in BAD_ADDRESSES:
            with self.subTest(address=address):
                before = self.env_digest()
                self.log.write_text("")
                result = self.run_launcher("up", address)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                reason = [line for line in result.stderr.splitlines() if line.strip()]
                self.assertEqual(len(reason), 1, result.stderr)
                self.assertIn("Refusing", reason[0])
                self.assertEqual(self.calls(), [], "docker or curl ran for a refused address")
                self.assertEqual(before, self.env_digest())

    def test_refused_address_does_not_create_env(self):
        (self.tmp / ".env").unlink()
        result = self.run_launcher("up", "0.0.0.0")
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.tmp / ".env").exists())

    # -------------------------------------------------------------------- a real address of this machine
    def test_lan_address_is_used_for_this_run_only(self):
        candidates = [a for a in local_ipv4() if not a.startswith("127.")]
        if not candidates:
            self.skipTest("this machine has no non-loopback IPv4 address")
        address = candidates[0]
        before = self.env_digest()
        files_before = self.file_digests()
        result = self.run_launcher("up", address)
        self.assertEqual(result.returncode, 0, result.stderr)
        compose_calls = [c for c in self.calls() if c.startswith("docker compose")]
        self.assertTrue(compose_calls and all(f"|BIND_ADDRESS={address}|" in c for c in compose_calls))
        self.assertIn(f"curl -fsS -o /dev/null http://{address}:8480/healthz", self.calls())
        self.assertIn(f"http://{address}:8480", result.stdout)
        self.assertIn("WARNING", result.stderr)
        self.assertIn("trusted, isolated lab network", result.stderr)
        self.assertIn("./nexaops up (no address)", result.stderr)
        self.assertEqual(before, self.env_digest())
        # The address is for this run only: no file in the repository copy changed or appeared.
        self.assertEqual(files_before, self.file_digests())

    # -------------------------------------------------------------------- running range: address from containers
    def test_status_and_reset_use_the_running_address(self):
        endpoints = {"STUB_WEB_ENDPOINT": "192.0.2.10:8480", "STUB_ACADEMY_ENDPOINT": "192.0.2.10:8490"}
        status = self.run_launcher("status", extra_env=endpoints)
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("http://192.0.2.10:8480", status.stdout)
        self.assertIn("http://192.0.2.10:8490", status.stdout)
        self.assertIn("WARNING", status.stderr)
        self.log.write_text("")
        services = self.tmp / "services.txt"
        services.write_text("web\nagent-diag\nagent-apiping\n")
        reset = self.run_launcher("reset", extra_env={**endpoints, "STUB_SERVICES": str(services)})
        self.assertEqual(reset.returncode, 0, reset.stderr)
        recreate = [c for c in self.calls() if "--force-recreate" in c]
        self.assertTrue(recreate and all("|BIND_ADDRESS=192.0.2.10|" in c for c in recreate), self.calls())

    def test_reset_recreates_every_lab_worker(self):
        # The services list comes from the real `docker compose config` of this repository's compose file.
        real = subprocess.run(["docker", "compose", "-f", str(APP / "docker-compose.yml"), "config", "--services"],
                              capture_output=True, text=True, timeout=120, cwd=APP, stdin=subprocess.DEVNULL)
        self.assertEqual(real.returncode, 0, real.stderr)
        services = self.tmp / "services.txt"
        services.write_text(real.stdout)
        agents = sorted(s for s in real.stdout.split() if s.startswith("agent-"))
        self.assertGreater(len(agents), 12)          # page labs and API labs, one worker each
        result = self.run_launcher("reset", extra_env={"STUB_SERVICES": str(services)})
        self.assertEqual(result.returncode, 0, result.stderr)
        recreate = [c.split("|")[0].split() for c in self.calls() if "--force-recreate" in c]
        self.assertEqual(len(recreate), 1, self.calls())
        recreated = sorted(word for word in recreate[0] if word.startswith("agent-"))
        self.assertEqual(recreated, agents)
        self.assertNotIn("agent-tests", recreated)    # the test profile's containers are not lab workers

    def test_reset_stops_when_the_workers_cannot_be_listed(self):
        result = self.run_launcher("reset")          # the stub's `config --services` prints nothing
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not list the lab workers", result.stderr)
        self.assertFalse([c for c in self.calls() if "--force-recreate" in c], self.calls())

    def test_status_when_not_running(self):
        status = self.run_launcher("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("not running", status.stdout)

    # -------------------------------------------------------------------- test copy stays on loopback
    def test_test_command_uses_loopback_copy(self):
        launcher_tests = self.tmp / "tests" / "launcher"
        launcher_tests.mkdir(parents=True)
        (launcher_tests / "test_placeholder.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n")
        result = self.run_launcher("test", extra_env={"BIND_ADDRESS": "192.0.2.10"})
        iso_calls = [c for c in self.calls() if "compose -p nexaops-osci-test" in c]
        self.assertTrue(iso_calls, self.calls())
        self.assertTrue(all("|BIND_ADDRESS=127.0.0.1|" in c and c.endswith("|APP_PORT=") for c in iso_calls), iso_calls)
        self.assertIn("ALL TEST SUITES PASSED", result.stdout)
        self.assertIn("TOTAL: 9 passed, 0 failed, 0 skipped", result.stdout)

    def test_help_shows_address(self):
        self.assertIn("up [address]", self.run_launcher("help").stdout)


class ComposeDefaultTests(unittest.TestCase):
    """The compose default stays loopback, and only the gateway publishes ports."""

    def test_compose_publishes_only_the_gateway_on_loopback(self):
        if not shutil.which("docker"):
            self.skipTest("docker not installed")
        env = {k: v for k, v in os.environ.items() if k not in ("BIND_ADDRESS", "APP_PORT", "DASHBOARD_PORT")}
        result = subprocess.run(["docker", "compose", "--env-file", ".env.example", "config", "--format", "json"],
                                cwd=APP, capture_output=True, text=True, env=env, timeout=60)
        if result.returncode != 0:
            self.skipTest(f"docker compose config unavailable: {result.stderr.strip()[:200]}")
        config = json.loads(result.stdout)
        published = {name: [(p.get("host_ip"), str(p.get("published"))) for p in svc.get("ports", [])]
                     for name, svc in config["services"].items() if svc.get("ports")}
        # The gateway alone publishes NexaOps (8480) and the Academy (8490).
        self.assertEqual(published, {"gateway": [("127.0.0.1", "8480"), ("127.0.0.1", "8490")]})
        self.assertEqual(config["services"]["academy"]["environment"]["PUBLIC_APP_URL"], "http://127.0.0.1:8480")
        self.assertIn("${BIND_ADDRESS:-127.0.0.1}", (APP / "docker-compose.yml").read_text())
        self.assertIn("\nBIND_ADDRESS=127.0.0.1\n", (APP / ".env.example").read_text())


if __name__ == "__main__":
    unittest.main()
