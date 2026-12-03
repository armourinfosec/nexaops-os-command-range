# Numbers that shape the range

NexaOps OS Command Injection Range is a training platform, not a game. This sheet lists the
values that decide how it behaves. `mechanics.json` holds the same values, and each entry names
the file it comes from. None are estimated.

## Labs

| Value | Amount | Source |
|---|---|---|
| Labs | 38 (36 run on a Linux Docker host, labs 13 and 29 need Windows containers) | `labs/*/lab-manifest.yaml` |
| Basic / blind / output redirection / file-based | 2 / 2 / 1 / 1 | manifest `category` |
| Argument injection / second-order / environment-specific | 2 / 1 / 4 | manifest `category` |
| REST / SOAP / GraphQL API labs | 9 / 8 / 8 | manifest `category` and `api` |
| API labs by technique: basic / blind / output redirection / file-based | 4 / 4 / 3 / 4 | manifest `technique` |
| API labs by technique: argument injection / second-order / environment-specific | 3 / 4 / 3 | manifest `technique` |
| Beginner / intermediate / advanced | 10 / 14 / 14 | manifest `difficulty` |
| Hints per lab | 3, revealed one at a time | manifest `hints` |
| Labs per agent container | 1 (one isolated worker per lab) | `docker-compose.yml` |

## Validation

| Value | Amount | Source |
|---|---|---|
| Completion evidence | audit wrappers (`whoami id hostname uname sleep`), marker files, served files, returned secrets, job state, response timing | `services/agent/nexaops_agent/labs/*.py` (`evaluate`) |
| Timing lab threshold | `sleep` ≥ 4 s **and** response ≥ 4 s | `labs/host_monitoring.py` |
| Academy status poll | every 3 s | Academy static JS |
| Scheduler tick (second-order / async labs) | 3 s | `services/web/nexaops/scheduler.py` |
| Port audit budget | 10 s per probe, 90 s per run | `labs/port_audit.py` |
| GraphQL port checks | 10 requests a minute per user (any number of aliased checks, up to 100, per request) | `services/web/nexaops/api/graphql/port_checks.py` |

## Command execution (inside agents only)

| Value | Amount | Source |
|---|---|---|
| Command timeouts | diagnostics 20 s · DNS 10 s · availability 15 s · reports 15 s · images 20 s · conversion 15 s · backup 20 s · digest 10 s/rule · maintenance 10 s · edge probe 20 s · log search 10 s · API: ping 20 s · report export 20 s · file intake 15 s · traceroute 30 s · log export 10 s · log entries 10 s · host export 10 s · check run 15 s · DNS lookup 20 s · SOAP: ping 20 s · history export 15 s · configuration upload 15 s · status timestamp 15 s · maintenance run 10 s · bundle restore 20 s · Windows service query 15 s · check script 10 s · GraphQL: DNS lookup 10 s · inventory export 15 s · archive listing 10 s · port check 10 s · maintenance run 10 s · log file search 10 s · fleet diagnostics 10 s · runbook render 10 s | `labs/*.py` |
| Output cap | 64 KB | `sandbox.py` |
| Per-command limits | 4 MB file size, 128 open files, CPU seconds = timeout, no core dumps, own process group killed on timeout | `sandbox.py` |

## Isolation

| Value | Amount | Source |
|---|---|---|
| Agent user | uid/gid 10001, no capabilities, `no-new-privileges`, read-only root | `docker-compose.yml` |
| Agent limits | 96 processes, 0.5 CPU, 192 MB memory (media worker 256 MB), 32 MB tmpfs workspace | `docker-compose.yml` |
| Lab network | internal, isolated gateway: no internet, no host, no cloud metadata, no outside DNS | `docker-compose.yml`, verified by `tests/e2e/test_isolation.py` |
| Published ports | NexaOps 8480, Academy 8490, on 127.0.0.1 (or the address given to `./nexaops up <address>` for one run) | `docker-compose.yml`, `nexaops` |
| Docker Engine | 28 or newer | `nexaops` |

## Application and seed data

| Value | Amount | Source |
|---|---|---|
| Session lifetime | 8 hours, HttpOnly, SameSite=Lax, CSRF on every form | `services/web/nexaops/config.py` |
| Upload limit | 2 MB | `services/web/nexaops/config.py` |
| Availability polling | every 5 minutes | seed `scheduled_jobs` |
| Seed data | 4 sites, 24 hosts, 12 staff, 16 documents, 4 scheduled jobs, 4 digest rules | `services/web/db/seed.sql`, `nexaops/seeding.py` |

## Solve notification

| Value | Amount | Source |
|---|---|---|
| Server-side solve check | every 3 s, every deployed lab (the check a lab page runs) | `services/academy/academy/solve.py` (`WATCH_SECONDS`) |
| Stream poll / keepalive | 1 s / 15 s | `solve.py` (`POLL_SECONDS`, `KEEPALIVE_SECONDS`) |
| Replay on connect | each lab's latest solve of the last 10 minutes, if the lab has not been reset since | `solve.py` (`REPLAY_SECONDS`, `solve_labs`) |
| Shared files cache | `Cache-Control: max-age=3600` (notify.js, notify-worker.js, notify.css) | `solve.py` (`STATIC_CACHE`) |
| Stream capacity | 2 workers × 32 threads (≥ 16 open streams leave pages free); gateway caps 20 streams per client | `services/academy/Dockerfile`, `services/gateway/nginx.conf` |
| In-app switch at start | On (kept in the Academy store; `down` resets it) | `solve.py` (`solve_settings`) |
| NexaOps pill | first launch only: every page of the tab that first opens NexaOps in a browser, until On or Off is picked in it (then it goes, also after a reload) | shared `notify.js` |
| Published ports | gateway only: 8480 NexaOps, 8490 Academy | `docker-compose.yml`, `services/gateway/nginx.conf` |

## Tests (all passing in this build)

| Suite | Count | Source |
|---|---|---|
| Agent regression (vulnerable works, exploit solves, secure blocks) | 99 Debian + 18 Alpine (the Windows-only test is deselected on Linux and runs on a Windows container host) | `services/agent/tests` |
| NexaOps application | 48 | `services/web/tests` |
| Academy (incl. shared layout, themes, brand, CSP-safe markup, published address, solve notification) | 38 | `services/academy/tests` |
| End-to-end (every Linux lab through NexaOps, isolation, roles, academy-only branding, solve notification through the gateway) | 65 + 2 (switch survives an Academy restart) | `tests/e2e` |
| Launcher (address switch, refused addresses, .env untouched; suite totals, platform selection) | 18 | `tests/launcher` |
| Browser (headless Chromium: NexaOps pill on the first launch only, solve in a later tab, picking On or Off removes the pill) | 5 | `tests/browser` |
