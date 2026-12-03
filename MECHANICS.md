# Numbers that shape the range

NexaOps OS Command Injection Range is a training platform, not a game. This sheet lists the
values that decide how it behaves. `mechanics.json` holds the same values, and each entry names
the file it comes from. None are estimated.

## Labs

| Value | Amount | Source |
|---|---|---|
| Labs | 62 (61 run on a Linux Docker host, lab 13 needs Windows containers) | `labs/*/lab-manifest.yaml` |
| Page labs (1–13): basic / blind / output redirection / file-based | 2 / 2 / 1 / 1 | manifest `category` |
| Page labs (1–13): argument injection / second-order / environment-specific | 2 / 1 / 4 | manifest `category` |
| REST / SOAP / GraphQL API labs | 17 / 16 / 16 | manifest `category` and `api` |
| API labs by technique: basic / blind / output redirection / file-based | 7 / 8 / 5 / 7 | manifest `technique` |
| API labs by technique: argument injection / second-order / environment-specific | 7 / 8 / 7 | manifest `technique` |
| All labs by category or technique: basic / blind / output redirection / file-based | 9 / 10 / 6 / 8 | manifest `category`, `technique` |
| All labs by category or technique: argument injection / second-order / environment-specific | 9 / 9 / 11 | manifest `category`, `technique` |
| Beginner / intermediate / advanced / very hard / insane | 10 / 14 / 14 / 12 / 12 | manifest `difficulty` |
| Hints per lab | 3, revealed one at a time | manifest `hints` |
| Labs per agent container | 1 (one isolated worker per lab) | `docker-compose.yml` |

## Validation

| Value | Amount | Source |
|---|---|---|
| Completion evidence | audit wrappers (`whoami id hostname uname sleep`), marker files, served files, returned secrets, job state, response timing | `services/agent/nexaops_agent/labs/*.py` (`evaluate`) |
| Timing lab threshold | `sleep` ≥ 4 s **and** response ≥ 4 s | `labs/host_monitoring.py` |
| Academy completion check | every 3 s for every deployed lab, server-side (and whenever a lab page asks) | `services/academy/academy/solve.py` (`WATCH_SECONDS`) |
| Scheduler tick (second-order / async labs) | 3 s | `services/web/nexaops/scheduler.py` |
| Port audit budget | 10 s per probe, 90 s per run | `labs/port_audit.py` |
| GraphQL port checks | 10 requests a minute per API key (any number of aliased checks, up to 100, per request) | `services/web/nexaops/api/graphql/port_checks.py` |

## Command execution (inside agents only)

| Value | Amount | Source |
|---|---|---|
| Command timeouts | diagnostics 20 s · DNS 10 s · availability 15 s · reports 15 s · images 20 s · conversion 15 s · backup 20 s · digest 10 s/rule · maintenance 10 s · edge probe 20 s · log search 10 s · API: ping 20 s · report export 20 s · file intake 15 s · traceroute 30 s · log export 10 s · log entries 10 s · host export 10 s · check run 15 s · DNS lookup 20 s · SOAP: ping 20 s · history export 15 s · configuration upload 15 s · status timestamp 15 s · maintenance run 10 s · bundle restore 20 s · restart check 10 s · check script 10 s · GraphQL: DNS lookup 10 s · inventory export 15 s · archive listing 10 s · port check 10 s · maintenance run 10 s · log file search 10 s · fleet diagnostics 10 s · runbook render 10 s · Very Hard and Insane (labs 39–62): 10 s each, except restore (41), report schedule run (43), v1 bundle (46) and job run (57) 20 s, resolver test (58) and export job (60) 15 s, relay queueing (61) 5 s | `labs/*.py` |
| Output cap | 64 KB | `sandbox.py` |
| Per-command limits | 4 MB file size, 128 open files, CPU seconds = timeout + 2, no core dumps, own process group killed on timeout | `sandbox.py` |

## Very Hard and Insane labs

| Value | Amount | Source |
|---|---|---|
| Lab 39 edge rule set: longest host | 40 characters | `services/web/nexaops/api/rest/tls_probe.py` |
| Lab 39 TLS probe connect timeout | 2 seconds | `services/agent/nexaops_agent/labs/api_tls_probe.py` |
| Lab 40 samples per metrics push | 50 samples | `services/web/nexaops/api/rest/metrics_push.py` |
| Lab 41 restore options per request | 4 options | `services/agent/nexaops_agent/labs/api_backup_restore.py` |
| Lab 41 restore command timeout | 20 seconds | `services/agent/nexaops_agent/labs/api_backup_restore.py` |
| Lab 42 host import archive size | 1 MB | `services/web/nexaops/api/rest/host_imports.py` |
| Lab 42 entries per import / longest entry name | 20 / 64 characters | `services/agent/nexaops_agent/labs/api_host_import.py` |
| Lab 43 report schedule run timeout | 20 seconds | `services/agent/nexaops_agent/labs/api_report_schedules.py` |
| Lab 44 login banner template length | 300 characters | `services/agent/nexaops_agent/labs/api_login_banners.py` |
| Lab 45 zone import ticket lifetime | 900 seconds | `services/agent/nexaops_agent/labs/api_zone_import.py` |
| Lab 45 zone file size | 256 KB | `services/web/nexaops/api/rest/zone_imports.py` |
| Lab 46 v1 bundle paths per request | 8 paths | `services/agent/nexaops_agent/labs/api_config_bundles.py` |
| Very Hard / Insane solution scripts | Python standard library only, run end to end by tests/e2e/test_api_lab39-62.py | `labs/<id>/solve.py` |
| Lab 47 rotation value length | 80 characters | `services/agent/nexaops_agent/labs/soap_log_rotation.py` |
| Lab 48 WS-Addressing reply address length | 100 characters | `services/agent/nexaops_agent/labs/soap_alert_rules.py` |
| Lab 48 alert rules kept | 40 rules | `services/agent/nexaops_agent/labs/soap_alert_rules.py` |
| Lab 49 schedule comment length | 120 characters | `services/agent/nexaops_agent/labs/soap_agent_schedules.py` |
| Lab 50 reachability host length | 48 characters | `services/agent/nexaops_agent/labs/soap_snmp_reach.py` |
| Lab 51 firmware ticket lifetime | 1800 seconds | `services/agent/nexaops_agent/labs/soap_firmware_stage.py` |
| Lab 51 firmware image size / file name length | 1 MB / 120 characters | `services/agent/nexaops_agent/labs/soap_firmware_stage.py` |
| Lab 52 manifest lines / line length | 20 / 200 characters | `services/agent/nexaops_agent/labs/soap_package_verify.py` |
| Lab 53 sync ticket lifetime | 900 seconds | `services/agent/nexaops_agent/labs/soap_inventory_sync.py` |
| Lab 53 filters per sync / filter length | 8 / 128 characters | `services/agent/nexaops_agent/labs/soap_inventory_sync.py` |
| Lab 54 backup set label length | 120 characters | `services/agent/nexaops_agent/labs/soap_backup_catalog.py` |
| Lab 55 SMTP probes per operation / operations per batch / requests a minute per key | 16 / 5 / 5 | `services/web/nexaops/api/graphql/smtp_probe.py` |
| Lab 55 probe host length | 64 characters | `services/agent/nexaops_agent/labs/gql_smtp_probe.py` |
| Lab 56 certificate file size / file name length | 64 KB / 100 characters | `services/web/nexaops/api/graphql/certificates.py` |
| Lab 56 certificate label length | 80 characters | `services/agent/nexaops_agent/labs/gql_cert_upload.py` |
| Lab 56 certificates kept in the store index | 40 certificates | `services/agent/nexaops_agent/labs/gql_cert_upload.py` |
| Lab 57 overrides per run / override value length | 8 / 128 characters | `services/agent/nexaops_agent/labs/gql_job_env.py` |
| Lab 57 job notes length | 2000 characters | `services/agent/nexaops_agent/labs/gql_job_env.py` |
| Lab 57 job run timeout | 20 seconds | `services/agent/nexaops_agent/labs/gql_job_env.py` |
| Lab 58 dig settings per resolver test / setting length | 6 / 64 characters | `services/agent/nexaops_agent/labs/gql_resolver_test.py` |
| Lab 58 dig defaults per query | +time=1 +tries=1 | `services/agent/nexaops_agent/labs/gql_resolver_test.py` |
| Lab 58 resolver test timeout | 15 seconds | `services/agent/nexaops_agent/labs/gql_resolver_test.py` |
| Lab 59 facts file size / facts per file | 4 KB / 40 facts | `services/agent/nexaops_agent/labs/gql_host_facts.py` |
| Lab 59 fact value length | 200 characters | `services/agent/nexaops_agent/labs/gql_host_facts.py` |
| Lab 59 facts uploads kept | 30 uploads | `services/agent/nexaops_agent/labs/gql_host_facts.py` |
| Lab 60 export job file name length | 80 characters | `services/agent/nexaops_agent/labs/gql_export_jobs.py` |
| Lab 60 export jobs kept | 40 jobs | `services/agent/nexaops_agent/labs/gql_export_jobs.py` |
| Lab 60 export download size | 256 KB | `services/agent/nexaops_agent/labs/gql_export_jobs.py` |
| Lab 61 relay task label length | 120 characters | `services/agent/nexaops_agent/labs/gql_fleet_relay.py` |
| Lab 61 queued tasks per relay | 20 tasks | `services/agent/nexaops_agent/labs/gql_fleet_relay.py` |
| Lab 62 configuration template size | 64 KB | `services/agent/nexaops_agent/labs/gql_config_templates.py` |
| Lab 62 template file name length | 120 characters | `services/agent/nexaops_agent/labs/gql_config_templates.py` |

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
| Agent regression (vulnerable works, exploit solves, secure blocks) | 494 Debian + 95 Alpine (the Windows-only test is deselected on Linux and runs on a Windows container host) | `services/agent/tests` |
| NexaOps application | 314 | `services/web/tests` |
| Academy (incl. shared layout, themes, brand, CSP-safe markup, published address, solve notification) | 43 | `services/academy/tests` |
| End-to-end (every Linux lab through NexaOps, isolation, roles, academy-only branding, solve notification through the gateway) | 122 + 2 (switch survives an Academy restart) | `tests/e2e` |
| Launcher (address switch, refused addresses, .env untouched; suite totals, platform selection) | 20 | `tests/launcher` |
| Browser (headless Chromium: NexaOps pill on the first launch only, solve in a later tab, picking On or Off removes the pill) | 5 | `tests/browser` |
