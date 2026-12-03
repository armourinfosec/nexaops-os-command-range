# NexaOps OS Command Injection Range — Implementation Plan

> **Intentionally vulnerable security training environment.** Everything described here runs
> locally, binds to `127.0.0.1`, and executes injected commands only inside isolated,
> unprivileged lab containers.

This plan answers the nine pre-implementation steps of the request. It is also the internal
contract between the three parts of the system (business application, lab agents, training
dashboard).

> **Status.** This is the plan the range was first built from: labs 1–13 and the parts they need. It is kept
> as the record of those decisions; the sections below describe that first build. The range has grown
> since:
>
> * **62 labs.** Labs 1–13 are the page labs below. Labs 14–38 are 25 API labs (9 REST, 8 SOAP, 8 GraphQL)
>   and labs 39–62 are 24 Very Hard and Insane API labs (4 + 4 for each of REST, SOAP and GraphQL). Their
>   plans are in `PLAN.md`; the full list is in the README and in [lab-catalog.md](lab-catalog.md).
> * **Five levels:** Beginner, Intermediate, Advanced, Very Hard and Insane.
> * **61 labs run on a Linux Docker host.** Lab 13 is the only lab that needs Windows containers.
> * **One worker per lab:** 61 `agent-*` services in `docker-compose.yml`, plus `agent-win` on a Windows
>   host (`deploy/windows`).
> * **An nginx `gateway`** publishes both ports (8480 for NexaOps, 8490 for the Academy); `web` and
>   `academy` publish none.
> * **NexaOps has an API** beside its pages: REST (`/api/v2`, with a retired `/api/v1`), SOAP services
>   (`/soap/<Service>`) and GraphQL (`/graphql`, and `/graphql/fleet` with introspection off).
> * **More tests:** `tests/launcher` (on the host) and `tests/browser` (headless Chromium), and every Very
>   Hard and Insane lab has a solution script (`labs/<id>/solve.py`) that its end-to-end test runs.
> * The Academy checks every deployed lab's worker every 3 s on a server-side timer, not only while a lab page
>   is open.
>
> The current architecture is in [architecture.md](architecture.md).

---

## 1. Repository review

The workspace started empty. Two earlier projects on this machine (an XSS range and an SQLi
range) established conventions this project follows:

| Convention | Adopted here |
|---|---|
| `main.py` launcher with `--screenshot` / `--self-test` | yes |
| helper CLI (`up`, `down`, `reset`, `test`, `logs`) | `./nexaops` |
| business app on one port, academy on the next | `127.0.0.1:8480` (NexaOps), `127.0.0.1:8490` (Academy) — 8080/8090/8180 are taken |
| pinned Docker subnets (a VPN on this host breaks Docker's address allocator) | `172.30.40.0/24` (lab network), `172.30.41.0/24` (edge) — overridable in `.env` |
| `mechanics.json` / `MECHANICS.md` listing the numbers that shape the range | yes |

Host findings that shape the design (verified in throwaway containers):

* Containers on the default bridge cannot complete TLS downloads (VPN MTU), so **image builds use
  the host network**; running lab containers never do.
* A plain `internal: true` network still lets containers reach host services through the bridge
  gateway address. The lab network therefore sets
  `com.docker.network.bridge.gateway_mode_ipv4=isolated` (Docker ≥ 28): verified no host access,
  no internet, no `169.254.169.254`, no external DNS.
* Unprivileged ICMP works with `cap_drop: ALL` (Docker sets `ping_group_range`).
* Verified tool behaviour: GNU tar `--checkpoint-action=exec`, Info-ZIP `-T -TT`, dash vs bash
  brace expansion, BusyBox ash newline/`${IFS}`, ImageMagick 7, BIND `nslookup`.
* Windows containers are **not** available on this Linux host.

## 2. Technologies

| Layer | Choice | Why |
|---|---|---|
| Business app | Python 3.12, Flask 3, Jinja2, gunicorn, SQLite (WAL) | server-rendered enterprise UI, no build step |
| Training dashboard | Python 3.12, Flask 3, PyYAML, Markdown | reads lab manifests and walkthroughs |
| Lab agents | Python 3.12 + Flask on Debian 13 (dash/bash) and Alpine (BusyBox ash) | real shells and real utilities |
| Orchestration | Docker Compose v2 | single `up` / `down` |
| Tests | pytest (agent regression tests in agent containers, end-to-end tests in a container on the lab network) | nothing executes on the host |

## 3. Architecture

```
 Browser ──127.0.0.1:8480──► web (NexaOps)  ─┐                ┌─► agent-diag      (Debian, /bin/sh = dash)
                                             │  labnet        ├─► agent-dns       (Debian)
 Browser ──127.0.0.1:8490──► academy ────────┤  (internal,    ├─► agent-monitor   (Debian)
                                             │   isolated     ├─► agent-report    (Debian)
                            scheduler ───────┘   gateway)     ├─► agent-media     (Debian + ImageMagick)
                                                              ├─► agent-convert   (Debian + zip)
                            fleet (simulated servers,         ├─► agent-backup    (Debian + GNU tar)
                            *.nexaops.internal aliases)       ├─► agent-logproc   (Debian)
                                                              ├─► agent-jobs      (Debian + netcat)
                                                              ├─► agent-maint     (Debian, bash)
                                                              ├─► agent-edge      (Alpine, BusyBox ash)
                                                              ├─► agent-logsearch (Debian)
                                                              └─► agent-win       (Windows host only)
```

* **web** — the NexaOps business application. It never runs OS commands; every
  operational feature calls the agent that owns it over HTTP. No lab wording anywhere.
* **scheduler** — same image as web; runs due and "Run now" jobs asynchronously
  (log digest, port audit, backups). This is what makes second-order labs genuinely second-order.
* **academy** — the training dashboard: catalog, objectives, hints, walkthroughs, code
  comparison, reset, secure-mode switch, progress. Talks to agents' control API and to
  web's internal fixture API.
* **agents** — one container **per lab**, each a NexaOps "worker" with its own tmpfs workspace,
  its own limits and a single lab module containing a vulnerable and a secure implementation.
* **fleet** — a small container with many network aliases (`app-01.nexaops.internal`, …)
  answering ping and TCP so diagnostics, DNS and monitoring return real results.

### Agent HTTP contract (port 8700, labnet only)

| Method & path | Caller | Header | Purpose |
|---|---|---|---|
| `GET /healthz` | compose | — | liveness |
| `POST /v1/ops/<operation>` | web, scheduler | `X-NexaOps-Agent-Key` | run a business operation |
| `GET /v1/control/status` | academy | `X-Lab-Control-Token` | mode, solved, evidence |
| `POST /v1/control/reset` | academy | `X-Lab-Control-Token` | wipe and re-seed workspace |
| `POST /v1/control/mode` `{"mode": "vulnerable"\|"secure"}` | academy | `X-Lab-Control-Token` | switch implementation |
| `GET /v1/control/info` | academy | `X-Lab-Control-Token` | isolation self-report (uid, caps, limits, network) |

Operation request: `{"params": {...}, "context": {"user": "...", "trigger": "interactive"|"scheduler", "request_id": "..."}}`.
Response: `{"ok": true, "result": {...}}`, or HTTP 400 `{"ok": false, "error": "user-facing message"}`.

## 4. Database schema (business app, SQLite)

`users`, `sites`, `hosts`, `host_checks`, `alerts`, `diagnostic_runs`, `dns_queries`,
`documents` (library metadata; bytes on the web volume), `conversions`, `processing_jobs`,
`backup_sets`, `backup_runs`, `reports`, `log_digest_rules`, `digest_runs`, `scheduled_jobs`,
`job_runs`, `maintenance_runs`, `settings`, `audit_log`.
Initialised by `services/web/db/schema.sql` and `services/web/db/seed.sql` (synthetic data:
4 sites, 24 hosts, 12 staff accounts, documents, reports, jobs; 30 days of check history are generated at
first start by `services/web/nexaops/seeding.py`).
The academy keeps its own SQLite database (`lab_progress`, `hint_reveals`, `activity`; the solve
notifications later added `solve_settings`, `solve_events` and `solve_labs`).

## 5. Lab catalog

| # | Lab id | Category | Level | NexaOps route · parameter | Shell / OS | Completion condition |
|---|---|---|---|---|---|---|
| 1 | `basic-diagnostics-separators` | Basic | Beginner | `/monitoring/diagnostics` · `target` | dash · Debian | `whoami` executes in the diagnostics worker |
| 2 | `basic-dns-substitution` | Basic | Beginner | `/monitoring/dns` · `hostname` | dash · Debian | the resolver key (rotated on reset) is returned in a lookup response |
| 3 | `blind-host-monitoring-timing` | Blind | Intermediate | `/monitoring/hosts` · `address` | dash · Debian | `sleep` ≥ 4 s runs **and** the check response is delayed ≥ 4 s |
| 4 | `redirect-report-archive` | Output redirection | Intermediate | `/reports/generate` · `title` | dash · Debian | a report-archive file containing `id` output is downloaded through NexaOps |
| 5 | `file-image-filename` | File-based | Intermediate | `/files/process` · uploaded file name | dash · Debian | marker file `nexaops-proof` appears in the media workspace |
| 6 | `argument-file-conversion` | Argument injection | Intermediate | `/files/convert` · `save_as` | no shell (argv split) · Debian | `id` executes via an injected `zip` option |
| 7 | `argument-backup-filenames` | Argument injection | Advanced | `/backups` · file names in the backed-up folder | no shell (argv) · Debian | `hostname` executes during a backup run |
| 8 | `second-order-log-digest` | Second-order | Advanced | `/logs/digests` (stored) → `/admin/jobs` (executed) · `pattern` | dash · Debian | `whoami` executes during a scheduler-run digest |
| 9 | `blind-scheduled-port-audit` | Blind (async, conditional, second-order) | Advanced | `/admin/jobs` · `targets` | dash · Debian | `id` executes in a scheduled run **and** that run finishes `Succeeded` |
| 10 | `env-bash-maintenance` | Environment: Bash | Advanced | `/admin/maintenance` · `service` | bash · Debian | `uname` executes with `-a` (requires brace expansion) |
| 11 | `env-posix-edge-probe` | Environment: POSIX sh | Advanced | `/monitoring/diagnostics` (edge probe) · `target` | BusyBox ash · Alpine | `id` executes with `-u` on the edge probe |
| 12 | `env-linux-log-search` | Environment: Linux | Intermediate | `/logs` · `keyword` | dash · Debian | the log-shipper token is returned in a search response |
| 13 | `env-windows-probe` | Environment: Windows cmd | Advanced | `/monitoring/diagnostics` (Windows probe) · `target` | cmd.exe · Windows Server Core | `whoami` output returned (Windows container host only) |

CWE: 78 for all shell labs; 77 added where a denylist/neutralisation step fails (2, 10, 11, 12, 13);
88 for argument injection (6, 7).

## 6. Vulnerable and secure implementations

Each lab module in `services/agent/nexaops_agent/labs/` contains both functions side by side.
The academy's **secure mode** switch makes the agent run the secure one, so learners replay
their payload and watch it fail while the feature keeps working.

| Lab | Vulnerable construction | Secure replacement |
|---|---|---|
| 1 | `sh -c "ping -c {n} {target}"` | hostname/IP allowlist, argv, `--`, timeout |
| 2 | denylist (`; & \|`) + `nslookup "{host}"` | validation + record-type allowlist + argv (`socket.getaddrinfo` shown as native option) |
| 3 | `sh -c "nc -z -w 2 {address} {port}"`, output discarded | native `socket.create_connection` |
| 4 | `cd reports && nxo-report … --title '{title}' > {file}` | native report writer, server-chosen file name, `mkstemp` + atomic replace |
| 5 | `convert "uploads/{original name}" …` | Pillow (native), server-generated names |
| 6 | `subprocess.run(f"zip -q -{lvl} {save_as} {src}".split())` | `zipfile` (native) or explicit argv with validated name and `--` |
| 7 | `["tar", "-czf", out, *os.listdir(staging)]` | `tarfile` (native) / `--` and `./` prefixes |
| 8 | stored regex → `grep -E -c '{pattern}' file` at digest time | Python `re` with length limits, re-validated at use |
| 9 | unanchored `re.match` at save, `nc … {target}` at run | full-match validation at save **and** at run, native sockets |
| 10 | char denylist + `bash -c "nxo-logrotate --service {service}"` | service allowlist, argv, no shell |
| 11 | denylist missing newline + `/bin/sh -c "ping … {target}"` | allowlist, argv |
| 12 | word denylist + unquoted keyword + secret in child env | native search, minimal child environment |
| 13 | `subprocess.run(f"ping -n {count} -w 1000 {target}", shell=True)` (cmd.exe) | argv without `cmd.exe`, validation; batch-file caveat documented |

## 7. Isolation model

Per agent container: `user 10001`, `read_only` root, `tmpfs` workspace (32 MB) and `/tmp`,
`cap_drop: [ALL]`, `no-new-privileges`, `pids_limit`, `cpus: 0.5`, `mem_limit: 192m`,
no published ports, no volumes, no Docker socket, labnet only (internal + isolated gateway).
Per command: new process group, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, hard wall-clock
timeout that kills the whole group, output capped at 64 KB.
web/academy: hardened too (read-only, no capabilities, unprivileged). Only the gateway publishes ports, on
`127.0.0.1` by default.
`./nexaops down` removes containers, networks, volumes and images.

## 8. Validation

Validation never inspects payload strings. Agents observe behaviour:

* **audit wrappers** — `whoami`, `id`, `hostname`, `uname`, `sleep` are replaced in each image by
  wrappers that record the call (arguments, request context) before running the real binary;
* **marker files**, **served files**, **returned values**, **job completion state** and
  **response timing** are checked by the lab module after each operation;
* evidence only counts while the lab is in vulnerable mode; reset wipes the workspace, rotates
  secrets and restores NexaOps fixtures for that lab.

The academy polls agent status and records completion.

## 9. Implementation order

1. Agent framework, audit wrappers, Debian/Alpine images, 13 lab modules, regression tests.
2. NexaOps business application (schema, seed data, all modules, scheduler, fixtures API).
3. Academy, lab manifests, walkthroughs, documentation set.
4. Compose file, `./nexaops` CLI, `main.py`, end-to-end tests solving every Linux lab through
   the real UI routes, isolation self-test.

---

## Appendix A — Interface contract (binding for all components)

### A.1 Layout (repository root = `app/`, Docker build context = `app/`)

```
app/
  main.py  nexaops  docker-compose.yml  .env.example  .dockerignore  README.md
  MECHANICS.md  mechanics.json
  docs/                      documentation set
  labs/<lab-id>/lab-manifest.yaml, walkthrough.md
  services/web/              Dockerfile, requirements.txt, nexaops/ (package), db/schema.sql, db/seed.sql, tests/
  services/academy/          Dockerfile, requirements.txt, academy/ (package), tests/
  services/agent/            Dockerfile.debian, Dockerfile.alpine, Dockerfile.windows, requirements.txt,
                             nexaops_agent/ (server, sandbox, audit, state, fleet, labs/*.py), shims/, bin/, tests/
  tests/e2e/                 Dockerfile, test_*.py  (runs on labnet, drives web + academy over HTTP)
```

Images: `nexaops-osci-lab/web:1.0`, `…/academy:1.0`, `…/agent-debian:1.0`, `…/agent-alpine:1.0`, `…/e2e:1.0`.
All builds: `docker build --network host -f services/<x>/Dockerfile[.<os>] -t <image> .` from `app/`.
Pinned deps: Flask 3.1, gunicorn 23, PyYAML 6, Markdown 3.7, Pillow 11, requests 2.32, pytest 8.

### A.2 Compose services, hostnames, ports

| Service | Hostname | Image | Internal port | Env (besides tokens) |
|---|---|---|---|---|
| web | nexaops-web | web | 8000 | `DATABASE_PATH=/data/nexaops.db`, `LIBRARY_DIR=/data/library`, `AGENT_*_URL` |
| scheduler | nexaops-scheduler | web (`python -m nexaops.scheduler`) | — | same as web |
| academy | nexaops-academy | academy | 8100 | `DATABASE_PATH=/data/academy.db`, `WEB_INTERNAL_URL=http://web:8000`, `PUBLIC_APP_URL` |
| fleet | fleet-dc1 | agent-debian (`python -m nexaops_agent.fleet`) | 22,25,80,443,389,445,3389,5432,5672,6379,8080,9100 | aliases below |
| agent-diag | diag-probe-01 | agent-debian | 8700 | `LAB_MODULE=diagnostics_core` |
| agent-dns | dns-resolver-01 | agent-debian | 8700 | `LAB_MODULE=dns_lookup` |
| agent-monitor | monitor-agent-01 | agent-debian | 8700 | `LAB_MODULE=host_monitoring` |
| agent-report | report-engine-01 | agent-debian | 8700 | `LAB_MODULE=report_archive` |
| agent-media | media-worker-01 | agent-debian | 8700 | `LAB_MODULE=media_processing` |
| agent-convert | convert-worker-01 | agent-debian | 8700 | `LAB_MODULE=file_conversion` |
| agent-backup | backup-agent-01 | agent-debian | 8700 | `LAB_MODULE=backup_archive` |
| agent-logproc | logproc-worker-01 | agent-debian | 8700 | `LAB_MODULE=log_digest` |
| agent-jobs | job-runner-01 | agent-debian | 8700 | `LAB_MODULE=port_audit` |
| agent-maint | maint-agent-01 | agent-debian | 8700 | `LAB_MODULE=maintenance_bash` |
| agent-edge | edge-gw-probe-01 | agent-alpine | 8700 | `LAB_MODULE=edge_probe` |
| agent-logsearch | log-search-01 | agent-debian | 8700 | `LAB_MODULE=log_search` |
| agent-win | win-probe-01 | Windows only (`deploy/windows`) | 8700 | `LAB_MODULE=windows_probe` |

Tokens (from `.env`, generated by `./nexaops up`): `AGENT_API_KEY` (web/scheduler → agents),
`LAB_CONTROL_TOKEN` (academy → agents and web `/internal/*`), `WEB_SECRET_KEY`, `ACADEMY_SECRET_KEY`,
`LAB_ACCOUNT_PASSWORD` (default `NexaOps!2026`).
Web env names: `AGENT_DIAG_URL, AGENT_EDGE_URL, AGENT_WIN_URL (empty = Windows probe not deployed),
AGENT_DNS_URL, AGENT_MONITOR_URL, AGENT_REPORT_URL, AGENT_MEDIA_URL, AGENT_CONVERT_URL,
AGENT_BACKUP_URL, AGENT_LOGPROC_URL, AGENT_JOBS_URL, AGENT_MAINT_URL, AGENT_LOGSEARCH_URL`
(defaults `http://agent-<x>:8700`). Academy gets the same `AGENT_*_URL` names.

Fleet aliases (all `<name>.nexaops.internal`, reachable): app-01 app-02 app-03 web-01 web-02 db-01 db-02
cache-01 mq-01 files-01 backup-01 mon-01 ldap-01 mail-01 vpn-01 build-01 fw-01 win-ad-01 win-fs-01 edge-gw-pnq.
Inventory hosts **without** an alias (always unreachable): db-03, app-04, legacy-erp-01, print-01.

### A.3 Agent operations (`POST /v1/ops/<operation>`)

Request `{"params": {...}, "context": {"user": str, "trigger": "interactive"|"scheduler", "request_id": str}}`.
Success `200 {"ok": true, "result": {...}}`; input rejected `400 {"ok": false, "error": str}`;
auth failure 401; unknown op 404; internal error 500. Timeouts are results (`"timed_out": true`), not errors.
Binary data is base64 (`*_b64`). Max request body 4 MB.

| Agent | Operation | params | result |
|---|---|---|---|
| diag / edge / win | `diagnostics.run` | `tool` (`ping`\|`traceroute`; win: `ping`\|`tracert`), `target`, `count` (1–5) | `output, exit_code, duration_ms, timed_out, probe` |
| dns | `dns.lookup` | `hostname`, `record_type` (A AAAA CNAME MX NS TXT SOA PTR) | `output, exit_code, duration_ms, resolver` |
| monitor | `availability.check` | `address`, `port` (1–65535) | `reachable, latency_ms, checked_at` |
| report | `reports.generate` | `report_type` (availability\|incidents\|capacity\|inventory), `period_from`, `period_to` (YYYY-MM-DD), `title`, `requested_by` | `filename, size, generated_at` |
| report | `reports.list` | — | `files: [{filename, size, modified}]` |
| report | `reports.download` | `filename` | `filename, content_b64, size` (400 if missing) |
| media | `media.process` | `filename, content_b64, operation` (thumbnail\|resize\|grayscale\|rotate\|metadata), `width, height` | `output_filename, output_b64` (null for metadata), `details, exit_code` |
| convert | `convert.run` | `filename, content_b64, target_format` (zip\|gzip), `compression_level` (0–9), `save_as` | `output_filename, output_b64, size, log, exit_code` (output null on failure) |
| backup | `backup.run` | `set_name, folder, files: [{name, content_b64}]` | `archive_name, size, file_count, log, exit_code` |
| backup | `backup.list` / `backup.download` | — / `archive_name` | `archives: [{archive_name, size, created}]` / `archive_name, content_b64, size` |
| logproc | `digest.run` | `digest_id`, `rules: [{id, name, source, pattern}]` (source: application\|auth\|network\|backup) | `results: [{rule_id, matches (int\|null), status}], duration_ms` |
| jobs | `audit.run` | `job_id, run_id, targets: [str], ports: [int]` | `status` (succeeded\|failed), `probes, reachable, duration_ms, summary` |
| maint | `maintenance.run` | `task` (rotate_logs\|purge_temp\|rebuild_index\|verify_config), `service`, `retention_days` | `status` (completed\|failed), `message, duration_ms` |
| logsearch | `logs.search` | `keyword, source` (application\|auth\|network\|backup), `limit` (10–200) | `output, exit_code, matches` |

### A.4 Agent control API

`GET /v1/control/status` → `{lab_id, agent, mode, solved, solved_at, evidence: [{at, summary, detail}], last_reset_at, operations}`
`POST /v1/control/reset` → same shape after reset · `POST /v1/control/mode {"mode"}` → same shape
`GET /v1/control/info` → `{agent, lab_id, os, shell, user, uid, gid, read_only_root, cap_eff, no_new_privs, pids_max, memory_max, cpu_max, internet_reachable, host_reachable, workspace}`

### A.5 Web internal API (labnet only, `X-Lab-Control-Token`)

`GET /internal/healthz` · `POST /internal/fixtures/restore {"datasets": [...]}` with datasets
`library, reports, backups, digest_rules, jobs, maintenance, diagnostics_history, users`.

### A.6 Seeded accounts (synthetic)

`dana.whitfield` — Administrator (IT Operations Manager); `marcus.chen` — Operator (Network Engineer);
both use `LAB_ACCOUNT_PASSWORD`. Ten more synthetic staff with random passwords. Self-registration
creates an Operator (setting `default_signup_role`). Labs 9 and 10 need the administrator; the rest the operator.

### A.7 Lab manifest keys

`id, number, title, category, techniques[], difficulty, summary, objective, application{feature, route, method,
vulnerable_parameter, other_parameters[], account}, execution{agent, agent_hostname, environment,
operating_system, shell, invocation}, cwe{primary, related[]}, learning_objectives[], prerequisites[],
completion{type, condition}, reset{procedure[], web_datasets[]}, secure_implementation{reference, summary},
code{module, vulnerable, secure}, source_to_sink[], root_cause, remediation[], hints[], regression_test,
availability{requires: linux-docker|windows-containers}`. Solution walkthrough: `labs/<id>/walkthrough.md`.
