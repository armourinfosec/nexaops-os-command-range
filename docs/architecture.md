# Architecture

> NexaOps is an **intentionally vulnerable** training environment. This document describes how the range
> is put together so that instructors and learners can reason about what runs where.

## Goals that shaped the design

1. **Realism.** The vulnerable code lives in ordinary business features of an IT-operations product,
   behind ordinary routes (`/monitoring/diagnostics`, `/reports/generate`, `/admin/jobs`, …). The
   business application never mentions labs, hints or vulnerabilities.
2. **Isolation.** Injected commands run only inside dedicated, unprivileged, network-isolated lab
   containers, never in the web application and never on the host.
3. **Honest validation.** Completion is decided by observing behaviour (a command ran, a file appeared,
   a secret left the worker), never by matching payload strings.
4. **Remediation you can watch.** Every lab ships the vulnerable and the secure implementation side by
   side. The secure one can be switched on at runtime.

## Components

| Component | Container(s) | Technology | Role |
|---|---|---|---|
| **NexaOps** (business app) | `web` | Flask 3, Jinja2, gunicorn, SQLite (WAL) | Dashboard, monitoring, diagnostics, DNS, inventory, files, logs, backups, reports, admin; the API on the same port (REST `/api/v2` with OpenAPI at `/api/openapi.json`, SOAP services at `/soap/<Service>` with their WSDLs, GraphQL at `/graphql` and `/graphql/fleet`, keys from Developers) |
| **Scheduler** | `scheduler` | same image as `web` (`python -m nexaops.scheduler`) | Runs due and "Run now" jobs asynchronously: log digests, port audits, backups, availability polling |
| **OpsRange Academy** (training dashboard) | `academy` | Flask 3, PyYAML, Markdown, SQLite | Lab catalog, objectives, hints, walkthroughs, code comparison, reset, secure-mode switch, progress; the `/__solve/` solve-notification feed and its 3 s solve check |
| **Gateway** | `gateway` | nginx 1.27 (unprivileged, read-only) | The only published ports: 8480 → `web:8000` (adds the solve-notification script to HTML pages, proxies `/__solve/` to the Academy) and 8490 → `academy:8100` |
| **Lab agents** ("workers") | `agent-diag`, `agent-dns`, `agent-monitor`, `agent-report`, `agent-media`, `agent-convert`, `agent-backup`, `agent-logproc`, `agent-jobs`, `agent-maint`, `agent-edge`, `agent-logsearch` (`agent-win` on Windows hosts only); one worker per API lab (`agent-apiping` … `agent-apibatch`, `agent-soapping` … `agent-soapscripts`, `agent-gqldns` … `agent-gqlrunbook`; the Very Hard and Insane labs' `agent-apitls` … `agent-apibundle`, `agent-soaprotate` … `agent-soapcatalog` and `agent-gqlsmtp` … `agent-gqltemplates`) | Python 3.12 + Flask on Debian 13 (dash, bash) or Alpine (BusyBox ash) | One container per lab. Each hosts exactly one lab module with a vulnerable and a secure implementation and executes commands for NexaOps |
| **Fleet** | `fleet` | agent image running `nexaops_agent.fleet` | Simulated servers: one container answering ICMP and TCP (22, 25, 80, 443, 389, 445, 3389, 5432, 5672, 6379, 8080, 9100) under many `*.nexaops.internal` network aliases |

### Why one worker per lab

* A learner who achieves code execution in one lab can only affect that lab's workspace and processes.
* Each lab gets the operating system and shell it is about. Debian's `/bin/sh` is dash and Bash is
  installed, Alpine has BusyBox ash and no Bash, and the Windows probe runs cmd.exe.
* Reset is local and cheap: wipe one tmpfs workspace and re-seed it.
* The arrangement matches how real IT-operations products are built: a central console dispatching
  work to agents ("probes", "workers", "runners").

## Networks

```
                    127.0.0.1:8480        127.0.0.1:8490
                         │                     │
   ┌──────────── edge (bridge, published ports only) ────────────┐
   │                        gateway (nginx)                      │
   └──────────────────────────────┬──────────────────────────────┘
                                  │  web:8000, academy:8100
   ┌──────────── labnet (internal, isolated gateway) ──────────────────────────────────────┐
   │  gateway   web   scheduler   academy   fleet   agent-diag   agent-dns … agent-gqltemplates │
   └───────────────────────────────────────────────────────────────────────────────────────┘
```

* **labnet** is `internal: true` and uses `com.docker.network.bridge.gateway_mode_ipv4=isolated`
  (Docker Engine ≥ 28). The bridge has no host address, there is no default route, and Docker's embedded
  DNS does not forward external names. From a worker, the internet, the host, host services, the cloud
  metadata address `169.254.169.254` and external DNS are all unreachable. These were verified on the
  build host. See [security-model.md](security-model.md).
* **edge** exists only so that the `gateway` can publish the two ports, and only on `127.0.0.1` (or the address
  passed to `./nexaops up <address>` for that run). `web`, `academy` and the workers are never attached to it.
* Checks that load NexaOps pages (the end-to-end tests, the self-test's agents, health probes) reach `web:8000`
  directly on labnet, never through the gateway, so the solve-notification script cannot change a verdict.
* Subnets are pinned (`172.30.40.0/24` for labnet, `172.30.41.0/24` for edge, overridable in `.env`)
  because Docker's automatic pool allocation fails on hosts whose VPN routes cover all of IPv4.

## The agent contract

Agents listen on port 8700 on labnet only.

| Method & path | Caller | Authentication | Purpose |
|---|---|---|---|
| `GET /healthz` | Compose health check | none | liveness |
| `POST /v1/ops/<operation>` | web, scheduler | `X-NexaOps-Agent-Key` | run a business operation |
| `GET /v1/control/status` | academy | `X-Lab-Control-Token` | mode, solved, evidence, last reset, operation count |
| `POST /v1/control/reset` | academy | `X-Lab-Control-Token` | wipe and re-seed the workspace, rotate secrets |
| `POST /v1/control/mode` | academy | `X-Lab-Control-Token` | <code>{"mode": "vulnerable"&#124;"secure"}</code> |
| `GET /v1/control/info` | academy | `X-Lab-Control-Token` | isolation self-report read from `/proc` and cgroups |

An operation request carries `{"params": {...}, "context": {"user", "trigger", "request_id"}}`. The
`trigger` is `interactive` for requests made on behalf of a browser user and `scheduler` for jobs, which is
how second-order labs prove that execution happened in a *later* operation. Responses are
`{"ok": true, "result": {...}}` or HTTP 400 with a user-facing message.

| Operation | Agent | Notes |
|---|---|---|
| `diagnostics.run` | diag, edge, win | ping / traceroute (tracert on Windows) |
| `dns.lookup` | dns | nslookup |
| `availability.check` | monitor | TCP reachability, blind |
| `reports.generate`, `reports.list`, `reports.download` | report | report engine and archive |
| `media.process` | media | ImageMagick / Pillow |
| `convert.run` | convert | zip / gzip / zipfile |
| `backup.run`, `backup.list`, `backup.download` | backup | GNU tar / tarfile |
| `digest.run` | logproc | log digest rules (scheduler only) |
| `audit.run` | jobs | scheduled port audits (scheduler only) |
| `maintenance.run` | maint | maintenance tasks, Bash |
| `logs.search` | logsearch | log search |
| one or more per API lab, e.g. `tls.probe`, `rules.test`, `smtp.probe` | that lab's worker (`agent-api*`, `agent-soap*`, `agent-gql*`) | each lab module lists its operations in `OPERATIONS` (`services/agent/nexaops_agent/labs/api_*.py`, `soap_*.py`, `gql_*.py`) |

The business app's internal API (`GET /internal/healthz`, `POST /internal/fixtures/restore`) is reachable
only on labnet and requires `X-Lab-Control-Token`. The academy uses it to restore datasets such as
`library`, `reports`, `backups`, `digest_rules`, `jobs`, `maintenance` and `diagnostics_history` when a lab
is reset.

## Inside an agent

```
nexaops_agent/
  server.py     Flask routes, authentication, request size limit
  core.py       lab state, operation dispatch, reset, completion evaluation, ctx object
  sandbox.py    run_shell() / run_argv(): process group, rlimits, timeout, output cap, minimal env
  audit.py      parser for the audit log written by the wrappers
  sysinfo.py    isolation self-report for /v1/control/info
  labs/*.py     one module per lab: OPERATIONS, seed(), vulnerable_*(), secure_*(), evaluate()
```

Lab code calls `ctx.shell(command)` (which becomes `sandbox.run_shell` → `[/bin/sh, -c, command]`) or
`ctx.run(argv)` (which becomes `sandbox.run_argv` → `execve(argv)`). Both put the child in a new process
group and apply `RLIMIT_CPU`, `RLIMIT_FSIZE` (4 MB), `RLIMIT_NOFILE` and `RLIMIT_CORE=0`. A wall-clock
timeout kills the whole group, output is capped at 64 KB, and the environment contains only `PATH`,
`HOME`, `LANG` and the audit variables, plus anything a lab adds on purpose (Lab 12 leaks a token this way).

### Audit wrappers

In each agent image the binaries `whoami`, `id`, `hostname`, `uname` and `sleep` are replaced by small
POSIX `sh` wrappers. On Debian the real binary moves to `/usr/lib/lab-audit/bin/`. On Alpine the wrapper
calls the BusyBox applet. Each wrapper appends `epoch<TAB>command<TAB>$LAB_AUDIT_CTX<TAB>arguments` to
`$LAB_AUDIT_LOG` and then `exec`s the real program. The sandbox sets `LAB_AUDIT_CTX` to the request id of the
operation, so every recorded execution can be tied to the operation (and trigger) that caused it, even when
the command was started by `zip`, `tar` or a job.

## Sequence: an interactive lab (Lab 1)

```
Browser            NexaOps web                     agent-diag (diag-probe-01)          Academy
   │ POST /monitoring/diagnostics                          │                              │
   │ target=127.0.0.1; whoami                              │                              │
   │──────────────────►│ POST /v1/ops/diagnostics.run      │                              │
   │                   │ X-NexaOps-Agent-Key, trigger=interactive                         │
   │                   │──────────────────────────────────►│ vulnerable_run()             │
   │                   │                                   │ /bin/sh -c "ping … ; whoami" │
   │                   │                                   │ whoami wrapper → audit log   │
   │                   │                                   │ evaluate(): whoami in request│
   │                   │◄──────────── output ──────────────│ → solved + evidence          │
   │◄── result page ───│                                   │                              │
   │                                                       │◄── GET /v1/control/status ───│ (every 3 s)
   │                                                       │──── solved: true ───────────►│ record progress
```

## Sequence: a second-order lab (Lab 8)

```
1. POST /logs/digests (pattern = x' /dev/null; whoami; echo ')   web stores rule (regex compiles) — nothing runs
2. POST "Run digest now"                                        web inserts job_runs(status=queued) — nothing runs
3. scheduler (separate container) claims the queued run        POST /v1/ops/digest.run, trigger=scheduler
4. agent-logproc: vulnerable_digest() → sh -c "grep -E -c '<pattern>' …"  → whoami wrapper → audit
5. evaluate(): whoami inside digest.run with trigger=scheduler → solved
6. scheduler stores per-rule counts; the digest page shows the run (restricted output)
```

The request that carried the payload (1) and the operation that executed it (4) are different requests,
different processes and different containers. That is what *second-order* means, and what the completion
check enforces.

## Validation model

| Completion type | Labs | Evidence the agent looks for |
|---|---|---|
| Designated command | 1, 6, 7, 8, 10, 11, 14, 16, 17, 18, 21, 23, 25, 27, 28, 29, 31, 33, 35, 36, 38, 39, 41, 42, 48, 49, 50, 56, 57 | audit-wrapper record of `whoami` / `id` / `hostname` / `uname` (with required arguments where the lab is about argument tricks) in the right operation and trigger |
| Returned value | 2, 12, 13, 19, 20, 30, 34, 37, 40, 43–46, 51–55, 58–62 | a per-reset secret (resolver key, log-shipper token, signing key) or the probe's `whoami` value present in a response the agent returned, or a secret read blind and then submitted to the lab's verify operation (40, 45, 53, 55) |
| Timing | 3, 22, 26 | `sleep` totalling ≥ 4 s **and** the operation itself took ≥ 4 s |
| Served file | 4, 15, 24, 32, 47 | a file the lab's download operation served (for lab 4, `reports.download`) contains `id` output, produced by an `id` that ran in the lab's operation |
| Marker file | 5 | `/srv/agent/media/nexaops-proof` exists and is newer than the last reset |
| Job state | 9 | `id` ran inside a scheduler-triggered `audit.run` whose final status is `succeeded` |

Evidence only counts while the agent is in **vulnerable** mode. The academy reads every deployed agent's
`/v1/control/status` every 3 seconds on a server-side timer (`academy/solve.py`, one gunicorn process at a
time), and again whenever a lab page asks, and records the first time a lab is reported solved.

## Reset

The academy's **Reset lab** button:

1. `POST /v1/control/reset` on the lab's agent. The workspace `/srv/agent` (tmpfs) is wiped and
   re-seeded, the audit log and evidence are cleared, and per-lab secrets are regenerated. The selected
   implementation (vulnerable/secure) is kept.
2. `POST /internal/fixtures/restore` on NexaOps with the lab's `reset.web_datasets` (from its manifest).
   This restores, for example, the document library, backup sets or scheduled jobs to their seeded state.

Restarting a worker container also gives a fresh lab, because its workspace is a tmpfs. `./nexaops reset`
does that for every worker, then restores all of NexaOps' datasets.

## Data

* NexaOps: SQLite database `/data/nexaops.db` and document library `/data/library` on a named volume,
  initialised from `services/web/db/schema.sql` and `seed.sql` with synthetic data. That data covers sites,
  servers, staff accounts, documents, reports, jobs and check history.
* Academy: SQLite `/data/academy.db` (`lab_progress`, `hint_reveals`, `activity`, and the solve notifications'
  `solve_settings`, `solve_events`, `solve_labs`) on its own volume.
* Agents: nothing persistent. Everything lives in the tmpfs workspace.
