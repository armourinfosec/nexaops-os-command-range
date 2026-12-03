<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/armour-infosec-on-dark-1200.png">
    <img src=".github/brand/armour-infosec-on-light-1200.png" alt="Armour Infosec" width="360">
  </picture>
</p>

<p align="center">
  <img src=".github/banner.png" alt="NexaOps OS Command Injection Training Range — 62 hands-on OS command injection labs in a realistic IT operations platform, each backed by its own isolated worker container" width="100%">
</p>

# NexaOps — OS Command Injection Training Range

> ⚠️ **Intentionally vulnerable security training environment.** NexaOps contains deliberate OS command
> injection flaws. Run it only on your own machine. By default it binds to `127.0.0.1`; it must never be
> exposed on a shared or public network. Injected commands run only inside isolated, unprivileged lab
> containers, never on the host.

This range teaches you to find, exploit, understand and fix OS command injection (CWE-78), command
neutralisation failures (CWE-77) and argument injection (CWE-88) in a realistic enterprise application.

| Interface | URL | Purpose |
|---|---|---|
| **OpsRange Academy** | http://localhost:8490 | Training dashboard: lab catalog, objectives, hints, walkthroughs, vulnerable vs secure code, reset, secure-mode switch, progress |
| **NexaOps** | http://localhost:8480 | The business application under test: an IT infrastructure management platform with monitoring, diagnostics, DNS, inventory, files, logs, backups, reports and administration |

NexaOps looks and behaves like a real product. It contains no lab hints. Everything about the labs lives in
the Academy.

## Quick start

Requirements: Linux, Docker Engine **28+** with Compose v2, about 1.5 GB of free disk and 3 GB of free RAM.

```bash
./nexaops up        # build and start (first build takes a few minutes)
# open http://localhost:8490 and pick a lab
./nexaops down      # stop and remove containers, networks, volumes and images
```

Accounts (synthetic): operator `marcus.chen` and administrator `dana.whitfield`. The password is
`NexaOps!2026` (`LAB_ACCOUNT_PASSWORD` in `.env`).

Other commands: `./nexaops stop | status | reset | test | logs`. `python3 main.py` does the same as `up`
and opens the Academy.

### Reaching it from another machine

The range runs on `127.0.0.1` by default. To use it from another machine on a **trusted, isolated lab
network**, start it on one of this machine's IPv4 addresses:

```bash
./nexaops up 192.168.1.7     # NexaOps http://192.168.1.7:8480, Academy http://192.168.1.7:8490
./nexaops up                 # back to 127.0.0.1
```

> ⚠️ On another address this intentionally vulnerable range is reachable by **every machine that can reach
> that address**. Use it only on a trusted, isolated network, never on a shared or public one.

The address applies to that run only and is never written to `.env`. The launcher refuses `0.0.0.0`,
hostnames and addresses that are not on this machine. The Academy's links follow the address, and
`./nexaops status` shows the URLs in use.

## Labs

62 labs: 13 through NexaOps' pages and 49 through its APIs — 17 REST, 16 SOAP and 16 GraphQL (see
[API labs](#api-labs)). Labs 39–62 are the [Very Hard and Insane](#very-hard-and-insane-labs) API labs.

- **By level:** 10 Beginner, 14 Intermediate, 14 Advanced, 12 Very Hard and 12 Insane.
- **By category** (a page lab's category, an API lab's technique): 9 basic, 10 blind, 6 output redirection,
  8 file-based, 9 argument injection, 9 second-order and 11 environment-specific.
- **Where they run:** 61 labs run on a Linux Docker host, each in its own worker container. Lab 13 is the only
  one that needs a Windows container host (see [Known limits](#known-limits)).

### Command injection labs

| # | Lab | Category | Level | NexaOps feature |
|---|---|---|---|---|
| 1 | Network diagnostics: command separators | Basic | Beginner | Network diagnostics |
| 2 | DNS lookup: command substitution past a denylist | Basic | Beginner | DNS lookup |
| 3 | Host monitoring: blind injection with time delays | Blind | Intermediate | Host availability |
| 4 | Report generation: exfiltration through output redirection | Output redirection | Intermediate | Report generation |
| 5 | Image processing: injection through an uploaded file name | File-based | Intermediate | Image processing |
| 6 | File conversion: argument injection without a shell | Argument injection | Intermediate | File conversion |
| 7 | Backup management: file names that become tar options | Argument injection | Advanced | Backup management |
| 8 | Log digest rules: second-order command injection | Second-order | Advanced | Log digests + scheduled jobs |
| 9 | Scheduled port audit: asynchronous, conditional blind injection | Blind | Advanced | Scheduled jobs (admin) |
| 10 | Maintenance tasks: Bash brace expansion beats a character filter | Environment | Advanced | Administrative maintenance (admin) |
| 11 | Edge gateway probe: POSIX sh newlines and IFS on BusyBox | Environment | Advanced | Diagnostics from the branch gateway |
| 12 | Log search: Linux shell quoting tricks and leaked environment | Environment | Intermediate | Log search |
| 13 | Windows site probe: cmd.exe separators a Linux filter misses | Environment | Advanced | Diagnostics from a Windows probe (Windows container host only) |

### REST API labs

Category **REST API**; the technique is the command injection category the lab teaches.

| # | Lab | Technique | Level | Endpoint |
|---|---|---|---|---|
| 14 | Automation API: a ping target in the URL path | Basic | Beginner | `GET /api/v2/diagnostics/ping/{target}` |
| 15 | Automation API: report export from a nested JSON body | Output redirection | Beginner | `POST /api/v2/reports` |
| 16 | Automation API: a raw upload named in the path | File-based | Beginner | `PUT /api/v2/files/{name}` |
| 17 | Automation API: traceroute through a legacy content type | Basic | Intermediate | `POST /api/v2/diagnostics/traceroute` |
| 18 | Automation API: the retired v1 log export | Argument injection | Intermediate | `GET /api/v1/logs/export` |
| 19 | Automation API: a forged pagination cursor | File-based | Intermediate | `GET /api/v2/logs/{source}/entries` |
| 20 | Automation API: field selection in a bash export | Environment | Advanced | `GET /api/v2/hosts/export` |
| 21 | Automation API: a synthetic check saved through a method override | Second-order | Advanced | `PATCH /api/v2/checks/{id}` + `POST /api/v2/checks/{id}/run` |
| 22 | Automation API: a lookup queued through the batch endpoint | Blind | Advanced | `POST /api/v2/batch` |

### SOAP API labs

Category **SOAP API**: the legacy monitoring-agent services, each described by its WSDL.

| # | Lab | Technique | Level | Service · operation |
|---|---|---|---|---|
| 23 | Legacy agent service: reading the WSDL to ping a host | Basic | Beginner | `/soap/AgentDiagnostics` · `PingHost` |
| 24 | Legacy agent service: an export behind its SOAPAction | Output redirection | Beginner | `/soap/CheckHistory` · `ExportHistory`, `GetExport` |
| 25 | Legacy agent service: a base64 configuration upload | File-based | Beginner | `/soap/AgentConfig` · `UploadConfig` |
| 26 | Legacy agent service: a WS-Security timestamp checked by the shell | Blind | Intermediate | `/soap/AgentStatus` · `wsu:Created` header |
| 27 | Legacy agent service: a maintenance note past the XML filter | Second-order | Intermediate | `/soap/MaintenanceWindows` · `ScheduleWindow`, `RunWindow` |
| 28 | Legacy agent service: an array of extract options | Argument injection | Intermediate | `/soap/AgentBundles` · `RestoreBundle` |
| 29 | Legacy agent service: a SOAP 1.2 threshold that bash evaluates | Environment | Advanced | `/soap/ServiceHealth` · `CheckRestarts` (SOAP 1.2 only) |
| 30 | Legacy agent service: faults that leak the error stream | Blind | Advanced | `/soap/CheckScripts` · `ValidateCheck` |

### GraphQL API labs

Category **GraphQL API**: the ops console's GraphQL backend (`/graphql`) and the fleet-agent gateway
(`/graphql/fleet`).

| # | Lab | Technique | Level | Field |
|---|---|---|---|---|
| 31 | Ops console GraphQL: a lookup found by introspection | Basic | Beginner | `Query.dnsLookup` |
| 32 | Ops console GraphQL: an export mutation and its file | Output redirection | Beginner | `Mutation.exportInventory`, `Query.exportedFile` |
| 33 | Ops console GraphQL: a custom scalar trusted in variables | File-based | Intermediate | `Query.archiveInfo(name: ArchiveName!)` |
| 34 | Ops console GraphQL: many port checks in one request | Blind | Intermediate | `Query.portOpen` (aliases), `Mutation.unlockMaintenance` |
| 35 | Ops console GraphQL: a nested input object run later | Second-order | Intermediate | `Mutation.scheduleMaintenance`, `Mutation.runMaintenanceQueue` |
| 36 | Ops console GraphQL: arguments on a nested field | Argument injection | Advanced | `Host.logFiles(namePattern)` |
| 37 | Fleet GraphQL: a hidden field named by suggestions | Environment | Advanced | `/graphql/fleet` · `agentDiagnostics` |
| 38 | Ops console GraphQL: a runbook note in a batched request | Second-order | Advanced | batched `addRunbookNote`, then `renderRunbook` |

### Very Hard and Insane labs

Two levels above Advanced, for learners who have finished the Advanced labs. All of them are API labs.

- **Very Hard** labs combine at least two of: layered defences (a filter plus normalisation plus a limit, or a
  rule set in front of the API the way a WAF sits in front of an application), a weak oracle (one bit or timing
  only, so extraction needs a script), a quirk to identify first (a parser, tool or shell behaviour), and an
  unusual way in (a header, an import file, a retired API version, a value stored by one request and used by
  another).
- **Insane** labs are chains of at least three steps, each needing the result of the one before, using at least
  two command injection techniques. The lab's own API carries the key step, and another API or NexaOps' pages
  carry at least one other. Finding the way in is part of the lab, and the objective is a secret that only the
  last step reveals.
- Hard, not unfair: solvable the same way every time, no guessing, no luck. Their lab pages do not name the
  vulnerable input (the hints lead to it), and every walkthrough ends with a complete solution script
  (`labs/<id>/solve.py`, Python standard library only), which the end-to-end tests run.

| # | Lab | API | Technique | Level | Starts at |
|---|---|---|---|---|---|
| 39 | Automation API: a TLS probe behind normalising edge rules | REST | Basic | Very Hard | `POST /api/v2/network/tls-probe` |
| 40 | Automation API: a retired metrics push that only answers in time | REST | Blind | Very Hard | `POST /api/v2/metrics` |
| 41 | Automation API: restore options past an option denylist | REST | Argument injection | Very Hard | `POST /api/v2/backups/{set}/restores` |
| 42 | Automation API: entry names inside a host import archive | REST | File-based | Very Hard | `POST /api/v2/inventory/imports` |
| 43 | Automation API: a report schedule patched, run and collected | REST | Second-order | Insane | `GET /api/v2/reports/schedules` |
| 44 | Automation API: a login banner that bash expands | REST | Environment | Insane | `GET /api/v2/fleet/hosts/{host}/banner` |
| 45 | Automation API: a zone import behind a legacy ticket | REST | Blind | Insane | `GET /api/v2/dns/zones` |
| 46 | Automation API: a configuration bundle from the retired v1 | REST | Argument injection | Insane | `POST /api/v2/config/bundles` |
| 47 | Legacy agent service: log rotation behind an XML threat filter | SOAP | Output redirection | Very Hard | `/soap/LogRotation` · `RotateLog`, `FetchArchivedLog` |
| 48 | Legacy agent service: an alert rule's WS-Addressing reply address | SOAP | Second-order | Very Hard | `/soap/AlertRules` · `CreateRule`, `TestRule` |
| 49 | Legacy agent service: a schedule comment that dash's echo rewrites | SOAP | Environment | Very Hard | `/soap/AgentSchedules` · `AddScheduledCheck` |
| 50 | Legacy agent service: a reachability check behind prefix-bound rules | SOAP | Basic | Very Hard | `/soap/SnmpReach` · `CheckReach` |
| 51 | Legacy agent service: a firmware image staged under its own name | SOAP | File-based | Insane | `/soap/FirmwareStaging` · `ListImages` |
| 52 | Legacy agent service: a package manifest verified option by option | SOAP | Argument injection | Insane | `/soap/PackageVerify` · `VerifyManifest` |
| 53 | Legacy agent service: an inventory sync that only says in sync | SOAP | Blind | Insane | `/soap/InventorySync` · `SyncInventory` |
| 54 | Legacy agent service: a backup label the catalog rebuild runs | SOAP | Second-order | Insane | `/soap/BackupCatalog` · `ListBackupSets` |
| 55 | Ops console GraphQL: one bit per alias against a rate limit | GraphQL | Blind | Very Hard | `POST /graphql` · `probeSmtp`, `verifyRelayCredential` |
| 56 | Ops console GraphQL: a certificate upload's file name | GraphQL | File-based | Very Hard | `POST /graphql` · `uploadCertificate` (multipart) |
| 57 | Ops console GraphQL: job environment overrides and bash | GraphQL | Environment | Very Hard | `POST /graphql` · `jobs`, `saveJobNotes`, `runJob` |
| 58 | Ops console GraphQL: resolver test options past a denylist | GraphQL | Argument injection | Very Hard | `POST /graphql` · `resolverTest` |
| 59 | Ops console GraphQL: a deprecated facts import | GraphQL | Basic | Insane | `POST /graphql` · `importFacts` |
| 60 | Ops console GraphQL: an administrator's export job | GraphQL | Output redirection | Insane | `POST /graphql` · `exportJobs`, `createExportJob` |
| 61 | Fleet GraphQL: a relay task quoted for the wrong shell | GraphQL | Environment | Insane | `GET /api/v2/fleet/relay` |
| 62 | Ops console GraphQL: a configuration template from the file library | GraphQL | Second-order | Insane | `POST /graphql` · introspection |

Each lab has:
- a manifest (`labs/<id>/lab-manifest.yaml`) with its objective, prerequisites, completion condition, reset
  procedure and CWE;
- a solution walkthrough;
- a vulnerable and a secure implementation side by side;
- a source-to-sink description and a regression test.

Labs are validated by observed behaviour, never by matching payload strings. Evidence includes:
- audit wrappers on `whoami`, `id`, `hostname`, `uname` and `sleep`;
- marker files and files served through NexaOps;
- secrets returned in responses;
- scheduled-job completion state and response timing.

Full catalog: [docs/lab-catalog.md](docs/lab-catalog.md).

## API labs

NexaOps has an API for scripts beside its pages, on the same port (8480, through the gateway). Every call
needs an API key: sign in, then copy it from **Developers** or **My account → API access**, and send it as
`Authorization: Bearer <key>` (or `X-API-Key: <key>`).

| API | Base URL | Reference |
|---|---|---|
| REST (Automation API v2) | `http://localhost:8480/api/v2` | OpenAPI 3: `http://localhost:8480/api/openapi.json` |
| SOAP (monitoring-agent services) | `http://localhost:8480/soap/<Service>` | WSDL: `http://localhost:8480/soap/<Service>?wsdl` (all listed on **Developers**) |
| GraphQL (ops console) | `http://localhost:8480/graphql` | introspection on the endpoint itself; the fleet gateway `/graphql/fleet` has introspection off |

```bash
export NEXAOPS_API_KEY=nxo_live_...     # from Developers
curl -s -H "Authorization: Bearer $NEXAOPS_API_KEY" http://localhost:8480/api/v2/me
```

GraphQL takes the same header, with `POST {"query": …, "variables": …}` (or a JSON array of up to 10 operations,
or a multipart/form-data request for file uploads), or `GET ?query=…&variables=…` for queries.
SOAP calls authenticate in the envelope instead: a WS-Security `UsernameToken` with your NexaOps user name and
the API key as its password.

Each API lab runs its commands in its own worker container, hardened like the others, and is solved, reset and
switched to Secure from the Academy in the same way. Its lab page names the API and its entry point.

## How it is built

```
Browser ─127.0.0.1:8480─► gateway (nginx) ─► web (NexaOps, Flask) ──┐          ┌─► agent-diag, agent-dns, agent-monitor, agent-report,
Browser ─127.0.0.1:8490─► gateway (nginx) ─► academy (Flask) ───────┤  labnet  ├─► agent-media, agent-convert, agent-backup, agent-logproc,
                                             scheduler ─────────────┘ internal ├─► agent-jobs, agent-maint, agent-logsearch (Debian: dash/bash)
                                             fleet (simulated servers)         ├─► agent-edge (Alpine: BusyBox ash)
                                                                               └─► agent-api*, agent-soap*, agent-gql* (one per API lab;
                                                                                   Debian, or Alpine for labs 16, 24, 32, 40, 45, 50, 54, 60, 62)
```

- **One gateway publishes both ports.** nginx serves NexaOps on 8480 and the Academy on 8490, on
  `127.0.0.1` (or the address given to `./nexaops up`). It adds the solve-notification script to NexaOps' HTML
  pages and serves `/__solve/` from the Academy. Nothing else publishes a port.

- **NexaOps never runs OS commands itself.** Every operational feature calls the agent that owns it.
- **Each lab is its own agent container**, with a vulnerable and a secure implementation. The Academy's
  Vulnerable/Secure switch selects which one runs.
- **Agents are locked down:**
  - they run as uid 10001 with no capabilities, `no-new-privileges` and a read-only root;
  - their workspace is a tmpfs, and CPU, memory and process counts are limited;
  - they have no volumes and no Docker socket;
  - they sit only on an internal network whose gateway is isolated, so they cannot reach the internet,
    cloud metadata, outside DNS or the host.
- **Every command is bounded** by a hard timeout, rlimits and an output cap.

More: [architecture](docs/architecture.md) · [security model](docs/security-model.md).

## Solve notification

When a lab is solved you hear about it at once, in the Academy always and inside NexaOps behind an
**On | Off** switch that starts On (the shared `templates/solve-notification.md` behaviour of every lab):

* **Academy:** a toast ("✓ Lab solved: …"), a banner on that lab's page, a "✓ Solved – " tab title while the
  tab is in the background, and a desktop notification once you allow it with **Desktop alerts** (browsers
  allow that only on `http://127.0.0.1`).
* **NexaOps (On by default):** the gateway adds the shared script to every NexaOps HTML page. When On, a solve
  shows the same toast and a "Congratulations, you solved the lab!" banner at the very top of every NexaOps page,
  in every tab. A solve while Off never pops up later.
* **The pill, first launch only, until you pick:** the "✓ Solve messages On | Off" pill (bottom left) shows only
  on NexaOps' first launch in a browser. That means every page of the tab that first opens NexaOps, including
  reloads and other pages in that tab, until you pick On or Off in it. Your pick sets the switch and the pill
  goes; it does not come back on that tab's other pages or reloads. Tabs opened after the first launch show no
  pill. After that, the switch is in the Academy. The script remembers the first launch in NexaOps'
  `localStorage` (`solve-notify:launched`) and marks the tab in its `sessionStorage`
  (`solve-notify:first-launch`, cleared when you pick). Where the browser blocks storage, the pill shows on
  every launch.
* **The switch:** flip it from the Academy (lab page, Progress page), or from the pill in NexaOps while it shows
  (first launch, until you pick). It is kept in
  the Academy's store: it survives `stop`, `up` and every reset, and `./nexaops down` returns it to On.

How a solve is *decided* does not change. The Academy runs its existing completion check (each lab worker's
status) every 3 s on a server-side timer, in exactly one process, as well as when a lab page polls. A solve
therefore reaches `/__solve/events` with no Academy page open. The stream reads the Academy's shared store, so
every worker process's streams hear it. It sends a switch change and solves in the order they happened, so a solve
made just after the switch went On is never filed as one made while Off. A page opened later replays each lab's latest solve of the last
10 minutes, unless the lab has been reset since. All tabs of a browser share one stream per origin through
`notify-worker.js`; the shared files are cached for an hour. `/__solve/` is served on both ports: the Academy serves it itself,
and the gateway proxies NexaOps' `/__solve/` to it. NexaOps' own code and headers are unchanged; it sends no
Content-Security-Policy, and the script and its stylesheet are same-origin files.

## Tests

```bash
./nexaops test
```

This starts a throwaway copy of the range and runs every suite where it can run:
- the launcher tests (20, on the host);
- the agents' regression tests: 501 in the Debian worker image and 95 in the Alpine (BusyBox) image, each
  image running its own labs;
- the NexaOps tests (314) and the Academy tests (44; the shared templates are mounted read-only);
- 122 end-to-end tests (plus a check that the solve-notification switch survives an Academy restart) and
  5 browser tests in a real headless Chromium (the NexaOps pill on the first launch only; a later tab still
  gets the toast and banner; picking On or Off in the pill sets the switch and the pill goes, also after a
  reload, and after On a solve still shows the toast and banner).
  They solve every Linux lab through the real NexaOps routes and API (labs 39–62 by running each lab's
  solution script), replay each payload in secure mode, check roles and the absence of training wording in NexaOps, and verify that injected
  commands cannot leave the lab network.

It ends with one line across all suites, `TOTAL: <n> passed, <n> failed, <n> skipped`, and exits 0 only when
nothing failed and nothing was skipped (a crashed suite counts as a failure). On Linux it currently ends with
`TOTAL: 1103 passed, 0 failed, 0 skipped`.

Tests that belong to another platform are **selected out, not skipped**. Lab 13's
`services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami` is marked `windows`. It needs a Windows
container (real `cmd.exe` on a Windows kernel), which a Linux host cannot run. On Linux it is deselected, is
not counted in the TOTAL, and is named on its own `Not run on this platform: …` line with the reason and the
command below. To run it, on Windows Server 2022 with Docker in Windows-containers mode:

```powershell
# On Windows Server 2022 with Docker in Windows-containers mode, from the app folder:
docker build -f services/agent/Dockerfile.windows -t nexaops-osci-lab/agent-windows:1.0 .
docker run --rm --isolation=hyperv nexaops-osci-lab/agent-windows:1.0 `
  python -m pytest -q -rs -p no:cacheprovider C:\nexaops\tests\test_lab_windows.py
```

It should report `9 passed`: the module contract, the vulnerable build's filter, the secure build refusing six
cmd.exe separator payloads, and `127.0.0.1 & whoami` running through `cmd.exe` and solving the lab. On Linux the
first eight run in the Debian worker image and the last is the one deselected. It has not been run on a Windows
host in this build; see [deploy/windows](deploy/windows/README.md).

`python3 main.py --self-test out.json` runs a shorter end-to-end check, and
`python3 main.py --screenshot out.png` saves a picture of the Academy's Labs page.

## Documentation

| Document | Content |
|---|---|
| [installation](docs/installation.md) | requirements, commands, configuration, VPN notes |
| [architecture](docs/architecture.md) | components, agent contract, data flows, validation |
| [lab catalog](docs/lab-catalog.md) | all labs with objectives and completion conditions |
| [command injection fundamentals](docs/command-injection-fundamentals.md) | how shells parse input; separators, substitution, blind, second-order, argument injection |
| [Linux shell behaviour](docs/linux-shell-behavior.md) | dash vs bash vs BusyBox ash, `/bin/sh` per distribution |
| [Windows command injection](docs/windows-command-injection.md) | cmd.exe parsing, PowerShell, CreateProcess, running lab 13 |
| [remediation](docs/remediation.md) | argument vectors, allowlists, native libraries, least privilege |
| [security model](docs/security-model.md) | isolation controls, what was verified, known limits |
| [troubleshooting](docs/troubleshooting.md) | ports, Docker version, subnets, offline workers |

## Known limits

- **Lab 13 (Windows)** needs a Windows container host. On Linux it is shown as unavailable, and it has not
  been run on Windows in this build. See [deploy/windows](deploy/windows/README.md).
- A learner who has already gained command execution in an agent can read that agent's internal tokens and
  forge evidence or reset other labs. This affects only training integrity, not the host. See the security
  model.

Use this range only for authorised training on systems you own.

## License

[MIT](LICENSE) © 2026 Armour Infosec.

The Armour Infosec name and logo are trademarks of Armour Infosec and are not licensed under the MIT
licence. The fictional companies, people and data in this lab are invented for training.
