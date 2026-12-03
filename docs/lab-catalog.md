# Lab catalog

> Generated from `labs/*/lab-manifest.yaml` by `services/academy/tools/generate_lab_catalog.py`.
> Do not edit by hand. Full walkthroughs live in `labs/<lab-id>/walkthrough.md` and in the Academy.

The range contains **62 labs**. Each runs in its own worker container. Accounts: operator
`marcus.chen`, administrator `dana.whitfield`, password from `LAB_ACCOUNT_PASSWORD` (default `NexaOps!2026`).

| # | Lab | Category | Level | Route · parameter | Shell · OS | CWE | Completion |
|---|---|---|---|---|---|---|---|
| 1 | [Network diagnostics: command separators](#basic-diagnostics-separators) | Basic command injection | Beginner | `/monitoring/diagnostics` · target | /bin/sh → dash 0.5.12 · linux | CWE-78 | Designated command executed (audit wrapper) |
| 2 | [DNS lookup: command substitution past a denylist](#basic-dns-substitution) | Basic command injection | Beginner | `/monitoring/dns` · hostname | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-77 | Lab-specific value returned |
| 3 | [Host monitoring: blind injection with time delays](#blind-host-monitoring-timing) | Blind command injection | Intermediate | `/monitoring/hosts` · address | /bin/sh → dash 0.5.12 · linux | CWE-78 | Observable time delay |
| 4 | [Report generation: exfiltration through output redirection](#redirect-report-archive) | Output redirection | Intermediate | `/reports/generate` · title | /bin/sh → dash 0.5.12 · linux | CWE-78 | Exfiltrated file served |
| 5 | [Image processing: injection through an uploaded file name](#file-image-filename) | File-based injection | Intermediate | `/files/process` · uploaded file name (multipart `filename` of the image) | /bin/sh → dash 0.5.12 · linux | CWE-78 | Marker file created |
| 6 | [File conversion: argument injection without a shell](#argument-file-conversion) | Argument injection | Intermediate | `/files/convert` · save_as | none — execve() with str.split() arguments; zip -TT itself uses system() → /bin/sh (dash) · linux | CWE-78, CWE-88 | Designated command executed (audit wrapper) |
| 7 | [Backup management: file names that become tar options](#argument-backup-filenames) | Argument injection | Advanced | `/backups` · names of the files in the backed-up folder (uploaded through Files) | none — execve() argument vector; tar --checkpoint-action=exec runs its command via /bin/sh · linux | CWE-78, CWE-88 | Designated command executed (audit wrapper) |
| 8 | [Log digest rules: second-order command injection](#second-order-log-digest) | Second-order injection | Advanced | `/logs/digests` · pattern | /bin/sh → dash 0.5.12 · linux | CWE-78 | Designated command executed (audit wrapper) |
| 9 | [Scheduled port audit: asynchronous, conditional blind injection](#blind-scheduled-port-audit) | Blind command injection | Advanced | `/admin/jobs` · targets | /bin/sh → dash 0.5.12 · linux | CWE-78 | Scheduled job completion state |
| 10 | [Maintenance tasks: Bash brace expansion beats a character filter](#env-bash-maintenance) | Environment-specific behaviour | Advanced | `/admin/maintenance` · service | /bin/bash (GNU bash 5.2) via bash -c · linux | CWE-78, CWE-77 | Designated command executed (audit wrapper) |
| 11 | [Edge gateway probe: POSIX sh newlines and IFS on BusyBox](#env-posix-edge-probe) | Environment-specific behaviour | Advanced | `/monitoring/diagnostics` · target | /bin/sh → BusyBox 1.37 ash · linux | CWE-78, CWE-77 | Designated command executed (audit wrapper) |
| 12 | [Log search: Linux shell quoting tricks and leaked environment](#env-linux-log-search) | Environment-specific behaviour | Intermediate | `/logs` · keyword | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-77, CWE-526 | Lab-specific value returned |
| 13 | [Windows site probe: cmd.exe separators a Linux filter misses](#env-windows-probe) | Environment-specific behaviour | Advanced | `/monitoring/diagnostics` · target | cmd.exe /c (Windows command interpreter) · windows | CWE-78, CWE-77 | Lab-specific value returned |
| 14 | [Automation API: a ping target in the URL path](#rest-ping-path-target) | REST API · Basic command injection | Beginner | `/api/v2/diagnostics/ping/{target}` · target (path) | /bin/sh → dash 0.5.12 · linux | CWE-78 | Designated command executed (audit wrapper) |
| 15 | [Automation API: report export from a nested JSON body](#rest-report-nested-json) | REST API · Output redirection | Beginner | `/api/v2/reports` · output.title (JSON body) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-73 | Exfiltrated file served |
| 16 | [Automation API: a raw upload named in the path](#rest-upload-path-filename) | REST API · File-based injection | Beginner | `/api/v2/files/{name}` · name (path) | /bin/sh → BusyBox 1.37 ash · linux | CWE-78, CWE-73 | Designated command executed (audit wrapper) |
| 17 | [Automation API: traceroute through a legacy content type](#rest-traceroute-content-type) | REST API · Basic command injection | Intermediate | `/api/v2/diagnostics/traceroute` · target (form field or XML element) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-1287 | Designated command executed (audit wrapper) |
| 18 | [Automation API: the retired v1 log export](#rest-v1-log-export-find) | REST API · Argument injection | Intermediate | `/api/v1/logs/export` · filter (query, v1 only) | none — execve() with str.split() arguments (GNU findutils 4.10); find -exec execs the program directly · linux | CWE-78, CWE-88, CWE-1059 | Designated command executed (audit wrapper) |
| 19 | [Automation API: a forged pagination cursor](#rest-log-cursor-file) | REST API · File-based injection | Intermediate | `/api/v2/logs/{source}/entries` · cursor (query) → its JSON field file | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-472, CWE-209 | Lab-specific value returned |
| 20 | [Automation API: field selection in a bash export](#rest-host-export-fields-bash) | REST API · Environment-specific behaviour | Advanced | `/api/v2/hosts/export` · fields (query) | /bin/bash (GNU bash 5.2) via bash -c · linux | CWE-78, CWE-184, CWE-209 | Lab-specific value returned |
| 21 | [Automation API: a synthetic check saved through a method override](#rest-check-method-override) | REST API · Second-order injection | Advanced | `/api/v2/checks/{id} (stored) → /api/v2/checks/{id}/run (executed)` · host (JSON body) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-20, CWE-650 | Designated command executed (audit wrapper) |
| 22 | [Automation API: a lookup queued through the batch endpoint](#rest-batch-dns-blind) | REST API · Blind command injection | Advanced | `/api/v2/batch (sub-request POST /v2/dns/lookups)` · requests[].body.name (JSON body) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-20 | Observable time delay |
| 23 | [Legacy agent service: reading the WSDL to ping a host](#soap-agent-ping-wsdl) | SOAP API · Basic command injection | Beginner | `/soap/AgentDiagnostics (PingHost)` · hostName (PingHost body element) | /bin/sh → dash 0.5.12 · linux | CWE-78 | Designated command executed (audit wrapper) |
| 24 | [Legacy agent service: an export behind its SOAPAction](#soap-history-export-soapaction) | SOAP API · Output redirection | Beginner | `/soap/CheckHistory (SOAPAction ExportHistory, then GetExport)` · fileName (ExportHistory body element) | /bin/sh → BusyBox 1.37 ash · linux | CWE-78, CWE-73 | Exfiltrated file served |
| 25 | [Legacy agent service: a base64 configuration upload](#soap-config-upload-base64) | SOAP API · File-based injection | Beginner | `/soap/AgentConfig (UploadConfig)` · fileName (UploadConfig body element) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-73 | Designated command executed (audit wrapper) |
| 26 | [Legacy agent service: a WS-Security timestamp checked by the shell](#soap-wssecurity-created-timing) | SOAP API · Blind command injection | Intermediate | `/soap/AgentStatus (GetAgentStatus, ListAgents)` · wsu:Created (WS-Security UsernameToken, SOAP header) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-20 | Observable time delay |
| 27 | [Legacy agent service: a maintenance note past the XML filter](#soap-maintenance-note-charref) | SOAP API · Second-order injection | Intermediate | `/soap/MaintenanceWindows (ScheduleWindow stores, RunWindow executes)` · note (ScheduleWindow body element) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-116, CWE-180 | Designated command executed (audit wrapper) |
| 28 | [Legacy agent service: an array of extract options](#soap-bundle-options-array) | SOAP API · Argument injection | Intermediate | `/soap/AgentBundles (RestoreBundle)` · options (ArrayOfString, one item per option) | none — execve() argument vector; tar --to-command runs its command via /bin/sh (dash) · linux | CWE-78, CWE-88 | Designated command executed (audit wrapper) |
| 29 | [Legacy agent service: a SOAP 1.2 threshold that bash evaluates](#soap-health-threshold-bash) | SOAP API · Environment-specific behaviour | Advanced | `/soap/ServiceHealth (CheckRestarts, SOAP 1.2)` · maxRestarts (SOAP body) | no command line: execve() of bash scripts/restart-check.sh SERVICE MAX; the script compares with [[ $count -gt $max ]] (GNU bash 5.2) · linux | CWE-78, CWE-95, CWE-1287 | Designated command executed (audit wrapper) |
| 30 | [Legacy agent service: faults that leak the error stream](#soap-check-script-fault-oracle) | SOAP API · Blind command injection | Advanced | `/soap/CheckScripts (ValidateCheck)` · arguments (SOAP body) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-209 | Lab-specific value returned |
| 31 | [Ops console GraphQL: a lookup found by introspection](#graphql-dns-introspection) | GraphQL API · Basic command injection | Beginner | `/graphql (Query.dnsLookup)` · name (dnsLookup argument) | /bin/sh → dash 0.5.12 · linux | CWE-78 | Designated command executed (audit wrapper) |
| 32 | [Ops console GraphQL: an export mutation and its file](#graphql-inventory-export-mutation) | GraphQL API · Output redirection | Beginner | `/graphql (Mutation.exportInventory, Query.exportedFile)` · fileName (exportInventory argument) | /bin/sh → BusyBox 1.37 ash · linux | CWE-78, CWE-73 | Exfiltrated file served |
| 33 | [Ops console GraphQL: a custom scalar trusted in variables](#graphql-archive-scalar-variables) | GraphQL API · File-based injection | Intermediate | `/graphql (Query.archiveInfo)` · name (archiveInfo argument, ArchiveName scalar, sent as a variable) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-20 | Designated command executed (audit wrapper) |
| 34 | [Ops console GraphQL: many port checks in one request](#graphql-port-check-aliases) | GraphQL API · Blind command injection | Intermediate | `/graphql (Query.portOpen, Mutation.unlockMaintenance)` · host (portOpen argument) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-799 | Lab-specific value returned |
| 35 | [Ops console GraphQL: a nested input object run later](#graphql-maintenance-input-object) | GraphQL API · Second-order injection | Intermediate | `/graphql (Mutation.scheduleMaintenance stores, Mutation.runMaintenanceQueue executes)` · input.notify.message (scheduleMaintenance input object) | /bin/bash (GNU bash 5.2) via bash -c · linux | CWE-78, CWE-20 | Designated command executed (audit wrapper) |
| 36 | [Ops console GraphQL: arguments on a nested field](#graphql-host-logfiles-nested-args) | GraphQL API · Argument injection | Advanced | `/graphql (Query.host → Host.logFiles)` · namePattern (argument of the nested Host.logFiles field) | none — execve() with str.split() arguments (GNU findutils 4.10); find -exec execs the program directly · linux | CWE-78, CWE-88 | Designated command executed (audit wrapper) |
| 37 | [Fleet GraphQL: a hidden field named by suggestions](#graphql-fleet-suggestions-procfs) | GraphQL API · Environment-specific behaviour | Advanced | `/graphql/fleet (Query.agentDiagnostics)` · probe (argument of agentDiagnostics) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-526, CWE-209 | Lab-specific value returned |
| 38 | [Ops console GraphQL: a runbook note in a batched request](#graphql-runbook-batch-second-order) | GraphQL API · Second-order injection | Advanced | `/graphql (Mutation.addRunbookNote stores, Mutation.renderRunbook executes)` · note (argument of addRunbookNote) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-179 | Designated command executed (audit wrapper) |
| 39 | [Automation API: a TLS probe behind normalising edge rules](#rest-tls-probe-unicode-rules) | REST API · Basic command injection | Very Hard | `/api/v2/network/tls-probe` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 (nc -vz -w 2 HOST PORT) · linux | CWE-78, CWE-180, CWE-176, CWE-184 | Designated command executed (audit wrapper) |
| 40 | [Automation API: a retired metrics push that only answers in time](#rest-metrics-v1-timing-token) | REST API · Blind command injection | Very Hard | `/api/v2/metrics` · found during the lab (walkthrough) | /bin/sh → BusyBox 1.37 ash (echo "LINE" >> spool/metrics.prom) · linux | CWE-78, CWE-20, CWE-208, CWE-1059 | Lab-specific value returned |
| 41 | [Automation API: restore options past an option denylist](#rest-restore-options-abbrev) | REST API · Argument injection | Very Hard | `/api/v2/backups/{set}/restores` · found during the lab (walkthrough) | none — execve() argument vector (tar -xzf ARCHIVE -C DIR OPTIONS…); tar --to-command runs its command via /bin/sh (dash) · linux | CWE-78, CWE-88, CWE-184 | Designated command executed (audit wrapper) |
| 42 | [Automation API: entry names inside a host import archive](#rest-host-import-zip-entries) | REST API · File-based injection | Very Hard | `/api/v2/inventory/imports` · found during the lab (walkthrough) | bash -c (GNU bash 5.2): file -b --mime-type 'imports/<id>/<entry>' · linux | CWE-78, CWE-73, CWE-184 | Designated command executed (audit wrapper) |
| 43 | [Automation API: a report schedule patched, run and collected](#rest-report-schedule-patch-chain) | REST API · Second-order injection | Insane | `/api/v2/reports/schedules` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-77, CWE-20, CWE-912 | Lab-specific value returned |
| 44 | [Automation API: a login banner that bash expands](#rest-login-banner-prompt-chain) | REST API · Environment-specific behaviour | Insane | `/api/v2/fleet/hosts/{host}/banner` · found during the lab (walkthrough) | no command line: execve() of bash scripts/render-banner.sh SITE HOST FQDN; the script prints ${template@P} (GNU bash 5.2 prompt expansion) · linux | CWE-78, CWE-95, CWE-184, CWE-180 | Lab-specific value returned |
| 45 | [Automation API: a zone import behind a legacy ticket](#rest-zone-import-ticket-chain) | REST API · Blind command injection | Insane | `/api/v2/dns/zones` · found during the lab (walkthrough) | /bin/sh → BusyBox 1.37 ash: sh scripts/zonecheck.sh <zone> "imports/<file name>" · linux | CWE-78, CWE-73, CWE-203 | Lab-specific value returned |
| 46 | [Automation API: a configuration bundle from the retired v1](#rest-config-bundle-v1-chain) | REST API · Argument injection | Insane | `/api/v2/config/bundles` · found during the lab (walkthrough) | none — execve() argument vector (tar -czf bundles/CB-….tar.gz -C etc PATHS…) · linux | CWE-78, CWE-88, CWE-200 | Lab-specific value returned |
| 47 | [Legacy agent service: log rotation behind an XML threat filter](#soap-log-rotation-xml-encoding) | SOAP API · Output redirection | Very Hard | `/soap/LogRotation (RotateLog copies a log into the archive, FetchArchivedLog serves the archive)` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-116, CWE-180, CWE-184 | Exfiltrated file served |
| 48 | [Legacy agent service: an alert rule's WS-Addressing reply address](#soap-alert-rule-replyto) | SOAP API · Second-order injection | Very Hard | `/soap/AlertRules (CreateRule, TestRule)` · found during the lab (walkthrough) | bash -c (GNU bash 5.2): printf '%s\n' "Rule …: test notification" \| sh bin/nxo-notify ADDRESS · linux | CWE-78, CWE-184, CWE-20 | Designated command executed (audit wrapper) |
| 49 | [Legacy agent service: a schedule comment that dash's echo rewrites](#soap-schedule-comment-dash-echo) | SOAP API · Environment-specific behaviour | Very Hard | `/soap/AgentSchedules (AddScheduledCheck writes the file, PreviewSchedule shows it, RunScheduledCheck runs it)` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 (its echo builtin decodes backslash escapes) · linux | CWE-78, CWE-116, CWE-150 | Designated command executed (audit wrapper) |
| 50 | [Legacy agent service: a reachability check behind prefix-bound rules](#soap-snmp-reach-prefix-rules) | SOAP API · Basic command injection | Very Hard | `/soap/SnmpReach (CheckReach)` · found during the lab (walkthrough) | /bin/sh → BusyBox 1.37 ash (ping -c 1 -W 1 HOST) · linux | CWE-78, CWE-184, CWE-436, CWE-697 | Designated command executed (audit wrapper) |
| 51 | [Legacy agent service: a firmware image staged under its own name](#soap-firmware-stage-filename-chain) | SOAP API · File-based injection | Insane | `/soap/FirmwareStaging (ListImages, GetFirmwareChecksum)` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 (sha256sum IMAGE \| sed "s\|IMAGE\|NAME\|" > "staging/NAME.sha256") · linux | CWE-78, CWE-73, CWE-200 | Lab-specific value returned |
| 52 | [Legacy agent service: a package manifest verified option by option](#soap-package-manifest-file-chain) | SOAP API · Argument injection | Insane | `/soap/PackageVerify (VerifyManifest)` · found during the lab (walkthrough) | none — execve() argument vector (file -b --mime-type LINE…) · linux | CWE-78, CWE-88, CWE-209 | Lab-specific value returned |
| 53 | [Legacy agent service: an inventory sync that only says in sync](#soap-inventory-sync-grep-chain) | SOAP API · Blind command injection | Insane | `/soap/InventorySync (SyncInventory)` · found during the lab (walkthrough) | none — execve() argument vector (grep -c FILTER… inventory/HOST.csv) · linux | CWE-78, CWE-88, CWE-203 | Lab-specific value returned |
| 54 | [Legacy agent service: a backup label the catalog rebuild runs](#soap-backup-catalog-label-chain) | SOAP API · Second-order injection | Insane | `/soap/BackupCatalog (ListBackupSets, AnnotateBackupSet, GetCatalog)` · found during the lab (walkthrough) | /bin/sh → BusyBox 1.37 ash (echo "SET-ID  LABEL" >> catalog.txt, once per backup set) · linux | CWE-78, CWE-184, CWE-209, CWE-116 | Lab-specific value returned |
| 55 | [Ops console GraphQL: one bit per alias against a rate limit](#graphql-smtp-probe-alias-oracle) | GraphQL API · Blind command injection | Very Hard | `/graphql (Query.probeSmtp, Query.mailRelay, Mutation.verifyRelayCredential)` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 (nc -z -w 1 HOST 25 >/dev/null 2>&1) · linux | CWE-78, CWE-20, CWE-799, CWE-203 | Lab-specific value returned |
| 56 | [Ops console GraphQL: a certificate upload's file name](#graphql-cert-upload-multipart-name) | GraphQL API · File-based injection | Very Hard | `/graphql (Mutation.uploadCertificate, multipart/form-data)` · found during the lab (walkthrough) | bash -c (GNU bash 5.2): file -b 'certs/<uploaded file name>' · linux | CWE-78, CWE-73, CWE-184 | Designated command executed (audit wrapper) |
| 57 | [Ops console GraphQL: job environment overrides and bash](#graphql-job-env-bash-env) | GraphQL API · Environment-specific behaviour | Very Hard | `/graphql (Query.jobs, Mutation.saveJobNotes, Mutation.runJob)` · found during the lab (walkthrough) | bash 5.2 — bash bin/nxo-job JOB from an argument vector, with the overrides in its environment · linux | CWE-78, CWE-15, CWE-184, CWE-454 | Designated command executed (audit wrapper) |
| 58 | [Ops console GraphQL: resolver test options past a denylist](#graphql-resolver-test-dig-options) | GraphQL API · Argument injection | Very Hard | `/graphql (Query.resolverTest)` · found during the lab (walkthrough) | none — execve() argument vector (dig +time=1 +tries=1 SETTINGS… @SERVER NAME) · linux | CWE-78, CWE-88, CWE-184 | Lab-specific value returned |
| 59 | [Ops console GraphQL: a deprecated facts import](#graphql-deprecated-facts-chain) | GraphQL API · Basic command injection | Insane | `/graphql (mutation importFacts)` · found during the lab (walkthrough) | /bin/sh → dash 0.5.12 · linux | CWE-78, CWE-77, CWE-20, CWE-477 | Lab-specific value returned |
| 60 | [Ops console GraphQL: an administrator's export job](#graphql-admin-export-redirect-chain) | GraphQL API · Output redirection | Insane | `/graphql (Query.exportJobs, Mutation.createExportJob)` · found during the lab (walkthrough) | /bin/sh → BusyBox 1.37 ash (sh scripts/nxo-export.sh FORMAT > exports/FILE) · linux | CWE-78, CWE-73, CWE-184 | Lab-specific value returned |
| 61 | [Fleet GraphQL: a relay task quoted for the wrong shell](#graphql-fleet-relay-quoting-chain) | GraphQL API · Environment-specific behaviour | Insane | `/api/v2/fleet/relay` · found during the lab (walkthrough) | bash 5.2 (printf %b and %q when a task is queued) → /bin/sh = dash 0.5.12 (when the queue is flushed) · linux | CWE-78, CWE-77, CWE-116, CWE-436 | Lab-specific value returned |
| 62 | [Ops console GraphQL: a configuration template from the file library](#graphql-config-template-upload-chain) | GraphQL API · Second-order injection | Insane | `/graphql (introspection, the schema's Query type)` · found during the lab (walkthrough) | /bin/sh → BusyBox 1.37 ash (sed -e "s/{{host}}/HOST/g" … "templates/NAME") · linux | CWE-78, CWE-73, CWE-116 | Lab-specific value returned |

## Coverage

- **Basic command injection** (Visible output, separators, chaining and substitution) — labs 1, 2; through an API: labs 14, 17, 23, 31, 39, 50, 59
- **Blind command injection** (Execution without output: timing, boolean and asynchronous signals) — labs 3, 9; through an API: labs 22, 26, 30, 34, 40, 45, 53, 55
- **Output redirection** (Redirecting command output into files the application serves) — labs 4; through an API: labs 15, 24, 32, 47, 60
- **File-based injection** (File names and processing options reaching a shell) — labs 5; through an API: labs 16, 19, 25, 33, 42, 51, 56
- **Argument injection** (No shell involved: attacker-controlled options and argument boundaries) — labs 6, 7; through an API: labs 18, 28, 36, 41, 46, 52, 58
- **Second-order injection** (Input stored safely today, executed by a later operation) — labs 8; through an API: labs 21, 27, 35, 38, 43, 48, 54, 62
- **Environment-specific behaviour** (Bash, POSIX sh, Linux and Windows interpreters) — labs 10, 11, 12, 13; through an API: labs 20, 29, 37, 44, 49, 57, 61
- **REST API** (The NexaOps Automation API: paths, bodies, versions, cursors, batches) — labs 14, 15, 16, 17, 18, 19, 20, 21, 22, 39, 40, 41, 42, 43, 44, 45, 46
- **SOAP API** (The legacy monitoring-agent integration: WSDL, SOAPAction, WS-Security, faults) — labs 23, 24, 25, 26, 27, 28, 29, 30, 47, 48, 49, 50, 51, 52, 53, 54
- **GraphQL API** (The ops console and fleet GraphQL: introspection, suggestions, variables, aliases, batches, uploads) — labs 31, 32, 33, 34, 35, 36, 37, 38, 55, 56, 57, 58, 59, 60, 61, 62

<a id="basic-diagnostics-separators"></a>
## 1. Network diagnostics: command separators

`basic-diagnostics-separators` · Basic command injection · **Beginner** · CWE-78

NexaOps lets operators ping or trace any host from the core datacenter probe and shows the raw tool output. The probe builds the ping command as a single string and hands it to /bin/sh, so shell separators in the target field start additional commands whose output is printed alongside ping's.

**Objective:** Make the diagnostics probe execute `whoami`.

| | |
|---|---|
| Feature | Network diagnostics (`POST /monitoring/diagnostics`) |
| Vulnerable parameter | target |
| Account | `marcus.chen` (operator) |
| Worker | `agent-diag` (diag-probe-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `diag-probe-01` records `whoami` running inside a `diagnostics.run` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/diagnostics_core.py::secure_run` |
| Regression test | `services/agent/tests/test_diagnostics_core.py` |
| Availability | linux-docker |

**Learning objectives**

- Recognise a feature that is likely to wrap an operating system utility (ping, traceroute).
- Use the POSIX command separators `;`, `&&`, `||`, `|` and newline to run a second command.
- Read injected command output mixed into legitimate tool output.
- Explain why building a command string and running it through `/bin/sh -c` is the root cause.

**Prerequisites**

- Basic familiarity with a Linux shell (running a command, reading its output).
- A browser; an intercepting proxy is optional for this lab.

**Source to sink**

1. Browser submits `target`, `tool` and `count` from Monitoring → Diagnostics (`POST /monitoring/diagnostics`).
2. NexaOps forwards the values unchanged to `diag-probe-01` as a `diagnostics.run` operation.
3. `vulnerable_run()` formats `ping -c {count} -W 2 {target}` into one command string.
4. `ctx.shell()` executes the string with `/bin/sh -c`; dash treats `;`, `&&`, `|` and newlines in `target` as command boundaries.

**Root cause.** Untrusted data is concatenated into a command line that is interpreted by a shell. The shell cannot tell which characters came from the developer and which from the user, so metacharacters in the hostname change the structure of the command.

**Remediation**

- Do not invoke a shell: execute the program directly with an argument list (`shell=False`).
- Validate the target against a strict allowlist (IP address or hostname grammar) before use.
- Insert `--` before positional arguments so a value starting with `-` cannot become an option.
- Keep a hard timeout and run the probe with least privilege, as the secure implementation does.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Restore NexaOps diagnostics history to its seeded state.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: `diagnostics_history`

Walkthrough: [`labs/basic-diagnostics-separators/walkthrough.md`](../labs/basic-diagnostics-separators/walkthrough.md)

<a id="basic-dns-substitution"></a>
## 2. DNS lookup: command substitution past a denylist

`basic-dns-substitution` · Basic command injection · **Beginner** · CWE-78, CWE-77

The DNS lookup tool wraps `nslookup`. After an earlier incident the developers started rejecting `;`, `&`, `|` and line breaks and put the hostname in double quotes. Double quotes do not stop the shell from performing command substitution, and nslookup echoes the "name" it failed to resolve.

**Objective:** Disclose the resolver key stored in the DNS worker's configuration directory.

| | |
|---|---|
| Feature | DNS lookup (`POST /monitoring/dns`) |
| Vulnerable parameter | hostname |
| Account | `marcus.chen` (operator) |
| Worker | `agent-dns` (dns-resolver-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A `dns.lookup` response returned to NexaOps contains the current resolver key (a random `nxo-…` token rotated on every reset). |
| Secure implementation | `services/agent/nexaops_agent/labs/dns_lookup.py::secure_lookup` |
| Regression test | `services/agent/tests/test_dns_lookup.py` |
| Availability | linux-docker |

**Learning objectives**

- Identify the quoting context the input lands in (inside double quotes).
- Use `$(…)` and backtick command substitution, which separators-only denylists miss.
- Exfiltrate data through an error message the application already displays.
- Explain why denylists of metacharacters are not a defence.

**Prerequisites**

- Lab 1 (command separators) or equivalent shell basics.

**Source to sink**

1. Browser submits `hostname` and `record_type` from Monitoring → DNS lookup (`POST /monitoring/dns`).
2. NexaOps forwards them to `dns-resolver-01` as `dns.lookup`.
3. `vulnerable_lookup()` rejects `;`, `&`, `|`, CR and LF, then builds `nslookup -type={rtype} "{hostname}"`.
4. `ctx.shell()` runs it with `/bin/sh -c`; inside double quotes dash still expands `$(…)` and backticks before nslookup starts.

**Root cause.** The developers tried to neutralise the input by removing some metacharacters and quoting it. Double quotes only suppress word splitting and globbing; parameter expansion and command substitution still happen, so the denylist leaves a working injection vector.

**Remediation**

- Never pass user input through a shell; use an argument vector.
- Validate hostnames positively (allowlist grammar), not by removing known-bad characters.
- Prefer a native resolver library over spawning `nslookup`.
- Do not reflect raw tool errors to users; they become an output channel.

**Reset procedure**

- Wipe and re-seed the worker workspace; a new resolver key is generated.
- Restore NexaOps diagnostics history to its seeded state.
- NexaOps datasets restored: `diagnostics_history`

Walkthrough: [`labs/basic-dns-substitution/walkthrough.md`](../labs/basic-dns-substitution/walkthrough.md)

<a id="blind-host-monitoring-timing"></a>
## 3. Host monitoring: blind injection with time delays

`blind-host-monitoring-timing` · Blind command injection · **Intermediate** · CWE-78

The availability board can run an ad-hoc TCP check against any address and port. The monitoring agent discards the checker's output and only reports Reachable/Unreachable and a response time, so injected commands run without any visible output. Their timing and exit status still leak.

**Objective:** Prove blind execution by making the availability check take at least 4 seconds with `sleep`.

| | |
|---|---|
| Feature | Host availability monitoring (`POST /monitoring/hosts`) |
| Vulnerable parameter | address |
| Account | `marcus.chen` (operator) |
| Worker | `agent-monitor` (monitor-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper records `sleep` with a duration of at least 4 seconds during an `availability.check`, and that check's response took at least 4 seconds (the delay was observable). |
| Secure implementation | `services/agent/nexaops_agent/labs/host_monitoring.py::secure_check` |
| Regression test | `services/agent/tests/test_host_monitoring.py` |
| Availability | linux-docker |

**Learning objectives**

- Detect command execution when no output is returned.
- Use a bounded time delay (`sleep`) as an execution oracle and compare against a baseline.
- Use the exit status (Reachable vs Unreachable) as a boolean oracle with `&&` / `||`.
- Understand why output suppression does not mitigate injection.

**Prerequisites**

- Lab 1 (command separators).
- Ability to compare response times (the UI shows them; a proxy helps).

**Source to sink**

1. Browser submits `address` and `port` from the Ad-hoc connectivity check form on Monitoring → Hosts (`POST /monitoring/hosts/check`).
2. NexaOps forwards them to `monitor-agent-01` as `availability.check`.
3. `vulnerable_check()` builds `nc -z -w 3 {address} {port} >/dev/null 2>&1`; only the exit code and elapsed time are kept.
4. `ctx.shell()` executes the string with `/bin/sh -c`; anything after a separator in `address` runs too, silently.

**Root cause.** The check is implemented by concatenating the address into a shell command. Discarding output hides the symptom but not the vulnerability: the shell still parses the input and any injected command runs with the agent's privileges.

**Remediation**

- Use a native TCP connect (`socket.create_connection`) instead of an external program.
- Validate the address and port before use; reject anything that is not an IP or hostname.
- If an external tool is unavoidable, pass an argument vector, never a shell string.

**Reset procedure**

- Wipe and re-seed the worker workspace; the audit log is cleared.
- Restore NexaOps check history to its seeded state.
- NexaOps datasets restored: `diagnostics_history`

Walkthrough: [`labs/blind-host-monitoring-timing/walkthrough.md`](../labs/blind-host-monitoring-timing/walkthrough.md)

<a id="redirect-report-archive"></a>
## 4. Report generation: exfiltration through output redirection

`redirect-report-archive` · Output redirection · **Intermediate** · CWE-78

Operational reports are produced by a command-line report engine whose output is redirected into the report archive. The generation page only says "Report generated"; the archive, however, serves any file in that directory for download. Injecting a command and redirecting its output into the archive turns a blind injection into a readable one.

**Objective:** Run `id` on the report engine and read its output by downloading it from the NexaOps report archive.

| | |
|---|---|
| Feature | Report generation (`POST /reports/generate`) |
| Vulnerable parameter | title |
| Account | `marcus.chen` (operator) |
| Worker | `agent-report` (report-engine-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | `reports.download` serves (to NexaOps, for a user download) a file from the report archive whose content contains output of `id` (matches `uid=<number>(`). |
| Secure implementation | `services/agent/nexaops_agent/labs/report_archive.py::secure_generate` |
| Regression test | `services/agent/tests/test_report_archive.py` |
| Availability | linux-docker |

**Learning objectives**

- Break out of a single-quoted shell argument.
- Use `>` and `>>` redirection to create or overwrite files in a directory the application serves.
- Understand that the redirection on the original command binds only to the last command in a list.
- Turn a blind injection into data retrieval through an application-generated file.

**Prerequisites**

- Lab 1 (separators) and Lab 3 (blind detection).
- Understanding of shell quoting (single quotes).

**Source to sink**

1. Browser submits `title`, `report_type` and the period from Reports → Generate (`POST /reports/generate`).
2. NexaOps forwards them to `report-engine-01` as `reports.generate`.
3. `vulnerable_generate()` rejects `$` and backticks, then builds `cd /srv/agent/reports && nxo-report … --title '{title}' --author '…' > RPT-….txt`.
4. `ctx.shell()` executes it with `/bin/sh -c`; a `'` in the title closes the quote and the rest of the title becomes shell syntax.
5. Reports → Archive downloads files by name through `reports.download`, which serves anything in the archive directory.

**Root cause.** The title is placed inside single quotes in a shell command; a single quote in the input ends the quoted string. Removing `$` and backticks blocks command substitution but not separators or redirection, and the archive directory doubles as a download location.

**Remediation**

- Generate reports in-process, or call the engine with an argument vector.
- Choose output file names on the server and write them atomically (`mkstemp` + `os.replace`).
- Serve downloads only for report records the application created, not arbitrary directory entries.
- Keep generated files in a directory the worker cannot be tricked into writing elsewhere.

**Reset procedure**

- Wipe the report archive and data directory and re-seed six historical reports.
- Restore NexaOps report records to their seeded state.
- NexaOps datasets restored: `reports`

Walkthrough: [`labs/redirect-report-archive/walkthrough.md`](../labs/redirect-report-archive/walkthrough.md)

<a id="file-image-filename"></a>
## 5. Image processing: injection through an uploaded file name

`file-image-filename` · File-based injection · **Intermediate** · CWE-78

Images in the document library can be resized, converted to grayscale or turned into thumbnails. The media worker keeps the original upload name and places it, in double quotes, on an ImageMagick command line run by the shell. A file name is user input too.

**Objective:** Create a file named `nexaops-proof` in the media worker's working directory (`/srv/agent/media`).

| | |
|---|---|
| Feature | Image processing (`POST /files/process`) |
| Vulnerable parameter | uploaded file name (multipart `filename` of the image) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-media` (media-worker-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with ImageMagick 7, dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The file `/srv/agent/media/nexaops-proof` exists on `media-worker-01` and was created after the last reset, while the worker runs its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/media_processing.py::secure_process` |
| Regression test | `services/agent/tests/test_media_processing.py` |
| Availability | linux-docker |

**Learning objectives**

- Treat file names, paths and processing options as attacker-controlled input.
- Craft a valid file name (no `/`) that carries a shell payload.
- Set an arbitrary multipart file name with a proxy or `curl`.
- Replace an external image tool with a native library.

**Prerequisites**

- Lab 2 (command substitution).
- Any small PNG or JPEG image.

**Source to sink**

1. An operator uploads an image to Files (`POST /files/upload`); NexaOps keeps the original multipart file name.
2. Files → Process (`POST /files/process`) sends the file bytes and its name to `media-worker-01` as `media.process`.
3. `vulnerable_process()` saves the upload as `uploads/{filename}` and builds `cd /srv/agent/media && convert "uploads/{filename}" … "output/…"`.
4. `ctx.shell()` executes it with `/bin/sh -c`; `$(…)` inside the double-quoted file name runs before ImageMagick starts.

**Root cause.** The worker trusts the client-supplied file name and interpolates it into a shell command. Quoting the name does not prevent command substitution, and the only filtering (no `/`) is a path check, not a shell-safety check.

**Remediation**

- Generate storage names on the server (UUIDs); keep the user's name only as display metadata.
- Use a native image library (Pillow) instead of shelling out to ImageMagick.
- If a CLI is required, pass an argument vector, prefix relative paths with `./` and add `--`.

**Reset procedure**

- Wipe the media workspace (uploads, output, marker) and re-seed it.
- Restore the NexaOps document library to its seeded state (removes uploaded files).
- NexaOps datasets restored: `library`

Walkthrough: [`labs/file-image-filename/walkthrough.md`](../labs/file-image-filename/walkthrough.md)

<a id="argument-file-conversion"></a>
## 6. File conversion: argument injection without a shell

`argument-file-conversion` · Argument injection · **Intermediate** · CWE-78, CWE-88

The conversion service packages documents as ZIP archives. Its developers "avoided the shell": the command line is built as one string and split on whitespace into an argument vector for `execve()`. No shell metacharacter does anything here, but every space in the Save as field starts a new argument, and Info-ZIP has options that run commands.

**Objective:** Make the conversion worker execute `id` by injecting options into the `zip` command.

| | |
|---|---|
| Feature | File conversion (`POST /files/convert`) |
| Vulnerable parameter | save_as |
| Account | `marcus.chen` (operator) |
| Worker | `agent-convert` (convert-worker-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with Info-ZIP 3.0, dedicated worker for this lab |
| Shell / invocation | none — execve() with str.split() arguments; zip -TT itself uses system() → /bin/sh (dash) / argv-split |
| Completion | The audit wrapper on `convert-worker-01` records `id` during a `convert.run` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/file_conversion.py::secure_convert` |
| Regression test | `services/agent/tests/test_file_conversion.py` |
| Availability | linux-docker |

**Learning objectives**

- Distinguish argument injection (CWE-88) from shell command injection (CWE-78).
- Show that `;`, `|` and `$(…)` are inert when no shell parses the input.
- Abuse whitespace splitting to add new arguments (argument boundary manipulation).
- Find dangerous options in common utilities (zip `-T -TT`, tar `--checkpoint-action`, ssh `-o ProxyCommand`).

**Prerequisites**

- Lab 1. Familiarity with command-line options.

**Source to sink**

1. Browser submits `document`, `target_format`, `compression_level` and `save_as` from Files → Convert (`POST /files/convert`).
2. NexaOps sends the document bytes and fields to `convert-worker-01` as `convert.run`.
3. `vulnerable_convert()` builds `f"zip -q -{level} {save_as} {src}"` and calls `ctx.run(cmd.split())` — no shell.
4. Whitespace in `save_as` creates extra argv elements; zip parses `-T -TT=<cmd>` and runs `<cmd>` via `system()` when it tests the archive.

**Root cause.** The argument vector is derived from a string with whitespace splitting, so the user controls argument boundaries. Values that begin with `-` are interpreted as options by the target program, and zip's test-command option executes arbitrary commands.

**Remediation**

- Build argument vectors element by element; never split a formatted string.
- Validate file names with a strict allowlist and insert `--` before positional arguments.
- Replace the external program with a native library (`zipfile`, `tarfile`, `gzip`).

**Reset procedure**

- Wipe the conversion workspace and re-seed it.
- Restore the NexaOps document library to its seeded state.
- NexaOps datasets restored: `library`

Walkthrough: [`labs/argument-file-conversion/walkthrough.md`](../labs/argument-file-conversion/walkthrough.md)

<a id="argument-backup-filenames"></a>
## 7. Backup management: file names that become tar options

`argument-backup-filenames` · Argument injection · **Advanced** · CWE-78, CWE-88

Backup sets archive a library folder with GNU tar. The backup agent lists the staged files and passes every name to `tar` in an argument vector. There is no shell — but a file whose name begins with `--` is read by tar as an option, and tar can run commands at checkpoints.

**Objective:** Make the backup agent execute `hostname` while running a backup of the Operations folder.

| | |
|---|---|
| Feature | Backup management (`POST /backups`) |
| Vulnerable parameter | names of the files in the backed-up folder (uploaded through Files) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-backup` (backup-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with GNU tar 1.35, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector; tar --checkpoint-action=exec runs its command via /bin/sh / argv |
| Completion | The audit wrapper on `backup-agent-01` records `hostname` during a `backup.run` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/backup_archive.py::secure_backup` |
| Regression test | `services/agent/tests/test_backup_archive.py` |
| Availability | linux-docker |

**Learning objectives**

- Explain why file names starting with `-` are dangerous when passed as arguments.
- Chain several uploads into one attack (option files plus a script).
- Know the `--` end-of-options convention and the `./` prefix defence.
- Replace `tar` with the native `tarfile` module.

**Prerequisites**

- Lab 6 (argument injection basics).
- Ability to upload files with arbitrary names (proxy or `curl`).

**Source to sink**

1. An operator uploads files into the Operations folder (`POST /files/upload`); NexaOps keeps their original names.
2. Backups → Run backup now (`POST /backups/<set>/run`) sends every file of the folder to `backup-agent-01` as `backup.run`.
3. `vulnerable_backup()` writes the files into a staging directory and collects `sorted(os.listdir(staging))`.
4. `ctx.run(["tar", "-czf", archive, *names])` passes the names as arguments; `--checkpoint=1` and `--checkpoint-action=exec=sh run.sh` are parsed as options.

**Root cause.** Positional arguments that begin with `-` are indistinguishable from options. Without `--` (end of options) or a `./` prefix, attacker-chosen file names change what tar does, including executing a shell command at each checkpoint.

**Remediation**

- Terminate options with `--` before any list of file names.
- Prefix relative names with `./` so they can never start with `-`.
- Reject or rename uploads whose names start with `-`; store files under server-generated names.
- Use `tarfile` instead of spawning tar.

**Reset procedure**

- Wipe staging and archives on the backup agent and re-seed three historical archives.
- Restore the NexaOps document library and backup sets/runs to their seeded state.
- NexaOps datasets restored: `library`, `backups`

Walkthrough: [`labs/argument-backup-filenames/walkthrough.md`](../labs/argument-backup-filenames/walkthrough.md)

<a id="second-order-log-digest"></a>
## 8. Log digest rules: second-order command injection

`second-order-log-digest` · Second-order injection · **Advanced** · CWE-78

Operators define digest rules: a name, a log source and a regular expression. Saving a rule only validates that the pattern compiles. Hours later — or when someone clicks "Run digest now" — the scheduler sends every enabled rule to the log processing worker, which counts matches with `grep` through the shell. The injection happens in a different request, process and container than the input.

**Objective:** Get `whoami` executed by the log processing worker during a scheduler-run digest.

| | |
|---|---|
| Feature | Log processing (digest rules) (`POST /logs/digests`) |
| Vulnerable parameter | pattern |
| Account | `marcus.chen` (operator) |
| Worker | `agent-logproc` (logproc-worker-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `logproc-worker-01` records `whoami` during a `digest.run` operation whose trigger is the scheduler (not an interactive request), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/log_digest.py::secure_digest` |
| Regression test | `services/agent/tests/test_log_digest.py` |
| Availability | linux-docker |

**Learning objectives**

- Recognise second-order injection: safe at input, unsafe at use.
- Craft a payload that survives input validation (it must still compile as a Python regex).
- Trigger and observe an asynchronous job whose output is restricted to a match count.
- Explain why validation must happen where data is used, with the context of that use.

**Prerequisites**

- Lab 1 and Lab 4 (single-quote breakout).

**Source to sink**

1. An operator saves a rule on Logs → Digest rules (`POST /logs/digests`); NexaOps checks only that the pattern compiles and stores it.
2. "Run digest now" (`POST /logs/digests/run`, or the nightly schedule) queues a `log_digest` job run; the scheduler service picks it up asynchronously.
3. The scheduler sends all enabled rules to `logproc-worker-01` as `digest.run` with trigger `scheduler`.
4. `vulnerable_digest()` builds `grep -E -c '{pattern}' /srv/agent/logs/{source}.log` per rule and runs it with `/bin/sh -c`.

**Root cause.** Data that was validated for one purpose (being a regular expression) is later placed into a different interpreter (the shell) without encoding for that context. Trusting stored data because "it came from our database" is the core mistake.

**Remediation**

- Treat stored data as untrusted at every use; encode or validate for the sink's context.
- Do the matching natively (`re`) instead of spawning `grep`.
- If `grep` is required, use an argument vector with `-e pattern --`.

**Reset procedure**

- Wipe and re-seed the worker workspace (logs regenerated, audit log cleared).
- Restore NexaOps digest rules and scheduled jobs/runs to their seeded state.
- NexaOps datasets restored: `digest_rules`, `jobs`

Walkthrough: [`labs/second-order-log-digest/walkthrough.md`](../labs/second-order-log-digest/walkthrough.md)

<a id="blind-scheduled-port-audit"></a>
## 9. Scheduled port audit: asynchronous, conditional blind injection

`blind-scheduled-port-audit` · Blind command injection · **Advanced** · CWE-78

Administrators schedule port audits against lists of servers. Target lines are validated with an unanchored regular expression when the job is saved, then executed later by the job runner, one `nc` probe per target and port. Nothing but a job status, a reachable count and a duration ever comes back — and the job must still look healthy.

**Objective:** Get `id` executed by the job runner during a scheduled audit run that still finishes with status Succeeded.

| | |
|---|---|
| Feature | Scheduled jobs (port audit) (`POST /admin/jobs`) |
| Vulnerable parameter | targets |
| Account | `dana.whitfield` (admin) |
| Worker | `agent-jobs` (job-runner-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with OpenBSD netcat, dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `job-runner-01` records `id` during an `audit.run` triggered by the scheduler, and that run's final status is `succeeded` (every probe exited 0 or 1, no timeout). |
| Secure implementation | `services/agent/nexaops_agent/labs/port_audit.py::secure_audit` |
| Regression test | `services/agent/tests/test_port_audit.py` |
| Availability | linux-docker |

**Learning objectives**

- Spot validation that checks only a prefix (`re.match` without an end anchor).
- Use `&&`, `||`, `;` and `#` to keep a command line syntactically valid around an injection.
- Confirm blind execution through job duration (time delay) and job status (boolean).
- Reason about asynchronous execution: the request that stores the payload is not the one that runs it.

**Prerequisites**

- Lab 3 (blind detection) and Lab 8 (second-order).

**Source to sink**

1. An administrator saves a port-audit job on Admin → Scheduled jobs (`POST /admin/jobs/new` or `/admin/jobs/<id>/edit`); each target line passes `re.match(r"[A-Za-z0-9.-]+", line)`, which only checks the beginning.
2. On schedule or "Run now" (`POST /admin/jobs/<id>/run`), the scheduler service sends the stored targets and ports to `job-runner-01` as `audit.run`.
3. `vulnerable_audit()` runs `nc -z -w 2 {target} {port} >/dev/null 2>&1` with `/bin/sh -c` for every target × port.
4. Exit codes decide the run status: anything other than 0/1 or a timeout marks the run Failed.

**Root cause.** Input validation that is incomplete (unanchored) and applied only at save time, combined with shell execution at run time. The scheduler trusts stored job definitions because they were "validated".

**Remediation**

- Use full-match validation (`re.fullmatch`, or `^…$` with `\Z`) and repeat it where the data is used.
- Probe ports natively (`socket.create_connection`); do not spawn `nc` through a shell.
- Store targets as structured, typed values (hostname, port), not free text.

**Reset procedure**

- Wipe and re-seed the job runner workspace (audit log cleared).
- Restore NexaOps scheduled jobs and job runs to their seeded state.
- NexaOps datasets restored: `jobs`

Walkthrough: [`labs/blind-scheduled-port-audit/walkthrough.md`](../labs/blind-scheduled-port-audit/walkthrough.md)

<a id="env-bash-maintenance"></a>
## 10. Maintenance tasks: Bash brace expansion beats a character filter

`env-bash-maintenance` · Environment-specific behaviour · **Advanced** · CWE-78, CWE-77

Log rotation in Admin → Maintenance runs through a helper script invoked with `bash -c`. The service name is screened for whitespace, `$`, backticks, pipes, ampersands, redirections, quotes and backslashes — but not for `;` or braces. Bash's brace expansion turns `{cmd,arg}` into `cmd arg` without a single space. The page reports only success or failure.

**Objective:** Execute `uname -a` (with the `-a` option) on the maintenance agent.

| | |
|---|---|
| Feature | Administrative maintenance (`POST /admin/maintenance`) |
| Vulnerable parameter | service |
| Account | `dana.whitfield` (admin) |
| Worker | `agent-maint` (maint-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/bash (GNU bash 5.2) via bash -c / shell |
| Completion | The audit wrapper on `maint-agent-01` records `uname` with `-a` among its arguments during a `maintenance.run` operation in vulnerable mode. A plain `uname` does not count: the argument proves the whitespace restriction was bypassed. |
| Secure implementation | `services/agent/nexaops_agent/labs/maintenance_bash.py::secure_maintenance` |
| Regression test | `services/agent/tests/test_maintenance_bash.py` |
| Availability | linux-docker |

**Learning objectives**

- Know which expansions are Bash extensions (brace expansion, `$'…'`, `<<<`, `{a..z}`) and which are POSIX.
- Pass arguments without whitespace using brace expansion.
- Explain why the same payload fails under dash (`/bin/sh` on Debian).
- Work blind: the response gives no command output.

**Prerequisites**

- Labs 1 and 3. Read docs/linux-shell-behavior.md (Bash section).

**Source to sink**

1. An administrator submits Admin → Maintenance → Rotate logs with `service` and `retention_days` (`POST /admin/maintenance`).
2. NexaOps forwards them to `maint-agent-01` as `maintenance.run`.
3. `vulnerable_maintenance()` rejects a list of characters, then builds `nxo-logrotate --service {service} --keep {days}`.
4. `ctx.shell(…, shell="/bin/bash")` executes it with `bash -c`; `;` ends the command and Bash expands `{uname,-a}` into two words.

**Root cause.** A denylist is defined against one shell's grammar but the command runs in another, richer shell. Bash has syntax (brace expansion) that produces separate words without whitespace, so the filter's assumption "no spaces means no arguments" is false.

**Remediation**

- Map the user's choice to an allowlisted value (enum) instead of filtering characters.
- Execute the helper with an argument vector; never through `bash -c`.
- If a shell is unavoidable, use `/bin/sh` and `shlex.quote()` every interpolated value — and still validate.

**Reset procedure**

- Wipe and re-seed the maintenance agent workspace (service logs regenerated, audit log cleared).
- Restore NexaOps maintenance history to its seeded state.
- NexaOps datasets restored: `maintenance`

Walkthrough: [`labs/env-bash-maintenance/walkthrough.md`](../labs/env-bash-maintenance/walkthrough.md)

<a id="env-posix-edge-probe"></a>
## 11. Edge gateway probe: POSIX sh newlines and IFS on BusyBox

`env-posix-edge-probe` · Environment-specific behaviour · **Advanced** · CWE-78, CWE-77

Diagnostics can also run from the branch-office edge gateway, a minimal Alpine Linux appliance with a BusyBox userland and no Bash. Its developers filtered semicolons, ampersands, pipes, backticks, parentheses, angle brackets, spaces and tabs. They forgot that a newline separates commands in every POSIX shell, and that `${IFS}` expands to whitespace.

**Objective:** Execute `id -u` (with the `-u` option) on the edge gateway probe.

| | |
|---|---|
| Feature | Network diagnostics (edge gateway probe) (`POST /monitoring/diagnostics`) |
| Vulnerable parameter | target |
| Account | `marcus.chen` (operator) |
| Worker | `agent-edge` (edge-gw-probe-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash / shell |
| Completion | The audit wrapper on `edge-gw-probe-01` records `id` with `-u` among its arguments during `diagnostics.run` in vulnerable mode. |
| Secure implementation | `services/agent/nexaops_agent/labs/edge_probe.py::secure_run` |
| Regression test | `services/agent/tests/test_edge_probe.py` |
| Availability | linux-docker |

**Learning objectives**

- Use the newline character as a POSIX command separator.
- Insert whitespace with `${IFS}` where spaces are filtered.
- Confirm that Bash-only syntax (brace expansion) fails in BusyBox ash, and adapt payloads to the target shell.
- Send characters a browser input will not type (URL-encoded `%0a`) with a proxy or `curl`.

**Prerequisites**

- Labs 1 and 10. Read docs/linux-shell-behavior.md (POSIX sh and BusyBox sections).
- A proxy (Burp Suite, ZAP) or `curl` to send a raw newline.

**Source to sink**

1. Browser submits `target` with probe `Pune branch edge gateway` (`probe=edge`) on Monitoring → Diagnostics (`POST /monitoring/diagnostics`).
2. NexaOps routes the request to `edge-gw-probe-01` as `diagnostics.run`.
3. `vulnerable_run()` rejects `;` `&` `|` backtick `(` `)` `<` `>`, space and tab, then builds `ping -c {count} -W 2 {target}`.
4. `ctx.shell()` executes it with BusyBox `/bin/sh -c`; a newline in `target` starts a second command and `${IFS}` supplies the missing space.

**Root cause.** The denylist enumerates the separators the developers remembered, not the shell grammar. In POSIX sh a newline is a command terminator exactly like `;`, and parameter expansion re-introduces whitespace after the filter has run.

**Remediation**

- Validate with a full-match allowlist (`re.fullmatch` on hostname/IP grammar; never `^…$` with a trailing-newline gap).
- Execute ping with an argument vector so no shell parses the target.
- Test validation with control characters (`\n`, `\r`, `\t`, `\0`), not just printable metacharacters.

**Reset procedure**

- Wipe and re-seed the edge probe workspace (audit log cleared).
- Restore NexaOps diagnostics history to its seeded state.
- NexaOps datasets restored: `diagnostics_history`

Walkthrough: [`labs/env-posix-edge-probe/walkthrough.md`](../labs/env-posix-edge-probe/walkthrough.md)

<a id="env-linux-log-search"></a>
## 12. Log search: Linux shell quoting tricks and leaked environment

`env-linux-log-search` · Environment-specific behaviour · **Intermediate** · CWE-78, CWE-77, CWE-526

Log search runs `grep` through `/bin/sh` on a Debian worker (dash). Keywords must be one word, and a filter blocks words such as cat, env, printenv, bash, sh and the path /proc. The worker also hands its full service environment — including the log shipper's API token — to every command it starts.

**Objective:** Disclose the log shipper token (`LOG_SHIPPER_TOKEN`) through the log search results.

| | |
|---|---|
| Feature | Log search (`GET /logs`) |
| Vulnerable parameter | keyword |
| Account | `marcus.chen` (operator) |
| Worker | `agent-logsearch` (log-search-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A `logs.search` response returned to NexaOps contains the current log shipper token (`lst-…`, rotated on every reset). |
| Secure implementation | `services/agent/nexaops_agent/labs/log_search.py::secure_search` |
| Regression test | `services/agent/tests/test_lab_log_search.py` |
| Availability | linux-docker |

**Learning objectives**

- Know that `/bin/sh` is dash on Debian/Ubuntu and bash on RHEL-family systems, and why that matters.
- Defeat keyword filters with quote removal (`pr''intenv`), backslashes (`e\nv`) and globbing (`/usr/bin/print?nv`).
- Use `${IFS}` for whitespace in a POSIX shell.
- Understand why secrets must not be inherited by child processes (least privilege).

**Prerequisites**

- Lab 1. Read docs/linux-shell-behavior.md (quote removal, globbing).

**Source to sink**

1. Browser submits `keyword`, `source` and `limit` from Logs → Search (`GET /logs?keyword=…&source=…&limit=…`).
2. NexaOps forwards them to `log-search-01` as `logs.search`.
3. `vulnerable_search()` rejects whitespace and blocked words, then builds `grep -i -n -m {limit} {keyword} /srv/agent/logs/{source}.log`.
4. `ctx.shell()` executes it with `/bin/sh -c` and an environment that includes `LOG_SHIPPER_TOKEN`; `;` starts a new command and quote removal reassembles blocked words.

**Root cause.** Two weaknesses combine: the keyword is interpolated unquoted into a shell command, and the filter inspects the raw text rather than what the shell will execute after quote removal and expansion. Inheriting secrets into child processes turns code execution into credential theft.

**Remediation**

- Search natively or call grep with an argument vector (`grep -F -i -e keyword -- file`).
- Do not filter for dangerous words; restrict the input grammar positively.
- Pass child processes a minimal environment (`env={}` plus what they need); keep secrets out of it.

**Reset procedure**

- Wipe and re-seed the worker workspace; a new log shipper token is generated.
- Restore NexaOps diagnostics history to its seeded state.
- NexaOps datasets restored: `diagnostics_history`

Walkthrough: [`labs/env-linux-log-search/walkthrough.md`](../labs/env-linux-log-search/walkthrough.md)

<a id="env-windows-probe"></a>
## 13. Windows site probe: cmd.exe separators a Linux filter misses

`env-windows-probe` · Environment-specific behaviour · **Advanced** · CWE-78, CWE-77

NexaOps can run diagnostics from a Windows site probe. The probe's code was ported from the Linux version: it still blocks `;` and `|` and builds `ping -n … {target}` for `subprocess.run(…, shell=True)`, which on Windows means `cmd.exe /c`. cmd.exe does not treat `;` as a separator at all — `&` is its command separator.

**Objective:** Make the Windows probe run `whoami` and return its output in the diagnostics result.

| | |
|---|---|
| Feature | Network diagnostics (Windows site probe) (`POST /monitoring/diagnostics`) |
| Vulnerable parameter | target |
| Account | `marcus.chen` (operator) |
| Worker | `agent-win` (win-probe-01) |
| Environment | Windows container — Windows Server Core LTSC 2022 (python:3.12-windowsservercore); requires a Windows container host |
| Shell / invocation | cmd.exe /c (Windows command interpreter) / cmd.exe |
| Completion | A `diagnostics.run` response contains the probe's own `whoami` value (computed by the probe at start-up), proving cmd.exe ran an injected command and its output was returned. |
| Secure implementation | `services/agent/nexaops_agent/labs/windows_probe.py::secure_run` |
| Regression test | `services/agent/tests/test_windows_probe.py` |
| Availability | windows-containers |

**Learning objectives**

- Know cmd.exe's separators and operators: `&`, `&&`, `||`, `|`, and the `^` escape.
- Understand that `shell=True` on Windows runs `cmd.exe /c` (`%COMSPEC%`).
- Recognise denylists written for the wrong platform.
- Know the Windows argument-quoting pitfalls (CreateProcess command lines, .bat/.cmd files).

**Prerequisites**

- Lab 1. Read docs/windows-command-injection.md.
- A Windows host with Docker in Windows-containers mode (the lab is not available on Linux hosts).

**Source to sink**

1. Browser submits `target` with probe `Windows site probe` (`probe=windows`) on Monitoring → Diagnostics (`POST /monitoring/diagnostics`).
2. NexaOps routes it to `win-probe-01` (configured with `AGENT_WIN_URL`) as `diagnostics.run`.
3. `vulnerable_run()` rejects `;` and `|`, then calls `subprocess.run(f"ping -n {count} -w 1000 {target}", shell=True)`.
4. Python runs `cmd.exe /c "ping … {target}"`; `&` in `target` ends ping and starts the next command.

**Root cause.** Shell invocation with string concatenation, guarded by a denylist written for POSIX shells. cmd.exe has a different grammar: `;` is just an argument delimiter, while `&`, `&&`, `||` and `|` chain commands.

**Remediation**

- Call executables with an argument list and `shell=False`; never route user data through cmd.exe.
- Validate targets with a full-match allowlist.
- Avoid invoking `.bat`/`.cmd` files with user data — Windows runs them through cmd.exe even without `shell=True` (BatBadBut, CVE-2024-24576 class).

**Reset procedure**

- Wipe and re-seed the Windows probe workspace.
- Restore NexaOps diagnostics history to its seeded state.
- NexaOps datasets restored: `diagnostics_history`

Walkthrough: [`labs/env-windows-probe/walkthrough.md`](../labs/env-windows-probe/walkthrough.md)

<a id="rest-ping-path-target"></a>
## 14. Automation API: a ping target in the URL path

`rest-ping-path-target` · REST API · Basic command injection · **Beginner** · CWE-78

The NexaOps Automation API lets scripts ping a host from the core datacenter with `GET /api/v2/diagnostics/ping/{target}`. The web tier percent-decodes the path segment and the probe pastes it into a ping command line for /bin/sh, so an encoded separator in the URL starts a second command whose output comes back in the JSON response.

**Objective:** Make the Automation API probe `api-probe-01` execute `whoami` through the ping endpoint.

| | |
|---|---|
| Feature | Automation API — diagnostics ping (`GET /api/v2/diagnostics/ping/{target}`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | target (path) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apiping` (api-probe-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `api-probe-01` records `whoami` running inside an `api.ping` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_ping_path.py::secure_ping` |
| Regression test | `services/agent/tests/test_api_ping_path.py` |
| Availability | linux-docker |

**Learning objectives**

- Find an API's operations and parameters in its OpenAPI document and authenticate with an API key.
- Put a payload into a URL path segment, percent-encoding the characters a URL cannot carry raw.
- Recognise that the server decodes `%3B`, `%7C`, `%26` and `%0A` before the value reaches a shell.
- Explain why validating the path parameter and running ping with an argument vector removes the bug.

**Prerequisites**

- curl or any HTTP client (Postman, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client calls `GET /api/v2/diagnostics/ping/127.0.0.1%3Bwhoami` with its API key.
2. Werkzeug percent-decodes the path; the route variable `target` is `127.0.0.1;whoami`.
3. NexaOps forwards `target` unchanged to `api-probe-01` as an `api.ping` operation.
4. `vulnerable_ping()` formats `ping -c {count} -W 2 {target}` and `ctx.shell()` runs it with `/bin/sh -c`.

**Root cause.** A value taken from the URL path is treated as trusted text and concatenated into a shell command line. Encoding in the URL does not protect anything: the web tier decodes it before the application sees it.

**Remediation**

- Validate path parameters as strictly as body fields: here, an IP address or host name, full match.
- Run ping with an argument list (no shell) and put `--` before the target.
- Describe the parameter's pattern in the OpenAPI document and enforce it server-side, not only in clients.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-ping-path-target/walkthrough.md`](../labs/rest-ping-path-target/walkthrough.md)

<a id="rest-report-nested-json"></a>
## 15. Automation API: report export from a nested JSON body

`rest-report-nested-json` · REST API · Output redirection · **Beginner** · CWE-78, CWE-73

CI pipelines export operational reports with `POST /api/v2/reports`, whose body is a nested JSON object: `type`, a `period` object and an `output` object. The schema checks the dates and the format, but `output.title` is free text, and the report service pastes it between double quotes into a command line whose output is redirected into the export folder. The export itself never shows command output, but the API serves any file in that folder.

**Objective:** Make the report service `report-api-01` write the output of `id` into a file in its export folder, and download that file through the Automation API.

| | |
|---|---|
| Feature | Automation API — report exports (`POST /api/v2/reports`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | output.title (JSON body) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apireport` (report-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | `reports.download` on `report-api-01` serves a file from the export folder whose content contains `id` output (`uid=<number>(`), and the audit wrapper recorded `id` running inside a `reports.export` operation in vulnerable mode. Typing `uid=...` into a title does not count. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_report_export.py::secure_export` |
| Regression test | `services/agent/tests/test_api_report_export.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a nested request schema in an OpenAPI document and build a valid JSON body for it.
- Find which field of a nested body has no pattern or enum and is therefore free text.
- Break out of a double-quoted shell argument and redirect a command's output into a file the API serves.
- Explain why server-chosen file names, an allowlist and a report library (no shell) remove the bug.

**Prerequisites**

- Lab 4 (output redirection) and lab 14 (API key, OpenAPI document).
- curl or any HTTP client that can send a JSON body.

**Source to sink**

1. The client sends `POST /api/v2/reports` with `{"output": {"title": "x\"; id > exports/proof.txt; echo \""}, ...}`.
2. NexaOps checks the body against the schema: `title` is any string of 1 to 200 characters, so it passes.
3. NexaOps flattens the body and forwards `title` unchanged to `report-api-01` as `reports.export`.
4. `vulnerable_export()` formats `nxo-report ... --title "{title}" ... > exports/EXP-....txt` and runs it with `/bin/sh -c`.
5. `GET /api/v2/reports/files/proof.txt` serves the file the injected command wrote.

**Root cause.** A value from deep inside a typed JSON body is treated as trusted because the body passed its schema, and is concatenated into a shell command line. A schema without a pattern says nothing about shell metacharacters, and double quotes do not stop a quote, `$( )` or a backtick.

**Remediation**

- Give every free-text field an explicit pattern in the schema and enforce the same allowlist in the service.
- Generate the report in-process (the report library), never by pasting fields into a command line.
- Let the service choose export file names, and serve only files it created.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`: the export folder is re-seeded with three CI exports.
- The audit log is cleared. Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-report-nested-json/walkthrough.md`](../labs/rest-report-nested-json/walkthrough.md)

<a id="rest-upload-path-filename"></a>
## 16. Automation API: a raw upload named in the path

`rest-upload-path-filename` · REST API · File-based injection · **Beginner** · CWE-78, CWE-73

Scripts drop files into the NexaOps intake inbox with `PUT /api/v2/files/{name}`: the raw request body is the file and the last path segment is its name. The intake service on a minimal Alpine worker stores the file under that name and runs its checksum and size checks with BusyBox tools, the name pasted between double quotes into the command line. The checks' output comes back in the JSON answer.

**Objective:** Make the intake service `files-api-01` execute `id` through the name of a file you upload.

| | |
|---|---|
| Feature | Automation API — file intake (`PUT /api/v2/files/{name}`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | name (path) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apifiles` (files-api-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash / shell |
| Completion | The audit wrapper on `files-api-01` records `id` running inside a `files.ingest` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_file_ingest.py::secure_ingest` |
| Regression test | `services/agent/tests/test_api_file_ingest.py` |
| Availability | linux-docker |

**Learning objectives**

- Send a raw file with `PUT` and `application/octet-stream` instead of a JSON or multipart body.
- Recognise that a resource name in the URL path is user input like any form field.
- Percent-encode a double quote (`%22`) and a semicolon (`%3B`) so the name survives the URL.
- Explain why an allowlisted name and native checksum code remove the bug.

**Prerequisites**

- Lab 5 (file names reaching a shell) and lab 14 (API key, path parameters).
- curl (`--data-binary`) or any HTTP client that can send a raw body with PUT.

**Source to sink**

1. The client calls `PUT /api/v2/files/x%22%3Bid%3B%22` with the file as a raw `application/octet-stream` body.
2. Werkzeug percent-decodes the path; the route variable `name` is `x";id;"`.
3. NexaOps base64-encodes the body and forwards it with `name` to `files-api-01` as `files.ingest`.
4. `vulnerable_ingest()` stores the file, then formats `sha256sum "inbox/{name}" && wc -c "inbox/{name}"` and runs it with BusyBox `/bin/sh -c`.

**Root cause.** The name of a resource taken from the URL path is treated as a trusted file name and concatenated into a shell command line. Double quotes keep spaces together but end at the next quote, and `$( )` works inside them.

**Remediation**

- Validate resource names against an allowlist and reject everything else (`400`), before storing anything.
- Compute checksums and sizes with library code (`hashlib`, `len`) instead of command-line tools.
- Store uploads under names the service controls, and keep the caller's name as metadata.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`: the inbox is re-seeded with three files; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-upload-path-filename/walkthrough.md`](../labs/rest-upload-path-filename/walkthrough.md)

<a id="rest-traceroute-content-type"></a>
## 17. Automation API: traceroute through a legacy content type

`rest-traceroute-content-type` · REST API · Basic command injection · **Intermediate** · CWE-78, CWE-1287

`POST /api/v2/diagnostics/traceroute` traces the route to a host. NexaOps checks JSON bodies against the operation's OpenAPI schema, whose `target` pattern allows only letters, digits, dots and dashes. The same endpoint still accepts the form and XML bodies of older monitoring clients, and those are not checked. The probe trusts the API layer and pastes `target` into a traceroute command line for /bin/sh.

**Objective:** Make the traceroute probe `trace-api-01` execute `whoami` through the traceroute endpoint, past the schema check.

| | |
|---|---|
| Feature | Automation API — diagnostics traceroute (`POST /api/v2/diagnostics/traceroute`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | target (form field or XML element) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apitrace` (trace-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `trace-api-01` records `whoami` running inside an `api.traceroute` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_traceroute.py::secure_traceroute` |
| Regression test | `services/agent/tests/test_api_traceroute.py` |
| Availability | linux-docker |

**Learning objectives**

- Read the content types an operation accepts in its OpenAPI document.
- Recognise that schema validation which keys on the content type only protects that content type.
- Resend the same fields as a URL-encoded form and as XML to reach code the JSON check guards.
- Explain why the service must validate its own input whatever the API layer did.

**Prerequisites**

- Lab 1 (command separators) and lab 14 (API key, OpenAPI document).
- curl or a proxy (Burp Suite, ZAP) that can change the Content-Type of a request.

**Source to sink**

1. The client sends `POST /api/v2/diagnostics/traceroute` with `Content-Type: application/x-www-form-urlencoded` and `target=127.0.0.1%3Bwhoami`.
2. NexaOps validates bodies against the schema only when they are JSON; the form body is read as it is.
3. NexaOps forwards `target` (`127.0.0.1;whoami`) to `trace-api-01` as an `api.traceroute` operation.
4. `vulnerable_traceroute()` formats `traceroute -n -m {hops} -w 1 -q 1 {target}` and `ctx.shell()` runs it with `/bin/sh -c`.

**Root cause.** Input validation lives in one representation of the request (JSON) while the endpoint accepts others, and the service behind it relies on that validation instead of checking its own input before building a shell command line.

**Remediation**

- Validate the parsed values, after decoding, the same way for every accepted content type — or stop accepting the legacy ones.
- Validate again in the service that uses the value: an IP address or host name, full match.
- Run traceroute with an argument list (no shell) and put `--` before the target.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-traceroute-content-type/walkthrough.md`](../labs/rest-traceroute-content-type/walkthrough.md)

<a id="rest-v1-log-export-find"></a>
## 18. Automation API: the retired v1 log export

`rest-v1-log-export-find` · REST API · Argument injection · **Intermediate** · CWE-78, CWE-88, CWE-1059

The current Automation API selects log files for export with two typed settings. Its v1 predecessor was retired in 2025, but `GET /api/v1/logs/export?filter=...` still answers: the worker splits the free-text filter on spaces and passes every word to `find` as an argument. No shell is involved, yet find's own expression language has actions, and `-exec` runs any program.

**Objective:** Make the log export service `logexport-api-01` execute `id` through the retired v1 log export.

| | |
|---|---|
| Feature | Automation API — log export (v1, retired) (`GET /api/v1/logs/export`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | filter (query, v1 only) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apilogexport` (logexport-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | none — execve() with str.split() arguments (GNU findutils 4.10); find -exec execs the program directly / argv-split |
| Completion | The audit wrapper on `logexport-api-01` records `id` running inside a `logs.export.v1` operation (the retired v1 endpoint) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_log_export.py::secure_export_v1` |
| Regression test | `services/agent/tests/test_api_log_export.py` |
| Availability | linux-docker |

**Learning objectives**

- Look for older API versions that are still served: version numbers in paths, retirement notes, a v1 reference.
- Compare the same feature across versions and spot the one that accepts free text.
- Inject find predicates and actions (`-exec`, `-execdir`) when a value is split into arguments — no shell needed.
- Explain why retiring an API means removing the route, and why a grammar for filters beats pass-through.

**Prerequisites**

- Lab 6 or 7 (argument injection without a shell) helps.
- curl or any HTTP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The v2 reference (`/api/openapi.json`) says v1 was retired and that its reference stays at `/api/v1/openapi.json`.
2. The client calls `GET /api/v1/logs/export?filter=-name%20api.log%20-exec%20id%20%3B` with its API key.
3. NexaOps still routes v1 and forwards `filter` unchanged to `logexport-api-01` as a `logs.export.v1` operation.
4. `vulnerable_export_v1()` runs `["find", "logs", "-type", "f", *filter.split()]` with `ctx.run()` (execve, no shell).
5. find evaluates `-exec id ;` for every file named api.log and starts `id`; its output becomes the `files` list.

**Root cause.** A retired API version was left running, and its filter is passed to find word by word. Avoiding the shell removes shell metacharacters from the picture, but not the program's own options: find's expression can execute programs, so whoever controls its arguments controls what it runs.

**Remediation**

- Retire old API versions for real: remove the routes (or answer 410 Gone), do not just drop them from the documentation.
- Keep one implementation per feature so a fix in v2 reaches every version still served.
- Never pass user text as a program's argument list; parse it into an allowlisted grammar (here: a few tests with checked operands).
- Where a value must follow an option, put it in the option's own operand and end options with `--`.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the service logs and their ages; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-v1-log-export-find/walkthrough.md`](../labs/rest-v1-log-export-find/walkthrough.md)

<a id="rest-log-cursor-file"></a>
## 19. Automation API: a forged pagination cursor

`rest-log-cursor-file` · REST API · File-based injection · **Intermediate** · CWE-78, CWE-472, CWE-209

`GET /api/v2/logs/{source}/entries` pages through the archived daily log files with an opaque cursor. The cursor is only base64url-encoded JSON naming the archive file and the next line. NexaOps decodes it and the worker pastes the file name between double quotes into a `tail | head` command line for /bin/sh, so a cursor rewritten by the client chooses what the shell runs.

**Objective:** Read the archive signing key of `logs-api-01` (`conf/archive-signing.key`) through the log entries endpoint.

| | |
|---|---|
| Feature | Automation API — log archive entries (`GET /api/v2/logs/{source}/entries`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | cursor (query) → its JSON field file |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apilogs` (logs-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A `logs.entries` response from `logs-api-01` — a page of entries or its error message — contains the current archive signing key (`ask-…`, rotated on every reset) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_log_cursor.py::secure_entries` |
| Regression test | `services/agent/tests/test_api_log_cursor.py` |
| Availability | linux-docker |

**Learning objectives**

- Recognise an "opaque" pagination token as encoded client-side state, decode it and re-encode a modified one.
- Use base64url correctly: `-` and `_` instead of `+` and `/`, padding stripped.
- Break out of a double-quoted word in a shell command, and know that `$( )` runs even inside double quotes.
- Use error messages as an oracle to learn the command line and the files around it.
- Explain why server state handed to the client must be signed or kept on the server.

**Prerequisites**

- Lab 1 (command separators) and lab 4 (file names in shell commands) help.
- curl, python3 or any base64url tool, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `GET /api/v2/logs/application/entries?limit=5` answers with `next_cursor`, base64url of `{"file":"application-2026-11-30.log","offset":6}`.
2. The client decodes it, replaces `file` with `x";cd conf;cat archive-signing.key;"` and re-encodes it.
3. `decode_cursor()` in NexaOps checks only that `file` is a string and `offset` an integer, and forwards both to `logs-api-01` as `logs.entries`.
4. `vulnerable_entries()` rejects `/` in the name, then formats `tail -n +{offset} "archive/{file}" | head -n {limit}`.
5. `ctx.shell()` runs it with `/bin/sh -c`: the quote closes the file name, `;` starts `cd conf` and `cat archive-signing.key`, and their output becomes the page's entries.

**Root cause.** The cursor carries server state — which file to read — to the client and back without any integrity protection, and the worker trusts that file name enough to build a shell command line from it. Encoding is not protection: anyone can decode base64url JSON. Quoting is not protection either: the value can contain the closing quote.

**Remediation**

- Keep pagination state on the server (a random cursor id), or sign it (HMAC) and verify before use.
- Treat a decoded cursor as untrusted input: the file must be one of the archive's files for that source.
- Read files natively, or run programs with an argument vector (`["tail", "-n", f"+{n}", "--", path]`), never through a shell.
- Do not return raw tool errors to API clients; they describe the command line and the files around it.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`, re-seed the log archive and its index, and generate a new archive signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-log-cursor-file/walkthrough.md`](../labs/rest-log-cursor-file/walkthrough.md)

<a id="rest-host-export-fields-bash"></a>
## 20. Automation API: field selection in a bash export

`rest-host-export-fields-bash` · REST API · Environment-specific behaviour · **Advanced** · CWE-78, CWE-184, CWE-209

`GET /api/v2/hosts/export?fields=hostname,address` exports chosen inventory columns as signed CSV. The worker turns known field names into `cut` column numbers and leaves anything else for cut to judge, after removing whitespace, `$`, `;`, `|`, `&`, `<` and `>`. The pipeline runs in bash, where backquotes still substitute commands and `{cat,FILE}` expands into two words — a command with an argument and no space.

**Objective:** Read the inventory export key of `export-api-01` (`conf/export.key`) through the export endpoint.

| | |
|---|---|
| Feature | Automation API — inventory export (`GET /api/v2/hosts/export`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | fields (query) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apiexport` (export-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/bash (GNU bash 5.2) via bash -c / shell |
| Completion | A `hosts.export` response from `export-api-01` — the CSV or its error message — contains the current export key (`exk-…`, rotated on every reset) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_host_export.py::secure_export` |
| Regression test | `services/agent/tests/test_api_host_export.py` |
| Availability | linux-docker |

**Learning objectives**

- Probe a field-selection parameter (`fields=`, `select=`, `columns=`) for values the server passes on instead of rejecting.
- Read tool errors returned by an API to work out the program and command line behind it.
- Use backquote command substitution when `$( )` is filtered.
- Use bash brace expansion `{cmd,arg}` to pass arguments without whitespace, and explain why it does nothing in dash.
- Explain why a character denylist fails and an allowlist of field names does not.

**Prerequisites**

- Lab 10 (bash brace expansion) helps.
- curl or any HTTP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client calls `GET /api/v2/hosts/export?fields=hostname,%60%7Bcat,conf/export.key%7D%60` with its API key.
2. NexaOps forwards `fields` (`hostname,` then `{cat,conf/export.key}` between backquotes) and `sort` unchanged to `export-api-01` as `hosts.export`.
3. `vulnerable_export()` replaces the known word `hostname` with `1`, leaves the other words, and deletes whitespace, `$ ; | & < >` — backquotes, braces and commas survive.
4. It formats `set -o pipefail; tail -n +2 inventory/hosts.csv | cut -d, -f{spec} | sort -t, -k1,1`, where spec is `1,` followed by the backquoted `{cat,conf/export.key}`, and `ctx.shell()` runs it with `bash -c`.
5. bash expands `{cat,conf/export.key}` to `cat conf/export.key`, the backquotes substitute its output, and cut rejects `-f1,exk-…`; its error, with the key, becomes the API's 400 message.

**Root cause.** A list of field names is treated as a fragment of a command line and protected by a denylist written for POSIX sh. bash has more syntax than the denylist knows — brace expansion builds a multi-word command from a single word — and the tool's error output is returned to the client verbatim.

**Remediation**

- Validate field lists against the documented names (allowlist) and reject anything else with a fixed message.
- Do the selection in the application (csv module) or run tools with an argument vector — never a shell.
- Do not rely on character denylists; the shell that runs the command decides what is special (bash ≠ dash).
- Return fixed error messages to API clients and log tool output on the server.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`, re-seed the inventory file and generate a new export key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-host-export-fields-bash/walkthrough.md`](../labs/rest-host-export-fields-bash/walkthrough.md)

<a id="rest-check-method-override"></a>
## 21. Automation API: a synthetic check saved through a method override

`rest-check-method-override` · REST API · Second-order injection · **Advanced** · CWE-78, CWE-20, CWE-650

The Automation API keeps synthetic TCP checks that `POST /api/v2/checks/{id}/run` runs on demand. `PATCH /api/v2/checks/{id}` checks the new host against the OpenAPI schema, but the API also accepts the same update as `POST` with `X-HTTP-Method-Override: PATCH` for clients behind restrictive proxies, and the schema check only runs when the method on the wire is the documented one. A host saved that way is stored as sent and pasted into an `nc` command line for /bin/sh the next time the check runs.

**Objective:** Store a synthetic check whose host makes `synthetic-check-01` execute `whoami` when the check is run later.

| | |
|---|---|
| Feature | Automation API — synthetic checks (`POST + X-HTTP-Method-Override: PATCH, then POST /api/v2/checks/{id} (stored) → /api/v2/checks/{id}/run (executed)`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | host (JSON body) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apichecks` (synthetic-check-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `synthetic-check-01` records `whoami` running inside a `checks.run` operation (the later run of a stored check, not the update that stored it) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_synthetic_checks.py::secure_run` |
| Regression test | `services/agent/tests/test_api_synthetic_checks.py` |
| Availability | linux-docker |

**Learning objectives**

- Read an OpenAPI document for the validation an endpoint promises (pattern, type, additionalProperties).
- Use `X-HTTP-Method-Override` to send a documented PATCH as POST, and notice which checks follow the method.
- Store a payload with one request and trigger it with another (second-order injection).
- Explain why a worker must validate stored data where it uses it, not trust an earlier layer.

**Prerequisites**

- curl or any HTTP client (Postman, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client sends `POST /api/v2/checks/102` with `X-HTTP-Method-Override: PATCH` and `{"host": "127.0.0.1 22;whoami #"}`.
2. The override middleware routes it as PATCH but keeps the wire method POST; the schema check runs only when the wire method is PATCH, so it is skipped.
3. `update_synthetic_check()` forwards the host to `synthetic-check-01`; `vulnerable_update()` stores it in `checks/checks.json`.
4. Later, `POST /api/v2/checks/102/run` calls `vulnerable_run()`, which formats `nc -z -w 2 {host} {port}` and runs it with `/bin/sh -c`.

**Root cause.** Validation is tied to one way of reaching the operation (the documented method) instead of to the data, and the runner trusts what it stored because "the API already validated it". Any second path to the same update — a method override, an import, an older API version — then stores unchecked input that a later operation executes.

**Remediation**

- Validate the request body in the operation itself, whatever method or route delivered it.
- Validate stored values again where they are used; stored data is still user input.
- Run nc (or a native socket connect) with an argument list and `--`, never through a shell.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the four synthetic checks (101-104); the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-check-method-override/walkthrough.md`](../labs/rest-check-method-override/walkthrough.md)

<a id="rest-batch-dns-blind"></a>
## 22. Automation API: a lookup queued through the batch endpoint

`rest-batch-dns-blind` · REST API · Blind command injection · **Advanced** · CWE-78, CWE-20

`POST /api/v2/dns/lookups` asks a resolver worker to look a name up and answers only `202 accepted`. The route checks the name against its OpenAPI schema, but `POST /api/v2/batch` runs the same lookup service directly for each call in the batch, without the route's check. A name sent through the batch is pasted into an `nslookup` command line for /bin/sh; nothing the shell prints comes back, so the only signal is how long the request takes.

**Objective:** Through the batch endpoint, make `batch-api-01` run an injected `sleep` of at least 4 seconds during a DNS lookup, and observe the delay in the API response time.

| | |
|---|---|
| Feature | Automation API — DNS lookups and batch requests (`POST /api/v2/batch (sub-request POST /v2/dns/lookups)`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | requests[].body.name (JSON body) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apibatch` (batch-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `batch-api-01` records `sleep` with a total duration of at least 4 seconds during a `dns.lookup` operation, and that lookup took at least 4 seconds (the delay was observable in the API response), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_dns_batch.py::secure_lookup` |
| Regression test | `services/agent/tests/test_api_dns_batch.py` |
| Availability | linux-docker |

**Learning objectives**

- Find a batch endpoint in an OpenAPI document and wrap another operation's call in it.
- Recognise that a check living on one route does not protect the service behind it.
- Confirm blind command execution through response time when the API returns no output.
- Explain why validating in the service (and running nslookup without a shell) closes every path to it.

**Prerequisites**

- curl or any HTTP client (Postman, Burp Suite), and a way to time a request (`time`, `curl -w`).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client sends `POST /api/v2/batch` with `{"requests": [{"method": "POST", "path": "/v2/dns/lookups", "body": {"name": "db-01.nexaops.internal;sleep 5"}}]}`.
2. The batch body is checked against the batch schema, in which `body` is any object; the lookup's own schema is not applied.
3. `batch_requests()` finds `queue_lookup()` in its table of batchable calls and calls it with the sub-request body.
4. `queue_lookup()` forwards the name to `batch-api-01`; `vulnerable_lookup()` formats `nslookup -type=A {name}` and runs it with `/bin/sh -c`.

**Root cause.** Input validation lives in the HTTP route instead of in the operation, and the batch endpoint reaches the operation without going through that route. The worker trusts the name because "the API checks it", and pastes it into a shell command line.

**Remediation**

- Validate in the service every route calls (or route batched calls through the same validation).
- Validate again in the worker: a host name or IP address, full match, and an allowlist for the record type.
- Run nslookup with an argument list, never through a shell.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-batch-dns-blind/walkthrough.md`](../labs/rest-batch-dns-blind/walkthrough.md)

<a id="soap-agent-ping-wsdl"></a>
## 23. Legacy agent service: reading the WSDL to ping a host

`soap-agent-ping-wsdl` · SOAP API · Basic command injection · **Beginner** · CWE-78

The older NexaOps monitoring agents, and the integration scripts written for them, still talk to a SOAP service. `AgentDiagnostics` has one operation, `PingHost(hostName, count)`, and no page in NexaOps calls it: the only documentation is its WSDL. The probe pastes `hostName` into a ping command line for /bin/sh and returns every output line in the SOAP response.

**Objective:** Make the monitoring-agent probe `legacy-agent-01` execute `whoami` through `PingHost`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — AgentDiagnostics (`POST /soap/AgentDiagnostics (PingHost)`) |
| API | SOAP · entry point `/soap/AgentDiagnostics?wsdl` |
| Vulnerable parameter | hostName (PingHost body element) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapping` (legacy-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `legacy-agent-01` records `whoami` running inside a `soap.ping` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_agent_ping.py::secure_ping` |
| Regression test | `services/agent/tests/test_api_soap_ping.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a WSDL: find the operation, its target namespace, its parameters and its soapAction.
- Build a SOAP 1.1 envelope by hand, with a WS-Security UsernameToken header, and send it with curl.
- Put a command separator inside an XML element and read the extra command's output in the response.
- Explain why validating the host and running ping with an argument vector removes the bug.

**Prerequisites**

- Lab 1 (command separators) and lab 14 (your API key).
- curl or any HTTP client that can POST a raw body (SoapUI, Postman, Burp Suite).

**Source to sink**

1. The client POSTs a SOAP 1.1 envelope to `/soap/AgentDiagnostics` whose body is `<PingHost><hostName>127.0.0.1;whoami</hostName></PingHost>`.
2. NexaOps parses the envelope (no DTDs, no entities), authenticates the UsernameToken and dispatches on the body element `PingHost`.
3. `ping_host()` reads the text of `<hostName>` and forwards it unchanged to `legacy-agent-01` as a `soap.ping` operation.
4. `vulnerable_ping()` formats `ping -c {count} -W 2 {hostName}` and `ctx.shell()` runs it with `/bin/sh -c`.

**Root cause.** A value from a SOAP body is treated as trusted text and concatenated into a shell command line. XML is only the transport: the element's text reaches the application exactly as the client wrote it, separators included.

**Remediation**

- Validate every SOAP parameter on the server as strictly as a form field: here, an IP address or host name.
- Run ping with an argument list (no shell) and put `--` before the host.
- Declare the restriction in the WSDL's schema (an `xsd:pattern`), and enforce it in the service, not only in clients.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-agent-ping-wsdl/walkthrough.md`](../labs/soap-agent-ping-wsdl/walkthrough.md)

<a id="soap-history-export-soapaction"></a>
## 24. Legacy agent service: an export behind its SOAPAction

`soap-history-export-soapaction` · SOAP API · Output redirection · **Beginner** · CWE-78, CWE-73

The `CheckHistory` SOAP service exports a host's availability-check history into an export folder (`ExportHistory`) and hands exported files back (`GetExport`). It routes each request by its `SOAPAction` header, as the agents' original toolkit did, so a correct body with the wrong or no action only earns a fault. On a minimal Alpine worker, `ExportHistory` pastes `fileName` between double quotes after the `>` that writes the export, and the only check is that the name ends in `.txt` or `.csv`.

**Objective:** Make the history service `history-agent-01` write the output of `id` into a file of its export folder, and read that file back with `GetExport`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — CheckHistory (`POST /soap/CheckHistory (SOAPAction ExportHistory, then GetExport)`) |
| API | SOAP · entry point `/soap/CheckHistory?wsdl` |
| Vulnerable parameter | fileName (ExportHistory body element) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soaphistory` (history-agent-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash / shell |
| Completion | `history.download` (GetExport) on `history-agent-01` returns a file from the export folder whose content contains `id` output (`uid=<number>(`), and the audit wrapper recorded `id` running inside a `history.export` operation in vulnerable mode. Typing `uid=...` into a file does not count. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_check_history.py::secure_export` |
| Regression test | `services/agent/tests/test_api_soap_history.py` |
| Availability | linux-docker |

**Learning objectives**

- Find each operation's soapAction in the WSDL binding and send it in the `SOAPAction` header.
- Recognise a service that dispatches on the header rather than on the body element.
- Break out of a double-quoted redirection target and append a command's output to a file the service serves.
- Explain why a suffix check is not validation, and why server-side file writing in Python removes the bug.

**Prerequisites**

- Lab 4 (output redirection) and lab 23 (WSDL, SOAP envelope, UsernameToken).
- curl or any HTTP client that can set the SOAPAction header.

**Source to sink**

1. The client POSTs an envelope with `SOAPAction: "urn:nexaops:agent:history:v1/ExportHistory"` and `<fileName>proof.txt"; id >> "exports/proof.txt</fileName>`.
2. NexaOps picks the operation from the SOAPAction (not from the body element) and forwards `hostName` and `fileName` to `history-agent-01` as `history.export`.
3. `vulnerable_export()` checks only that the name ends in `.txt`, then runs `grep ... | awk ... > "exports/{fileName}"` with BusyBox `sh -c`.
4. The quote closes the redirection target; `id >> "exports/proof.txt"` appends its output to the export.
5. A `GetExport` call (`SOAPAction: .../GetExport`) for `proof.txt` returns the file, `id` output included.

**Root cause.** A client-chosen file name is concatenated into a shell command line as a redirection target. Double quotes and a check on the name's suffix do not stop a quote, `;`, `>>` or `$( )` in the middle of it.

**Remediation**

- Allowlist the whole file name (one plain name, fixed suffixes), not just its ending.
- Write exports from the application (Python), never through a shell redirection built from input.
- Better: let the service choose export names and return them; serve only files it created.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`: the check history and two weekly exports are re-seeded.
- The audit log is cleared. Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-history-export-soapaction/walkthrough.md`](../labs/soap-history-export-soapaction/walkthrough.md)

<a id="soap-config-upload-base64"></a>
## 25. Legacy agent service: a base64 configuration upload

`soap-config-upload-base64` · SOAP API · File-based injection · **Beginner** · CWE-78, CWE-73

Agent configuration files reach the fleet through the `AgentConfig` SOAP service: `UploadConfig` takes a `fileName` and the file itself as `xsd:base64Binary`. The staging service stores the file under that name and runs its staging checks — how many settings it holds and a preview of its first lines — with a command line for /bin/sh in which the name sits between double quotes. The checks' output comes back in the response.

**Objective:** Make the staging service `config-agent-01` execute `id` through the name of a configuration file you upload.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — AgentConfig (`POST /soap/AgentConfig (UploadConfig)`) |
| API | SOAP · entry point `/soap/AgentConfig?wsdl` |
| Vulnerable parameter | fileName (UploadConfig body element) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapconfig` (config-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `config-agent-01` records `id` running inside a `config.upload` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_agent_config.py::secure_upload` |
| Regression test | `services/agent/tests/test_api_soap_config.py` |
| Availability | linux-docker |

**Learning objectives**

- Read WSDL complex types and fill an `xsd:base64Binary` element with a base64-encoded file.
- Recognise that the file name sent beside a file is input that may reach a shell, like a multipart file name.
- Break out of a double-quoted file path in a command line and read the extra command's output.
- Explain why an allowlisted name and checks written in Python remove the bug.

**Prerequisites**

- Lab 5 (file names reaching a shell) and lab 23 (WSDL, SOAP envelope, UsernameToken).
- curl and `base64`, or any SOAP client.

**Source to sink**

1. The client POSTs `UploadConfig` with `<fileName>agent.conf";id;"</fileName>` and the file in `<content>` as base64.
2. NexaOps authenticates the UsernameToken, removes line breaks from the base64 text and forwards `fileName` and `content` unchanged to `config-agent-01` as `config.upload`.
3. `vulnerable_upload()` stores the decoded file under that exact name in `staging/`.
4. It then formats `echo "settings=$(grep -c ... "staging/{fileName}")"; head -n 5 "staging/{fileName}"` and runs it with `/bin/sh -c`.
5. The quote in the name ends the quoted path; `;id;` runs `id`, whose output lands in `<preview>`.

**Root cause.** The name that comes with an uploaded file is pasted into a shell command line. The file itself is base64-encoded and harmless to the shell; the plain-text name beside it is not, and double quotes do not stop a quote, `;`, `$( )` or a backtick inside it.

**Remediation**

- Allowlist file names (one plain name, fixed suffixes) before storing anything.
- Count settings and read previews in the application, never through a command line built from input.
- Store uploads under names the service chooses, and keep the client's name only as metadata.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`: the staging folder is re-seeded with two configuration files.
- The audit log is cleared. Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-config-upload-base64/walkthrough.md`](../labs/soap-config-upload-base64/walkthrough.md)

<a id="soap-wssecurity-created-timing"></a>
## 26. Legacy agent service: a WS-Security timestamp checked by the shell

`soap-wssecurity-created-timing` · SOAP API · Blind command injection · **Intermediate** · CWE-78, CWE-20

The `AgentStatus` SOAP service reports the health of the monitoring agents. Every call carries a WS-Security `UsernameToken` in the SOAP header, and the service refuses replayed requests by checking the token's `wsu:Created` timestamp: the status worker converts it with a `date` command line for /bin/sh. The timestamp is a header field nobody thinks of as input, and nothing the shell prints comes back — only the agent status, or a fault saying the token expired — so the only signal is how long the call takes.

**Objective:** Make the status worker `auth-agent-01` run an injected `sleep` of at least 4 seconds through the `wsu:Created` timestamp of a SOAP request, and observe the delay in the response time.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — AgentStatus (`POST /soap/AgentStatus (GetAgentStatus, ListAgents)`) |
| API | SOAP · entry point `/soap/AgentStatus?wsdl` |
| Vulnerable parameter | wsu:Created (WS-Security UsernameToken, SOAP header) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapauth` (auth-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `auth-agent-01` records `sleep` with a total duration of at least 4 seconds during a `status.get` or `status.list` operation, and that operation took at least 4 seconds (the delay was observable in the SOAP response time), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_agent_status.py::secure_get` |
| Regression test | `services/agent/tests/test_api_soap_status.py` |
| Availability | linux-docker |

**Learning objectives**

- Read the security requirements a WSDL documents and build a WS-Security `UsernameToken` with `wsu:Created`.
- Treat SOAP header fields (security tokens, timestamps, message ids) as input, like body parameters.
- Confirm blind command execution through response time when the service returns no command output.
- Explain why parsing the timestamp as data, with a strict pattern and a date library, removes the bug.

**Prerequisites**

- Lab 3 (time-based blind injection) and lab 23 (WSDL, SOAP envelope, UsernameToken).
- curl or any HTTP client (SoapUI, Postman, Burp Suite), and a way to time a request (`time`, `curl -w`).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts a `GetAgentStatus` envelope whose `wsse:UsernameToken` carries `<wsu:Created>$(sleep 5)2026-12-03T08:00:00Z</wsu:Created>`.
2. NexaOps' SOAP layer reads the UsernameToken, checks the user name and API key, and keeps `created` as sent.
3. `get_agent_status()` forwards `created` with the agent name to `auth-agent-01` as a `status.get` operation.
4. `_vulnerable_token()` formats `date -u -d "{created}" +%s` and `ctx.shell()` runs it with `/bin/sh -c`; the command substitution runs `sleep 5` before `date` reads the rest.
5. Only `fresh` or `expired` comes back from the check, so the delay is the only trace in the response.

**Root cause.** A protocol field is handed to a shell to be parsed, because `date -d` "understands every format". Header fields are attacker-controlled exactly like body fields, and a timestamp check that runs before the request is trusted still runs on untrusted data.

**Remediation**

- Parse timestamps with a date library and a strict format (RFC 3339 / xsd:dateTime in UTC), never with a program.
- Validate every SOAP header field you use (Created, Nonce, MessageID) as strictly as body parameters.
- When a program must run, pass values as arguments of an argument vector, never inside a shell command line.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the five monitoring agents; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-wssecurity-created-timing/walkthrough.md`](../labs/soap-wssecurity-created-timing/walkthrough.md)

<a id="soap-maintenance-note-charref"></a>
## 27. Legacy agent service: a maintenance note past the XML filter

`soap-maintenance-note-charref` · SOAP API · Second-order injection · **Intermediate** · CWE-78, CWE-116, CWE-180

Change-management tools book maintenance windows through the `MaintenanceWindows` SOAP service: `ScheduleWindow` stores a host, a start time and a note for the on-call engineer, and `RunWindow` opens the window later and pages the note. An "XML threat protection" rule screens the raw request body for shell characters, but it skips escaped content — character references and CDATA sections — which the XML parser decodes after the rule has run. The decoded note is stored as sent and pasted into a `printf` command line for /bin/sh when the window opens.

**Objective:** Book a maintenance window whose note makes `maint-agent-02` execute `whoami` when the window is opened later with `RunWindow`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — MaintenanceWindows (`POST /soap/MaintenanceWindows (ScheduleWindow stores, RunWindow executes)`) |
| API | SOAP · entry point `/soap/MaintenanceWindows?wsdl` |
| Vulnerable parameter | note (ScheduleWindow body element) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapmaint` (maint-agent-02) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `maint-agent-02` records `whoami` running inside a `maintenance.run` operation (the later opening of a stored window, not the ScheduleWindow call that stored it) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_maintenance_windows.py::secure_run` |
| Regression test | `services/agent/tests/test_api_soap_maintenance.py` |
| Availability | linux-docker |

**Learning objectives**

- Recognise a filter that inspects the raw XML body, and why it sees something different from the application.
- Encode shell characters as XML character references (`&#x3b;`, `&#x24;`) or wrap them in a CDATA section.
- Store a payload with one SOAP operation and trigger it with another (second-order injection).
- Explain why validating the decoded value where it is used, and building the line without a shell, fixes it.

**Prerequisites**

- Lab 8 (second-order injection) and lab 23 (WSDL, SOAP envelope, UsernameToken).
- curl or any HTTP client (SoapUI, Postman, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `ScheduleWindow` with `<note>x"&#x3b;whoami&#x3b;"</note>`.
2. `threat_protection()` removes references and CDATA sections from the raw bytes before looking for `;`, `|`, `&&`, backticks and `$(`: it finds none.
3. defusedxml parses the envelope; the character references decode, so `call.text("note")` is `x";whoami;"`.
4. `schedule_window()` forwards the note to `maint-agent-02`; `vulnerable_schedule()` stores it as sent in `maintenance/windows.json`.
5. Later, `RunWindow` calls `vulnerable_run()`, which formats `printf "%s\n" "Maintenance … (60 min): {note}"` and runs it with `/bin/sh -c`.

**Root cause.** Two layers see two different strings: the filter checks the encoded bytes, the application uses the decoded text. Any encoding the parser undoes after the check (character references, entity references, CDATA) walks past it. Behind the filter, the worker trusts the stored note and builds a shell command from it.

**Remediation**

- Validate values after parsing, on the decoded text the application will use — never on the raw request.
- Validate stored values again where they are used; stored data is still user input.
- Build notifications in code (or pass the text as one argument of an argument vector), never through a shell.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the three booked windows (1001-1003) and an empty pager outbox; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-maintenance-note-charref/walkthrough.md`](../labs/soap-maintenance-note-charref/walkthrough.md)

<a id="soap-bundle-options-array"></a>
## 28. Legacy agent service: an array of extract options

`soap-bundle-options-array` · SOAP API · Argument injection · **Intermediate** · CWE-78, CWE-88

The `AgentBundles` SOAP service restores monitoring-agent configuration bundles. `RestoreBundle` takes the bundle name and an `ArrayOfString` of extra extract options, documented for things like `--strip-components=1`. The bundle worker runs tar with an argument vector — no shell — and its only check is that every item starts with `-`. Each item becomes one tar option, and GNU tar has options that run a program.

**Objective:** Make the bundle worker `bundle-agent-01` execute `id` through the options array of a `RestoreBundle` call.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — AgentBundles (`POST /soap/AgentBundles (RestoreBundle)`) |
| API | SOAP · entry point `/soap/AgentBundles?wsdl` |
| Vulnerable parameter | options (ArrayOfString, one item per option) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapbundle` (bundle-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with GNU tar 1.35, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector; tar --to-command runs its command via /bin/sh (dash) / argv |
| Completion | The audit wrapper on `bundle-agent-01` records `id` running inside a `bundles.restore` operation (started by tar) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_agent_bundles.py::secure_restore` |
| Regression test | `services/agent/tests/test_api_soap_bundles.py` |
| Availability | linux-docker |

**Learning objectives**

- Read an `ArrayOfString` type in a WSDL and send several values as `<item>` elements.
- Recognise that an argument vector stops shell injection but not option (argument) injection.
- Find the options of a common tool that run programs (`--to-command`, `--checkpoint-action=exec`).
- Explain why an allowlist of options, not a leading-dash check, is the fix.

**Prerequisites**

- Lab 7 (file names that become tar options) and lab 23 (WSDL, SOAP envelope, UsernameToken).
- curl or any HTTP client (SoapUI, Postman, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `RestoreBundle` with `<bundleName>fra1-mon-01-config.tar</bundleName>` and `<options><item>--to-command=id</item></options>`.
2. NexaOps' SOAP layer reads the array with `call.items("options")`: `["--to-command=id"]`.
3. `restore_bundle()` forwards the bundle name and the list to `bundle-agent-01` as a `bundles.restore` operation.
4. `vulnerable_restore()` checks that every item starts with `-` and runs `["tar", "-xf", "bundles/fra1-mon-01-config.tar", "-C", "restore/fra1-mon-01-config", "--to-command=id"]` with execve().
5. tar pipes each archive member to `sh -c id` instead of writing it; `id` prints once per file.

**Root cause.** The worker validates the shape of the values (they look like options) instead of their meaning (which options are allowed). Running without a shell removes shell metacharacters from the picture, but every argument a caller controls is still interpreted by the program itself.

**Remediation**

- Accept options from an allowlist, with their values validated (here: a strip depth of 0-3).
- Better still, expose the features as typed parameters (stripComponents: int, keepExisting: boolean) and build the argument vector in code.
- Use a library instead of the program where possible (Python's tarfile with a safe extraction filter).

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the three configuration bundles and an empty restore area; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-bundle-options-array/walkthrough.md`](../labs/soap-bundle-options-array/walkthrough.md)

<a id="soap-health-threshold-bash"></a>
## 29. Legacy agent service: a SOAP 1.2 threshold that bash evaluates

`soap-health-threshold-bash` · SOAP API · Environment-specific behaviour · **Advanced** · CWE-78, CWE-95, CWE-1287

The service health agent answers `/soap/ServiceHealth`, a SOAP 1.2-only service: a SOAP 1.1 envelope gets a VersionMismatch fault. `CheckRestarts(serviceName, maxRestarts)` asks whether a watched service restarted more often in the last hour than allowed. The agent no longer builds command lines — it starts its check script with an argument list — but the script is bash and compares `[[ $count -gt $max ]]`. bash evaluates both operands as arithmetic, and an array subscript inside arithmetic is expanded first, so `x[$(whoami)]` runs a command although no shell ever parses the value as a command line. dash would only answer "Illegal number".

**Objective:** Make the service health agent `health-agent-01` execute `whoami` through the `maxRestarts` value of `CheckRestarts`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — service restart checks (`POST /soap/ServiceHealth (CheckRestarts, SOAP 1.2)`) |
| API | SOAP · entry point `/soap/ServiceHealth?wsdl` |
| Vulnerable parameter | maxRestarts (SOAP body) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soaphealth` (health-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | no command line: execve() of bash scripts/restart-check.sh SERVICE MAX; the script compares with [[ $count -gt $max ]] (GNU bash 5.2) / argv |
| Completion | The audit wrapper on `health-agent-01` records `whoami` running inside a `health.restarts` operation (a CheckRestarts call) while the agent uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_service_health.py::secure_check` |
| Regression test | `services/agent/tests/test_api_soap_health.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a WSDL's SOAP 1.2 binding and build a SOAP 1.2 request: the 2003/05 envelope namespace and `application/soap+xml; action=…` instead of `SOAPAction`.
- Recognise a VersionMismatch fault and what it says about the expected envelope.
- Notice that a WSDL type (`xsd:int`) is documentation unless the server enforces it.
- Explain why bash's arithmetic contexts (`[[ -gt ]]`, `(( ))`, `$(( ))`, `let`, `declare -i`) run code from an array subscript such as `x[$(cmd)]`, even when the value arrives as one argument.
- Show that the same value is harmless in dash's `[ -gt ]`, and why only a digits-only check before any arithmetic removes the bug.

**Prerequisites**

- Lab 23 (calling a SOAP service from its WSDL). docs/linux-shell-behavior.md compares dash and bash.
- curl or any HTTP client (SoapUI, Postman), and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts a SOAP 1.2 envelope to `/soap/ServiceHealth` with `action="urn:nexaops:agent:health:v1/CheckRestarts"`, `<serviceName>rabbitmq-server</serviceName>` and `<maxRestarts>x[$(whoami)]</maxRestarts>`.
2. NexaOps checks the version (1.2 only), parses the envelope with defusedxml, authenticates the UsernameToken and forwards both values to `health-agent-01` as `health.restarts`. The WSDL says `xsd:int`; nothing checks it.
3. `vulnerable_check()` checks the service name against the watched services and starts `["bash", "scripts/restart-check.sh", service, max]` — an argument list, no command line.
4. The script runs `[[ $count -gt $max ]]`: bash evaluates `$max` as an arithmetic expression, expands the subscript of `x[$(whoami)]` and runs `whoami`.

**Root cause.** A value that should be a number reaches a bash arithmetic context unchecked. Passing it as a separate argument protects it from command-line parsing, not from bash's arithmetic evaluation, which expands array subscripts — command substitution included — before it computes anything.

**Remediation**

- Check numbers as numbers at the boundary: a full-match `^[0-9]{1,4}$` (or `int()`), then use the parsed integer.
- Do the comparison in the application, or in a POSIX `[ -gt ]` that only accepts integers.
- Enforce the WSDL's types server-side; a schema nobody validates protects nothing.
- Know which shell runs your scripts: `[[ ]]`, `(( ))`, `let` and `declare -i` evaluate their operands in bash and ksh.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the check script, the restart log and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-health-threshold-bash/walkthrough.md`](../labs/soap-health-threshold-bash/walkthrough.md)

<a id="soap-check-script-fault-oracle"></a>
## 30. Legacy agent service: faults that leak the error stream

`soap-check-script-fault-oracle` · SOAP API · Blind command injection · **Advanced** · CWE-78, CWE-209

`/soap/CheckScripts` validates a monitoring check before it is scheduled: `ValidateCheck(checkName, arguments)` makes the agent run the check script once through /bin/sh with the arguments pasted into the command line. The check's standard output is thrown away — a valid check answers only `valid=true` — so the injection is blind. But a failing check is answered with a SOAP fault whose `<detail>` carries the last lines of its error stream.

**Objective:** Read the check-script signing key of `scripts-agent-01` (`conf/scripts-signing.key`) through `ValidateCheck`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — check script validation (`POST /soap/CheckScripts (ValidateCheck)`) |
| API | SOAP · entry point `/soap/CheckScripts?wsdl` |
| Vulnerable parameter | arguments (SOAP body) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapscripts` (scripts-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A `checks.validate` result from `scripts-agent-01` — the error lines NexaOps returns in the fault — contains the current signing key (`csk-…`, rotated on every reset) while the agent uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_check_scripts.py::secure_validate` |
| Regression test | `services/agent/tests/test_api_soap_scripts.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a WSDL's fault messages and recognise a SOAP fault `<detail>` as an output channel.
- Tell a blind injection (no output) from one with a side channel: exit status and error stream.
- Redirect a command's output to standard error (`>&2`) and force a failure (`exit 3`) so the fault carries it.
- Explain why returning a tool's raw error stream to API clients turns a blind injection into a visible one.

**Prerequisites**

- Lab 3 (blind injection) and lab 23 (calling a SOAP service from its WSDL).
- curl or any HTTP client (SoapUI, Postman), and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `ValidateCheck` to `/soap/CheckScripts` with `<checkName>log-errors</checkName>` and `<arguments>application.log 5; cat conf/scripts-signing.key >&amp;2; exit 3</arguments>`.
2. NexaOps parses the envelope with defusedxml (`&amp;` becomes `&`), authenticates the UsernameToken and forwards both values to `scripts-agent-01` as `checks.validate`.
3. `vulnerable_validate()` checks the name against the installed checks, then formats `exec >/dev/null; sh checks/log-errors.sh {arguments}` and `ctx.shell()` runs it with `/bin/sh -c`.
4. dash runs the check, then `cat` with its output on standard error, then `exit 3`; the agent returns the last error lines because the exit status is not 0.
5. NexaOps answers with a `soap:Server` fault: `Check log-errors failed validation (exit status 3).`, with the key in `<detail><message>`.

**Root cause.** Request data is pasted into a shell command line, and the failure path returns the command's raw error stream to the caller. Discarding standard output hides the result of a normal command, not the result of one that writes to standard error.

**Remediation**

- Run check scripts with an argument vector and validate each argument against an allowlist.
- Return fixed fault messages; keep tool error output in server-side logs.
- Treat every response channel — faults, error details, timing, status codes — as output when you reason about blind injection.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`, re-install the check scripts and their logs, and generate a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-check-script-fault-oracle/walkthrough.md`](../labs/soap-check-script-fault-oracle/walkthrough.md)

<a id="graphql-dns-introspection"></a>
## 31. Ops console GraphQL: a lookup found by introspection

`graphql-dns-introspection` · GraphQL API · Basic command injection · **Beginner** · CWE-78

The NexaOps ops console talks to a GraphQL backend at `/graphql`. Its schema is open to introspection, and it holds a field that no console page ever calls: `dnsLookup(name, type)`, kept for the runbook tooling. The resolver node pastes `name` into an nslookup command line for /bin/sh and returns every output line as an answer.

**Objective:** Find the unused `dnsLookup` field by introspection and make the resolver `dns-gql-01` execute `whoami` through it.

| | |
|---|---|
| Feature | Ops console GraphQL — dnsLookup (`POST /graphql (Query.dnsLookup)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | name (dnsLookup argument) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqldns` (dns-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `dns-gql-01` records `whoami` running inside a `gql.dns` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_dns_lookup.py::secure_lookup` |
| Regression test | `services/agent/tests/test_api_gql_dns.py` |
| Availability | linux-docker |

**Learning objectives**

- Send GraphQL queries with curl: a JSON body with `query` (and `variables`), and an API key.
- Run an introspection query and find the fields and arguments a client never uses.
- Put a command separator in a field argument and read the extra command's output in the response.
- Explain why validating the name and running nslookup with an argument vector removes the bug.

**Prerequisites**

- Lab 1 (command separators) and lab 14 (your API key).
- curl, or a GraphQL client that can send a Bearer header (Altair, Insomnia, Postman, Burp Suite).

**Source to sink**

1. The client POSTs `{"query": "{ dnsLookup(name: \"db-01.nexaops.internal;whoami\") { answers } }"}` to `/graphql` with its API key.
2. graphql-core parses and validates the document against the console schema; `name` is a `String!`, so any text is valid.
3. `_dns_lookup()` forwards `name` and `type` unchanged to `dns-gql-01` as a `gql.dns` operation.
4. `vulnerable_lookup()` formats `nslookup -type={type} {name}` and `ctx.shell()` runs it with `/bin/sh -c`.

**Root cause.** A GraphQL argument is treated as trusted text and concatenated into a shell command line. A field that no page uses is still part of the public schema: introspection shows it to anyone with a key, and its resolver runs.

**Remediation**

- Validate every argument on the server: here, a host name or IP address, full match, and a record-type list.
- Run nslookup with an argument list (no shell), or use the platform resolver library instead of a program.
- Remove fields nobody uses from the schema, and keep introspection to the tooling that needs it.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-dns-introspection/walkthrough.md`](../labs/graphql-dns-introspection/walkthrough.md)

<a id="graphql-inventory-export-mutation"></a>
## 32. Ops console GraphQL: an export mutation and its file

`graphql-inventory-export-mutation` · GraphQL API · Output redirection · **Beginner** · CWE-78, CWE-73

The ops console GraphQL backend has a mutation, `exportInventory(site, fileName)`, that writes a site's server inventory as CSV for the CMDB sync, and a query, `exportedFile(name)`, that returns any file of the export folder. The export node runs BusyBox ash and pastes `fileName` between double quotes after a `>` redirection. The mutation itself never shows command output, but the query reads back whatever lands in that folder.

**Objective:** Make the export node `export-gql-01` write the output of `id` into a file in its export folder with the `exportInventory` mutation, and read that file back with the `exportedFile` query.

| | |
|---|---|
| Feature | Ops console GraphQL — inventory exports (`POST /graphql (Mutation.exportInventory, Query.exportedFile)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | fileName (exportInventory argument) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlexport` (export-gql-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash / shell |
| Completion | `exportedFile` returns a file of the export folder that holds `id` output, and the audit wrapper on `export-gql-01` recorded `id` running inside an `inventory.export` operation while the worker used its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_inventory_export.py::secure_export` |
| Regression test | `services/agent/tests/test_api_gql_export.py` |
| Availability | linux-docker |

**Learning objectives**

- Tell GraphQL queries from mutations, and send a mutation with variables in a POST body.
- Chain two operations: one that changes state on the server, one that reads the result back.
- Close a double-quoted file name, start a second command and redirect its output into a served folder.
- Explain why an allowlisted file name written by the application (not a shell) removes the bug.

**Prerequisites**

- Lab 4 (output redirection) and lab 31 (GraphQL requests with your API key).
- curl or any GraphQL client.

**Source to sink**

1. The client POSTs `mutation($f: String!) { exportInventory(site: "FRA1", fileName: $f) { fileName } }` with `{"f": "fra1.csv\"; id > \"exports/proof.csv"}`.
2. graphql-core validates the document; `fileName` is a `String!`, so any text is valid.
3. `_export_inventory()` forwards `site` and `fileName` unchanged to `export-gql-01` as an `inventory.export` operation.
4. `vulnerable_export()` checks only that the name ends in `.csv`, formats `(head …; grep …) > "exports/{fileName}"` and `ctx.shell()` runs it with BusyBox ash.
5. `exportedFile(name: "proof.csv")` reads `exports/proof.csv` and returns its text.

**Root cause.** A file name from a GraphQL argument is concatenated into a shell command line as a redirection target. Double quotes are only text to the attacker: one more quote closes them, and everything after it is shell syntax.

**Remediation**

- Never build file names into a command line: write files from the application's own code.
- Allow only plain file names (a strict pattern, full match, no path separators) for anything that becomes a file.
- Check suffixes as part of a full-match pattern, not with an `endswith()` that ignores the rest of the string.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it (inventory data and two seeded exports); the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-inventory-export-mutation/walkthrough.md`](../labs/graphql-inventory-export-mutation/walkthrough.md)

<a id="graphql-archive-scalar-variables"></a>
## 33. Ops console GraphQL: a custom scalar trusted in variables

`graphql-archive-scalar-variables` · GraphQL API · File-based injection · **Intermediate** · CWE-78, CWE-20

The ops console GraphQL backend shows compressed daily log archives with `archiveInfo(name: ArchiveName!)`. `ArchiveName` is a custom scalar that only lets plain `*.gz` file names through, so the archive node trusts the name and pastes it between double quotes into `gzip -l` for /bin/sh. But the scalar checks a name only when it is written into the query document: a name sent as a JSON variable goes through a different code path that only checks it is a string.

**Objective:** Make the archive node `archive-gql-01` execute `id` through `archiveInfo`, getting past the `ArchiveName` scalar.

| | |
|---|---|
| Feature | Ops console GraphQL — log archives (`POST /graphql (Query.archiveInfo)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | name (archiveInfo argument, ArchiveName scalar, sent as a variable) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlarchive` (archive-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `archive-gql-01` records `id` running inside an `archives.info` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_archive_scalar.py::secure_info` |
| Regression test | `services/agent/tests/test_api_gql_archive.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a custom scalar in the schema and find where it is used.
- Explain the two ways a scalar gets its value: a literal in the document (parse_literal) and a JSON variable (parse_value).
- Send the same value both ways and see which one is checked.
- Break out of a double-quoted file name in a gzip command line and run a second command.
- Explain why the node must validate the name itself, against the archives it really has.

**Prerequisites**

- Lab 5 (file names reaching a shell) and lab 31 (GraphQL requests with your API key).
- curl or any GraphQL client that sends variables.

**Source to sink**

1. The client POSTs `query($n: ArchiveName!) { archiveInfo(name: $n) { listing } }` with `{"n": "x$(id).gz"}`.
2. graphql-core validates the document: there is no literal to check, only a variable of the right type.
3. Variable coercion calls `ArchiveName.parse_value()`, which only checks that the JSON value is a string.
4. `_archive_info()` forwards `name` unchanged to `archive-gql-01` as an `archives.info` operation.
5. `vulnerable_info()` formats `gzip -l "archives/{name}"` and `ctx.shell()` runs it with `/bin/sh -c`; `$(id)` runs inside the double quotes.

**Root cause.** The security check lives in only one of the scalar's two parsers, and the node behind it trusts that check instead of validating the value where it is used, in a shell command line.

**Remediation**

- Validate in both `parse_literal` and `parse_value` (and `serialize`) of a custom scalar — one function used by all three.
- Validate again where the value is used: here, the name must be one of the archives on disk.
- Read archive metadata with a library, or run gzip with an argument list, never through a shell.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it (21 daily log archives); the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-archive-scalar-variables/walkthrough.md`](../labs/graphql-archive-scalar-variables/walkthrough.md)

<a id="graphql-port-check-aliases"></a>
## 34. Ops console GraphQL: many port checks in one request

`graphql-port-check-aliases` · GraphQL API · Blind command injection · **Intermediate** · CWE-78, CWE-799

The ops console GraphQL answers `portOpen(host, port)` with true or false: the worker pastes the host into an `nc -z` command line for /bin/sh and reports only whether the command succeeded. That one bit is enough to read a file the API never shows — the six-digit maintenance PIN — one yes/no question at a time. Port checks are rate limited to 10 requests a minute per API key, but the limit counts HTTP requests, not checks: GraphQL aliases put dozens of `portOpen` questions into a single request.

**Objective:** Recover the maintenance PIN of `portcheck-gql-01` from `portOpen` answers and open a maintenance session with `unlockMaintenance(pin)`.

| | |
|---|---|
| Feature | Ops console GraphQL — port checks and the maintenance switch (`POST /graphql (Query.portOpen, Mutation.unlockMaintenance)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | host (portOpen argument) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlports` (portcheck-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with OpenBSD netcat, dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | `unlockMaintenance` is called with the correct maintenance PIN of `portcheck-gql-01` — a value rotated on every reset and never returned by NexaOps — while the worker uses its vulnerable implementation. Five wrong PINs lock the switch until the next reset, in both modes, so guessing does not work. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_port_checks.py::secure_check` |
| Regression test | `services/agent/tests/test_api_gql_ports.py` |
| Availability | linux-docker |

**Learning objectives**

- Use GraphQL aliases to run the same field many times, with different arguments, in one request.
- Recognise a rate limit that counts requests instead of the work a request asks for.
- Turn a true/false answer into a data channel: ask one yes/no question per alias (blind, boolean-based).
- Explain why validating the host and running nc with an argument vector closes the oracle.

**Prerequisites**

- Lab 3 or 9 (blind command injection) and lab 31 (introspection) help.
- curl, or Python 3 for the extraction script.
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts one GraphQL query with many aliases, e.g. `d7: portOpen(host: ";grep -q ^..7 conf/maintenance.pin #", port: 22)`.
2. `rate_limit()` counts the request once (10 a minute per key), however many `portOpen` fields it holds.
3. graphql-core resolves every alias; `_port_open()` forwards each host to `portcheck-gql-01` as a `ports.check` operation.
4. `vulnerable_check()` formats `nc -z -w 1 {host} {port}` and `ctx.shell()` runs it with `/bin/sh -c`; the answer is `open` = exit status 0.
5. The injected `grep -q` decides the exit status, so each alias answers one question about the PIN; `unlockMaintenance(pin)` then proves it.

**Root cause.** A value from the API is concatenated into a shell command line. Returning only a boolean does not make that safe: the attacker controls which command's exit status the boolean reports. The rate limit meant to slow such probing counts HTTP requests, but GraphQL aliases and batches put any number of field executions in one.

**Remediation**

- Validate the host (IP address or host name, full match) and run nc as an argument vector with `--`.
- Rate-limit by cost: count field executions (aliases, batched operations) or use query cost analysis, not requests.
- Cap aliases per request for expensive fields.

**Reset procedure**

- Wipe the worker workspace `/srv/agent`, write a new random six-digit PIN to `conf/maintenance.pin` and clear the failed-attempt counter; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-port-check-aliases/walkthrough.md`](../labs/graphql-port-check-aliases/walkthrough.md)

<a id="graphql-maintenance-input-object"></a>
## 35. Ops console GraphQL: a nested input object run later

`graphql-maintenance-input-object` · GraphQL API · Second-order injection · **Intermediate** · CWE-78, CWE-20

The ops console queues maintenance requests with `scheduleMaintenance(input: {...})`, an input object that nests the host, a `window` object and a `notify` object with the channel and the message for the host's owners. NexaOps checks the host against the inventory and the channel is an enum, but the message deep inside the input is queued as sent. `runMaintenanceQueue` announces the queue later: the worker pastes each message into a `printf` command line for bash, inside double quotes.

**Objective:** Queue a maintenance request whose notification message makes `maint-gql-01` execute `whoami` when the queue is run later with `runMaintenanceQueue`.

| | |
|---|---|
| Feature | Ops console GraphQL — maintenance requests (`POST /graphql (Mutation.scheduleMaintenance stores, Mutation.runMaintenanceQueue executes)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | input.notify.message (scheduleMaintenance input object) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlmaint` (maint-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/bash (GNU bash 5.2) via bash -c / shell |
| Completion | The audit wrapper on `maint-gql-01` records `whoami` running inside a `maintenance.run` operation (the later run of the queue, not the scheduleMaintenance call that stored the request) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_maintenance_queue.py::secure_run` |
| Regression test | `services/agent/tests/test_api_gql_maintenance.py` |
| Availability | linux-docker |

**Learning objectives**

- Read input object types in the schema and build a nested input, as a literal or as a JSON variable.
- Notice which fields of an input object the API validates, and which it only passes on.
- Store a payload with one mutation and trigger it with another (second-order injection).
- Explain why validating the stored message where it is used, and building the line without a shell, fixes it.

**Prerequisites**

- Lab 8 (second-order injection) and lab 31 (introspection) help.
- curl or any HTTP client (Postman, Insomnia, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client sends `scheduleMaintenance(input: $input)` with `notify: {channel: PAGER, message: 'Kernel patching"; whoami #'}` in its variables.
2. graphql-core coerces the nested input; `_schedule()` checks `hostName` against the inventory and forwards the message unchanged to `maint-gql-01`.
3. `vulnerable_schedule()` queues the request as sent in `maintenance/queue.json`.
4. Later, `runMaintenanceQueue` calls `vulnerable_run()`, which formats `printf "%s\n" "[pager] Maintenance … : {message}"` for every queued request.
5. `ctx.shell(…, shell="/bin/bash")` runs the line with `bash -c`; the closing quote in the message ends the string and `whoami` runs.

**Root cause.** The API validates the parts of the input it cares about (the host, the enum) and treats the rest as data to store. The worker that runs the queue later trusts that stored data and builds a shell command from it. The depth of a field inside an input object does not make it any less user input.

**Remediation**

- Validate every field of an input object, however deep, by what it may contain — here, an allowlist for the message.
- Validate stored values again where they are used; stored data is still user input.
- Build notifications in code (or pass the text as one argument of an argument vector), never through a shell.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the maintenance queue (request 500 sent, 501 and 502 queued) and empty channel outboxes; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-maintenance-input-object/walkthrough.md`](../labs/graphql-maintenance-input-object/walkthrough.md)

<a id="graphql-host-logfiles-nested-args"></a>
## 36. Ops console GraphQL: arguments on a nested field

`graphql-host-logfiles-nested-args` · GraphQL API · Argument injection · **Advanced** · CWE-78, CWE-88

The ops console shows a host's log files with `host(name) { logFiles(namePattern) }`. NexaOps runs an argument check before host and log file lookups — no value may start with `-` or contain whitespace — but the check only reads the arguments of top-level fields, and `logFiles` is nested inside `host`. The worker splits the pattern on spaces and passes every word to `find` as an argument: no shell is involved, yet find's own expression language has actions, and `-exec` runs any program.

**Objective:** Make the log file index `files-gql-01` execute `id` through the `logFiles` field of a host.

| | |
|---|---|
| Feature | Ops console GraphQL — host log files (`POST /graphql (Query.host → Host.logFiles)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | namePattern (argument of the nested Host.logFiles field) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlfiles` (files-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | none — execve() with str.split() arguments (GNU findutils 4.10); find -exec execs the program directly / argv-split |
| Completion | The audit wrapper on `files-gql-01` records `id` running inside a `files.list` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_host_logfiles.py::secure_list` |
| Regression test | `services/agent/tests/test_api_gql_logfiles.py` |
| Availability | linux-docker |

**Learning objectives**

- Find arguments on nested fields in a GraphQL schema, not only on Query and Mutation fields.
- Work out from its behaviour which part of a query an input check inspects, and where it stops looking.
- Inject find actions (`-exec`, `-execdir`) when a value is split into arguments — no shell needed.
- Explain why validating the value where the worker uses it, as one operand of a fixed argument vector, fixes it.

**Prerequisites**

- Lab 6, 7 or 18 (argument injection without a shell) and lab 31 (introspection) help.
- curl or any HTTP client (Postman, Insomnia, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `{ host(name: "web-01") { logFiles(namePattern: "*.log -exec id ;") } }`.
2. `argument_check()` collects string arguments with `string_arguments(…)`, which by default reads top-level fields only: it sees `name`, not `namePattern`.
3. graphql-core resolves `host`, then `_log_files()` forwards the host name and the pattern to `files-gql-01` as a `files.list` operation.
4. `vulnerable_list()` builds `["find", "logs/web-01", "-type", "f", "-name", *pattern.split()]`, so `-exec id ;` become find arguments.
5. find runs `id` once for each matching file; its output comes back as `logFiles` entries.

**Root cause.** The worker turns a free-text value into several program arguments. The gateway check that was meant to stop option-like values covers only the arguments it was written for — the top level of the query — while GraphQL lets any field, at any depth, take arguments.

**Remediation**

- Validate an argument by what it may contain, in the code that uses it, wherever the field sits in the query.
- Pass a pattern as exactly one operand (`-name PATTERN`) of a fixed argument vector; never split user input into arguments.
- If a gateway inspects arguments, walk the whole document — nested fields, fragments, variables, every operation of a batch.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the collected log folders of every inventory host; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-host-logfiles-nested-args/walkthrough.md`](../labs/graphql-host-logfiles-nested-args/walkthrough.md)

<a id="graphql-fleet-suggestions-procfs"></a>
## 37. Fleet GraphQL: a hidden field named by suggestions

`graphql-fleet-suggestions-procfs` · GraphQL API · Environment-specific behaviour · **Advanced** · CWE-78, CWE-526, CWE-209

The fleet gateway's GraphQL endpoint `/graphql/fleet` refuses introspection, but graphql-core still answers a misspelt field with "Did you mean …?". That names an undocumented support field, `agentDiagnostics(probe)`, which pastes the probe name into a command line for /bin/sh on the enrolment gateway `fleet-gql-01`. The site's enrolment token is in no file and not in the gateway's own environment: only the long-running enrolment helper got it, in its environment — and on Linux, procfs shows any process's environment to processes of the same user.

**Objective:** Read the fleet enrolment token (`NEXAOPS_ENROL_TOKEN`) of `fleet-gql-01` through the fleet GraphQL endpoint.

| | |
|---|---|
| Feature | Fleet GraphQL — agent diagnostics (support tooling) (`POST /graphql/fleet (Query.agentDiagnostics)`) |
| API | GraphQL · entry point `/graphql/fleet` |
| Vulnerable parameter | probe (argument of agentDiagnostics) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlfleet` (fleet-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A response of the `fleet.diagnostics` operation on `fleet-gql-01` contains the current enrolment token (rotated on every reset, known to the worker only as a SHA-256 digest) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_fleet_diagnostics.py::secure_diagnostics` |
| Regression test | `services/agent/tests/test_api_gql_fleet.py` |
| Availability | linux-docker |

**Learning objectives**

- Map a GraphQL schema with introspection disabled by reading the server's field and argument suggestions.
- Find and call an undocumented field, and put a payload into its argument through JSON variables.
- Use Linux procfs (`/proc/<pid>/cmdline`, `/proc/<pid>/environ`) to read another process's environment.
- Explain why an allowlisted probe run as an argument vector, and secrets kept out of environments, fix it.

**Prerequisites**

- Lab 31 (GraphQL requests, introspection) and lab 12 (leaked environment).
- curl or any GraphQL client (Altair, Insomnia, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `query($p: String!) { agentDiagnostics(probe: $p) }` to `/graphql/fleet` with `p` set to `x; xargs -0 -n1 < /proc/<pid>/environ #`.
2. graphql-core validates the document (introspection is refused, this field is not) and calls `_agent_diagnostics()`.
3. NexaOps forwards `probe` unchanged to `fleet-gql-01` as a `fleet.diagnostics` operation.
4. `vulnerable_diagnostics()` formats `sh probes/{probe}.sh` and `ctx.shell()` runs it with `/bin/sh -c`; `#` comments out the `.sh` suffix.
5. `xargs` prints the enrolment helper's environment, one variable per line, and the lines come back as the field's value.

**Root cause.** A name taken from the client is pasted into a shell command line. Hiding the field (no documentation, no introspection) did not protect it: GraphQL's suggestions name it. The token's hiding place, a process environment, is readable through procfs by any code running as the same user.

**Remediation**

- Treat every field as public: introspection off and missing documentation are not access control.
- Accept probe names from an allowlist and run the script with an argument vector, never through a shell.
- Turn field suggestions off in production GraphQL servers that hide parts of their schema.
- Do not hand long-lived secrets to processes in their environment; use a file readable only by that service's own user, or a secrets agent.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the four probe scripts; the audit log is cleared.
- Stop the enrolment helper `nxo-enrold` and start a new one with a newly generated enrolment token.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-fleet-suggestions-procfs/walkthrough.md`](../labs/graphql-fleet-suggestions-procfs/walkthrough.md)

<a id="graphql-runbook-batch-second-order"></a>
## 38. Ops console GraphQL: a runbook note in a batched request

`graphql-runbook-batch-second-order` · GraphQL API · Second-order injection · **Advanced** · CWE-78, CWE-179

The ops console keeps operational runbooks: `addRunbookNote` stores a note for the next on-call engineer and `renderRunbook` later prints the runbook with its notes. NexaOps screens note text for shell characters before it reaches the renderer — but the screening was written for one operation per request and reads only the first operation of a batched request (a JSON array). A note sent as the second operation of a batch is stored as sent, and the renderer pastes it into a `printf` command line for /bin/sh when the runbook is rendered.

**Objective:** Store a runbook note that makes `runbook-gql-01` execute `whoami` when the runbook is rendered later with `renderRunbook`.

| | |
|---|---|
| Feature | Ops console GraphQL — runbooks (`POST /graphql (Mutation.addRunbookNote stores, Mutation.renderRunbook executes)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | note (argument of addRunbookNote) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlrunbook` (runbook-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | The audit wrapper on `runbook-gql-01` records `whoami` running inside a `runbook.render` operation (the later rendering of a runbook, not the addRunbookNote call that stored the note) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_runbook_notes.py::secure_render` |
| Regression test | `services/agent/tests/test_api_gql_runbook.py` |
| Availability | linux-docker |

**Learning objectives**

- Send several GraphQL operations in one HTTP request as a JSON array (batching).
- Recognise a request-level check that inspects only part of a batched request.
- Store a payload with one mutation and trigger it with another (second-order injection).
- Explain why validating every operation, and validating where the data is used, fixes it.

**Prerequisites**

- Lab 8 (second-order injection) and lab 31 (GraphQL requests, introspection).
- curl or any HTTP client that can send a JSON array (Burp Suite, Insomnia).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts a JSON array: `{ runbooks { id } }` first, then `addRunbookNote(runbookId: "RB-102", note: $n)` with `n` set to `x"; whoami; "`.
2. `_note_screening()` reads `operations[0]` only; the first operation has no note, so the request passes.
3. graphql-core runs both operations; `_add_note()` forwards the note to `runbook-gql-01`, and `vulnerable_add_note()` stores it as sent in `runbooks/runbooks.json`.
4. Later, `renderRunbook(id: "RB-102")` calls `vulnerable_render()`, which puts every line in double quotes after `printf '%s\n'` and runs it with `/bin/sh -c`.
5. The note closes its quotes; `whoami` runs as a command of its own and its output becomes a line of the rendering.

**Root cause.** The only protection sits in front of the renderer, and it checks less than the server executes: batching was added later, and the screening still reads one operation per request. Behind it, the renderer trusts stored notes and builds a shell command from them.

**Remediation**

- Run request checks on every operation of a batch (or validate inside each resolver, where the arguments are typed and complete).
- Validate stored values again where they are used; stored data is still user input.
- Render text in code (or pass it as one argument of an argument vector), never through a shell.
- Limit or disable batching if clients do not need it.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed runbooks RB-101 to RB-103 with their original notes; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-runbook-batch-second-order/walkthrough.md`](../labs/graphql-runbook-batch-second-order/walkthrough.md)

<a id="rest-tls-probe-unicode-rules"></a>
## 39. Automation API: a TLS probe behind normalising edge rules

`rest-tls-probe-unicode-rules` · REST API · Basic command injection · **Very Hard** · CWE-78, CWE-180, CWE-176, CWE-184

The Automation API can probe a TLS endpoint from the core datacenter before a certificate scan is scheduled, and it shows the probe's output. NexaOps puts an edge rule set in front of the route, like a web application firewall: shell separators, substitutions, redirections, whitespace, command names (even split with quotes) and long values are refused with 403. Internationalised host names are welcome, though — and the order in which NexaOps checks and tidies them decides what the probe finally runs.

**Objective:** Make the TLS probe `tls-api-01` execute `whoami` and return its output, past the edge rule set.

| | |
|---|---|
| Feature | Automation API — TLS endpoint probe (`POST /api/v2/network/tls-probe`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apitls` (tls-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 (nc -vz -w 2 HOST PORT) / shell |
| Completion | The audit wrapper on `tls-api-01` records `whoami` running inside a `tls.probe` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_tls_probe.py::secure_probe` |
| Regression test | `tests/e2e/test_api_lab39.py` |
| Availability | linux-docker |

**Learning objectives**

- Map a rule set from its 403 answers: which characters, words and lengths it refuses, and on which form of the value.
- Fingerprint a transformation the application applies to your input (here Unicode NFKC normalisation) from what it echoes back.
- Use characters that only become shell metacharacters after normalisation (full-width `；` U+FF1B, full-width letters).
- Explain why validation must run on the final, canonical value (CWE-180: validate before canonicalize).

**Prerequisites**

- Lab 14 or 17 (calling the Automation API) and lab 1 (command separators).
- curl or any HTTP client, a way to type or encode Unicode characters, and your NexaOps API key from My account → API access.

**Source to sink**

1. The client sends `POST /api/v2/network/tls-probe` with `{"host": "ｇａｔｅｗａｙ；ｗｈｏａｍｉ；", "port": 8480}` (full-width letters and a full-width semicolon).
2. The edge rule set checks the raw value: no ASCII separator, substitution, redirection or whitespace (NX-932110, NX-932105), no ASCII command name after removing quotes and backslashes (NX-932160), 40 characters at most (NX-920300). It passes.
3. `normalise_host()` applies NFKC and lower case for internationalised names: the value becomes `gateway;whoami;`.
4. `vulnerable_probe()` on `tls-api-01` formats `nc -vz -w 2 gateway;whoami; 8480 2>&1` and runs it with `/bin/sh -c`; dash runs `whoami`.

**Root cause.** The input is checked in one form and used in another. The rule set inspects the raw request; normalisation runs afterwards and turns compatibility characters into the very ASCII characters the rules refuse. The worker trusts the value because "the edge rules checked it", and pastes it into a shell command line.

**Remediation**

- Canonicalise first, validate last: run every check on the exact value that will be used.
- Validate in the worker with an allowlist (IP address or RFC 1123 host name, full match), not a denylist in front of it.
- Run nc with an argument vector and `--`; never through a shell.
- Treat a WAF-style rule set as defence in depth, never as the validation.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it; the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-tls-probe-unicode-rules/walkthrough.md`](../labs/rest-tls-probe-unicode-rules/walkthrough.md)

<a id="rest-metrics-v1-timing-token"></a>
## 40. Automation API: a retired metrics push that only answers in time

`rest-metrics-v1-timing-token` · REST API · Blind command injection · **Very Hard** · CWE-78, CWE-20, CWE-208, CWE-1059

CI pipelines push custom metrics to NexaOps' metrics relay through the Automation API. The current version takes JSON checked against its schema; the version retired in 2025 still answers old exporters in their own text format. A push is fire-and-forget: whatever happens on the relay, the answer is `202 accepted`, with no output and no errors. The relay authenticates upstream with a token NexaOps never shows — but it will tell you whether a token you found is the right one.

**Objective:** Recover the 8-character relay token of `metrics-api-01` (rotated on every reset, never returned by any operation) from the relay's response times, and prove it with `POST /api/v2/metrics/relay-token/verify`.

| | |
|---|---|
| Feature | Automation API — custom metrics and the metrics relay (`POST /api/v2/metrics`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apimetrics` (metrics-api-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash; dedicated worker for this lab |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash (echo "LINE" >> spool/metrics.prom) / shell |
| Completion | `POST /api/v2/metrics/relay-token/verify` is called with the correct relay token of `metrics-api-01` — a value rotated on every reset and never returned by any operation — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_metrics_push.py::secure_push` |
| Regression test | `tests/e2e/test_api_lab40.py` |
| Availability | linux-docker |

**Learning objectives**

- Find a retired API version in its own reference (/api/v1/openapi.json) and speak its content type (text/plain exposition format).
- Confirm execution when nothing comes back but time: calibrate a baseline and a sleep, choose a threshold.
- Turn a one-bit timing oracle into data extraction with a script (bisection over a known alphabet).
- Explain why escaping double quotes does not stop `$( )` inside a double-quoted shell string, and how the relay should write samples instead.

**Prerequisites**

- Labs 18 (a retired API version) and 22 or 26 (time-based blind injection).
- Python 3 (or any scripting language) to automate the requests, and your NexaOps API key from My account → API access.

**Source to sink**

1. The client sends `POST /api/v1/metrics` with `Content-Type: text/plain` and the line `nxo_relay_selftest{site="$(cut -c1 conf/relay.token|grep -q [01234567]&&sleep 2)"} 1`.
2. `legacy_push_metrics()` parses the exposition format (a label value is anything between two double quotes) without the v2 schema and label checks, forwards the sample to `metrics-api-01` and answers `202 {"accepted": 1}` whatever happens.
3. `vulnerable_push()` escapes the double quotes in the line and runs `echo "…" >> spool/metrics.prom` with BusyBox ash: the command substitution in the label value runs, and only the response time shows whether it slept.
4. Bisection over `0-9a-f` reads each of the 8 characters; `relay.verify` with the token completes the lab.

**Root cause.** The relay builds a shell command line out of sample data and relies on escaping one character (`"`) instead of keeping data out of the shell. Inside double quotes, `$( )` and backticks still expand. The label check that would have stopped it lives only in the v2 route, and the retired v1 route still feeds the same relay.

**Remediation**

- Never write data through a shell: append to files with the language's file API.
- Validate in the service every route uses (the relay), not in one route of one API version.
- Retire old API versions for real, or route them through the current validation.
- Keep secrets out of what injected commands can read, and rate-limit token verification.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: a new relay token, the spool and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-metrics-v1-timing-token/walkthrough.md`](../labs/rest-metrics-v1-timing-token/walkthrough.md)

<a id="rest-restore-options-abbrev"></a>
## 41. Automation API: restore options past an option denylist

`rest-restore-options-abbrev` · REST API · Argument injection · **Very Hard** · CWE-78, CWE-88, CWE-184

Engineers restore configuration backups through the Automation API to compare them with the live files, and a restore may add a few settings for tar. After an incident in 2025 a restore policy was put in front of tar: long options only, a denylist of the options that run programs or change paths, a character set for values and at most four settings. tar still runs from an argument vector — no shell — and the policy compares option names exactly as the manual spells them. GNU tar does not.

**Objective:** Make the restore service `restore-api-01` execute `whoami` while it restores a configuration backup.

| | |
|---|---|
| Feature | Automation API — configuration backup restores (`POST /api/v2/backups/{set}/restores`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apirestore` (restore-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with GNU tar 1.35, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector (tar -xzf ARCHIVE -C DIR OPTIONS…); tar --to-command runs its command via /bin/sh (dash) / argv |
| Completion | The audit wrapper on `restore-api-01` records `whoami` running inside a `restore.run` operation (a backup restore) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_backup_restore.py::secure_restore` |
| Regression test | `tests/e2e/test_api_lab41.py` |
| Availability | linux-docker |

**Learning objectives**

- Map a layered input policy rule by rule from its error messages before attacking it.
- Fingerprint the parser behind a policy: GNU getopt_long accepts any unambiguous prefix of a long option, and tar's own ambiguity error lists the full names.
- Explain why a denylist of option names is incomplete by construction when the program accepts abbreviations, aliases and short forms.
- Recognise that an argument vector stops shell injection but not option injection, and that tar can run programs (--to-command, --checkpoint-action, --use-compress-program).
- Replace the denylist with an exact allowlist of spellings, so that whatever tar would make of a string never matters.

**Prerequisites**

- Lab 28 (tar options from a SOAP array) or lab 7 (tar options from a form).
- curl or any HTTP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `{"archive": "ops-config-20261129.tar.gz", "options": ["--to-comm=whoami"]}` to `/api/v2/backups/operations/restores`.
2. NexaOps validates the body against the OpenAPI schema (an array of strings) and forwards it to `restore-api-01` as `restore.run`.
3. `vulnerable_restore()` applies the restore policy: `--to-comm=whoami` has the shape of a long option, its value uses allowed characters, and the name `to-comm` is not on the denylist (`to-command` is).
4. The worker runs `["tar", "-xzf", "backups/operations/…", "-C", "restore/RST-…", "--to-comm=whoami"]`; GNU getopt expands the unambiguous prefix to `--to-command=whoami`, and tar pipes every extracted file to `/bin/sh -c whoami`.

**Root cause.** The policy decides what an option means by its spelling, while tar decides by GNU getopt's rules, which accept any unambiguous abbreviation of a long option. A denylist of names written out in full cannot cover every prefix, alias and short form a program accepts, so the program's own options reach it.

**Remediation**

- Allowlist exact option spellings (and strict values); never denylist option names.
- Better: expose typed settings (`stripComponents: 1`, `exclude: ["*.bak"]`) and build the argument vector yourself.
- End options with `--` before positional arguments, so caller data can never be read as an option.
- Prefer a library (Python's tarfile with its extraction filter) to a program whose options can run commands.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the two backup sets and their archives, an empty restore area and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-restore-options-abbrev/walkthrough.md`](../labs/rest-restore-options-abbrev/walkthrough.md)

<a id="rest-host-import-zip-entries"></a>
## 42. Automation API: entry names inside a host import archive

`rest-host-import-zip-entries` · REST API · File-based injection · **Very Hard** · CWE-78, CWE-73, CWE-184

Inventory teams import new hosts through `POST /api/v2/inventory/imports`: a ZIP archive of CSV host lists sent as multipart/form-data. NexaOps checks the upload (a plain `.zip` name, at most 1 MB, a ZIP signature), and the import service checks again before it unpacks the archive and identifies every file with bash and `file`. Each layer blocks what its author expected; the reply lists the files, their type, their row count and the checker's output.

**Objective:** Make the import service `import-api-01` execute `whoami` while it processes a host import.

| | |
|---|---|
| Feature | Automation API — host imports (inventory) (`POST /api/v2/inventory/imports`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apiimport` (import-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | bash -c (GNU bash 5.2): file -b --mime-type 'imports/<id>/<entry>' / shell |
| Completion | The audit wrapper on `import-api-01` records `whoami` running inside an `imports.process` operation (a host import) while the service uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_host_import.py::secure_process` |
| Regression test | `tests/e2e/test_api_lab42.py` |
| Availability | linux-docker |

**Learning objectives**

- Upload a file with multipart/form-data from a script, and build a ZIP whose entry names you choose.
- Map layered input checks — the upload's own name, size and signature in NexaOps, the entry names in the import service — and find what each layer does not cover.
- Recognise that an archive's entry names are input as much as the upload's own name, and that they reach a shell later.
- Break out of single quotes with a quote and use a line break as a command separator where `;`, `&`, `|` and `$` are blocked.
- Explain why generated storage names and an argument vector remove the bug, where more blocked characters would not.

**Prerequisites**

- Labs 5 and 16 (file names reaching a shell) and lab 14 (API key, OpenAPI document).
- Python (zipfile) or `zip` to build the archive; curl, or any HTTP client that sends multipart/form-data, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `multipart/form-data` to `/api/v2/inventory/imports` with the field `archive`: `hosts-2026-12.zip`, a ZIP whose second entry is named `a'⏎whoami⏎'.csv`.
2. NexaOps checks the upload: the name `hosts-2026-12.zip` matches `[A-Za-z0-9._-]+\.zip`, the size is under 1 MB and the body starts with `PK\x03\x04`. It forwards the archive (base64) to `import-api-01` as `imports.process`.
3. `vulnerable_process()` reads the archive and checks each entry name: no `/`, `\`, `..`, spaces, `;`, `&`, `|`, `$`, backticks, `<` or `>`, a `.csv` suffix, at most 64 characters. A quote and line breaks are not on the list.
4. It unpacks each entry under its own name and runs `bash -c "file -b --mime-type 'imports/IMP-1002/a'⏎whoami⏎'.csv'"`: the quote closes the quoting, the line break ends the `file` command, and `whoami` runs as the next command.

**Root cause.** A name taken from inside an uploaded archive is pasted into a command line. The checks were written in layers and each one is a denylist of the characters its author thought of; none of them makes the name safe for a shell, because quoting and line breaks were never part of the list and the name is still code to bash.

**Remediation**

- Never build a command line from a file name, an upload's or an archive entry's: store files under generated names and keep the original name as data.
- Run tools with an argument vector (`subprocess.run(["file", "-b", "--mime-type", "--", path])`), or do the work in the application (`zipfile`, `csv`).
- Validate names with an allowlist, not a denylist; a denylist misses the next character (a quote, a newline, a Unicode look-alike).
- Treat archive contents — entry names, paths, symlinks — as untrusted input at every layer, not only the upload around them.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the earlier import IMP-1001, the import history and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-host-import-zip-entries/walkthrough.md`](../labs/rest-host-import-zip-entries/walkthrough.md)

<a id="rest-report-schedule-patch-chain"></a>
## 43. Automation API: a report schedule patched, run and collected

`rest-report-schedule-patch-chain` · REST API · Second-order injection · **Insane** · CWE-78, CWE-77, CWE-20, CWE-912

Report schedules pack the nightly reports into archives that scripts download from the Automation API. The API reference documents reading schedules and downloading archives, nothing more — but the console's own front end changes schedules through a method the reference never listed, and only one media type opens it. A value stored that way waits until the schedule runs, which the ops console GraphQL does on demand, and the run only answers with a status. Find the hidden method, decide what to store, run it from the other API and collect the result from the export folder.

**Objective:** Read the report delivery key of `sched-api-01` (rotated on every reset) through the Automation API.

| | |
|---|---|
| Feature | Automation API — report schedules and their archives (`GET /api/v2/reports/schedules`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apisched` (sched-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A file downloaded from the report export folder of `sched-api-01` through the Automation API contains the current report delivery key (`rdk-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_report_schedules.py::secure_run` |
| Regression test | `tests/e2e/test_api_lab43.py` |
| Availability | linux-docker |

**Learning objectives**

- Find an undocumented method with `OPTIONS` (the `Allow` header) when the API reference only lists reads.
- Read a `415 Unsupported Media Type` answer and send a JSON merge patch (RFC 7396, `application/merge-patch+json`).
- Recognise second-order injection: a value accepted by one request is executed by a later one, through another API.
- Turn a blind command (only a status comes back) into a readable result by redirecting its output into a folder the application serves.
- Chain REST and GraphQL calls into one exploit and script it end to end.

**Prerequisites**

- Labs 15 (output redirection through the REST API), 21 (a stored value run later) and 32 (GraphQL mutations).
- curl or any HTTP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `OPTIONS /api/v2/reports/schedules/RS-2041` answers `Allow: GET, HEAD, OPTIONS, PATCH`; the OpenAPI document only has GET. A PATCH with `application/json` gets `415` naming `application/merge-patch+json`.
2. `PATCH /api/v2/reports/schedules/RS-2041` with `{"archiveName": "a.tar.gz -C ../reports . ; cat ../conf/delivery.key > delivery.txt ; #.tar.gz"}`: NexaOps forwards the merge patch to `sched-api-01` as `schedules.update`, and `vulnerable_update()` only checks that the name ends in `.tar.gz` before storing it.
3. The ops console GraphQL `mutation { runReportSchedule(id: "RS-2041") { status } }` sends `schedules.run`; `vulnerable_run()` pastes the stored name into `cd exports && tar -czf {archiveName} -C ../reports .` for /bin/sh: `;` ends the tar command, `cat … > delivery.txt` writes the key into the export folder, `#` comments out the rest.
4. `GET /api/v2/reports/exports/delivery.txt` (documented: download a finished archive) returns the key.

**Root cause.** The rename stores a value that a later run pastes into a shell command line, and the only check — the `.tar.gz` suffix — was written for the archive's file type, not for the shell. A route kept out of the API reference is still reachable, and a value is not safe because it was accepted earlier by a different request.

**Remediation**

- Validate stored values with the same allowlist at every entry point and again where they are used: `^[a-z0-9-]{1,40}\.tar\.gz$`.
- Never build command lines from stored data: pass the archive path to tar as one argument (`["tar", "-czf", f"exports/{name}", …]`).
- Inventory every route a service answers (OPTIONS, method overrides, front-end-only routes) and document or remove it.
- Generate file names on the server; let users choose a label, not a path.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the three schedules with their original archive names, the reports, their archives, the scheduler configuration and a new delivery key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-report-schedule-patch-chain/walkthrough.md`](../labs/rest-report-schedule-patch-chain/walkthrough.md)

<a id="rest-login-banner-prompt-chain"></a>
## 44. Automation API: a login banner that bash expands

`rest-login-banner-prompt-chain` · REST API · Environment-specific behaviour · **Insane** · CWE-78, CWE-95, CWE-184, CWE-180

Every managed server shows its site's login banner before the login prompt, and the Automation API previews it for any host. The banner is written with the escapes administrators know from their shell prompt, the preview points to where the template lives, and only an administrator may change it. A filter keeps the obvious command syntax out of templates — but the service renders them with the same bash the servers use for their prompts, and bash decodes a prompt before it expands it. Follow the link, borrow the right role from the normal pages, and make the next preview show what it should not.

**Objective:** Read the login banner signing key of `banner-api-01` (rotated on every reset) through the Automation API.

| | |
|---|---|
| Feature | Automation API — login banner preview and the banner editor (`GET /api/v2/fleet/hosts/{host}/banner`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apibanner` (banner-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | no command line: execve() of bash scripts/render-banner.sh SITE HOST FQDN; the script prints ${template@P} (GNU bash 5.2 prompt expansion) / argv |
| Completion | A login banner preview from `banner-api-01` contains the current banner signing key (`lbk-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_login_banners.py::secure_render` |
| Regression test | `tests/e2e/test_api_lab44.py` |
| Availability | linux-docker |

**Learning objectives**

- Discover an undocumented route from a hypermedia `Link` header in a documented response.
- Use a second account's role, taken from the application's own pages, as one step of a chain.
- Explain bash prompt expansion (`${var@P}`, `PS1`): escapes such as `\044` are decoded first, then the result is expanded — command substitution included.
- Recognise a filter that inspects a value before it is decoded (validate-then-decode) and why it cannot work.
- Script a multi-step, multi-role exploit end to end.

**Prerequisites**

- Labs 20 and 29 (bash-only behaviour reached through an API) and lab 21 (a stored value used later).
- curl or any HTTP client; the API keys of `marcus.chen` and `dana.whitfield` from Account → API access.

**Source to sink**

1. `GET /api/v2/fleet/hosts/app-01/banner` (operator) returns the banner and `Link: </api/v2/fleet/banners/FRA1>; rel="template"`; `GET` on that link shows the template (`NexaOps managed host \h (\H)\n…`) and `"editableBy": "Administrator"`. Neither template route is in the OpenAPI document.
2. `PUT /api/v2/fleet/banners/FRA1` with the operator's key gets `403`; with the key of `dana.whitfield` (from her My account page) NexaOps forwards `{"template": "\\044(cat conf/banner-signing.key)"}` to `banner-api-01` as `banners.update`. `vulnerable_update()` refuses `$(`, backticks, `;|&<>` and line breaks — the text holds none of them — and stores it.
3. The next preview sends `banners.render`; `vulnerable_render()` runs `bash scripts/render-banner.sh FRA1 app-01 app-01.nexaops.internal` (an argument vector, no command line).
4. The script prints `${template@P}`: prompt expansion decodes `\044` to `$`, then expands the result, so `$(cat conf/banner-signing.key)` runs and the key is printed as the banner.

**Root cause.** A template meant to hold a few prompt escapes is handed to bash's full prompt expansion, which decodes octal escapes and then performs command substitution. The filter checks the text before bash decodes it, so any character it refuses can be written as an escape. The administrator-only edit and the hidden route are barriers, not fixes: an administrator's key is one sign-in away for anyone who has it.

**Remediation**

- Render templates in the application: replace the supported escapes (`\h`, `\H`, `\d`, `\t`, `\n`) and treat everything else as text; never `${var@P}`, `eval` or `printf %b` on stored text.
- Validate after decoding, against an allowlist of what the feature needs (printable text, the supported escapes).
- Know your shell's expansion contexts: prompt strings (`PS1`, `PS4`, `@P`) run command substitutions when `promptvars` is on (the default).
- List every route in the API reference or remove it; hypermedia links reveal undocumented ones.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the four sites' banner templates, the renderer script, the service configuration and a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-login-banner-prompt-chain/walkthrough.md`](../labs/rest-login-banner-prompt-chain/walkthrough.md)

<a id="rest-zone-import-ticket-chain"></a>
## 45. Automation API: a zone import behind a legacy ticket

`rest-zone-import-ticket-chain` · REST API · Blind command injection · **Insane** · CWE-78, CWE-73, CWE-203

The DNS team moved zone imports to the Automation API (`POST /api/v2/dns/zones/{zone}/imports`), but kept the import tickets in their legacy monitoring integration. A zone file is checked on a minimal Alpine worker and the only answer is whether it is valid. The zone-transfer TSIG key of that worker is never shown anywhere; NexaOps can only tell you whether a key you give it is the right one.

**Objective:** Recover the zone-transfer TSIG key of `zone-api-01` and have NexaOps accept it with `POST /api/v2/dns/zones/{zone}/tsig/verify`.

| | |
|---|---|
| Feature | Automation API — DNS zone imports (`GET /api/v2/dns/zones`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apizone` (zone-api-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash: sh scripts/zonecheck.sh <zone> "imports/<file name>" / shell |
| Completion | `POST /api/v2/dns/zones/{zone}/tsig/verify` is called with the TSIG key of `zone-api-01` — 12 hexadecimal characters, rotated on every reset and never returned by NexaOps — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_zone_import.py::secure_import` |
| Regression test | `tests/e2e/test_api_lab45.py` |
| Availability | linux-docker |

**Learning objectives**

- Follow an API's own error (`428 Precondition Required`) to a second, older API: read a WSDL and call it to get what the first one needs.
- Find input that is not in the documented parameters: the name a multipart upload gives its file.
- Turn a command whose only visible result is its exit status into a yes/no question about a file on the worker.
- Write a script that reads a secret with a binary search (four questions per hexadecimal character) and proves it.
- Explain why generated file names and an argument vector close the injection, and why the TSIG check alone is not the problem.

**Prerequisites**

- Labs 16 and 25 (file names reaching a shell, SOAP from a WSDL) and lab 22 or 34 (blind answers).
- Python 3 or any scripting language, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `POST /api/v2/dns/zones/fra1.nexaops.internal/imports` without a ticket answers `428`: "Zone imports need an X-Zone-Ticket from the legacy ZoneTickets service (/soap/ZoneTickets)."
2. `/soap/ZoneTickets?wsdl` describes `IssueImportTicket(zone)`; a SOAP 1.1 call with a WS-Security UsernameToken returns a ticket (`ZT-…`, 15 minutes, one zone).
3. The client uploads a zone file (multipart field `zonefile`) with `X-Zone-Ticket` and the file name `x.zone";case $(cd conf&&cut -c1 tsig.key) in [01234567]) exit 0;; *) exit 1;; esac;#.zone` (the quote sent as `%22`). NexaOps forwards the name as the client gave it.
4. `vulnerable_import()` checks the ticket, that the name ends with `.zone`, is at most 120 characters and has no `/`, stores the file under that name and runs `sh scripts/zonecheck.sh fra1.nexaops.internal "imports/<name>"` through BusyBox ash.
5. The quote ends the quoting, `case` reads one character of `conf/tsig.key` and exits 0 or 1, and `#` comments out the rest: `valid` is now the answer to the question. 48 questions read the key; `tsig/verify` accepts it.

**Root cause.** The client's file name is pasted between double quotes into a shell command line, and the command's exit status is returned. A blind answer is still an answer: whatever runs after the quote decides it. The ticket, the `.zone` suffix and the missing output only make the injection slower to find, not harder to use.

**Remediation**

- Store uploads under generated names and keep the client's file name as data; never put it in a command line.
- Run checkers with an argument vector (`subprocess.run(["sh", "scripts/zonecheck.sh", zone, path])`) — or parse the zone file in the application.
- Validate file names with an allowlist when they are kept at all.
- Remember that a boolean, a timing or an error difference is an output channel: hiding output does not make an injection harmless.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the zone files, the zone check script, a new TSIG key, no import tickets and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-zone-import-ticket-chain/walkthrough.md`](../labs/rest-zone-import-ticket-chain/walkthrough.md)

<a id="rest-config-bundle-v1-chain"></a>
## 46. Automation API: a configuration bundle from the retired v1

`rest-config-bundle-v1-chain` · REST API · Argument injection · **Insane** · CWE-78, CWE-88, CWE-200

Configuration bundles are tar.gz archives of a server's configuration files, built through the Automation API for support cases and rebuild pipelines. The current API only builds named presets, and bundles are downloaded through a legacy SOAP service. The bundle worker signs its bundles with a key it keeps outside the configuration tree — no preset can reach it. Somewhere between the API's two versions and the download channel there is a way to make the worker pack it anyway.

**Objective:** Read the bundle signing key of the configuration bundle service `bundle-api-01` (`bsk-…`, rotated on every reset).

| | |
|---|---|
| Feature | Automation API — configuration bundles (v2 presets, retired v1, SOAP download) (`POST /api/v2/config/bundles`) |
| API | REST · entry point `/api/v2` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-apibundle` (bundle-api-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with GNU tar 1.35, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector (tar -czf bundles/CB-….tar.gz -C etc PATHS…) / argv |
| Completion | A `FetchBundle` reply from `bundle-api-01` carries a bundle that contains the current bundle signing key — a value rotated on every reset and kept outside the configuration tree — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/api_config_bundles.py::secure_create_paths` |
| Regression test | `tests/e2e/test_api_lab46.py` |
| Availability | linux-docker |

**Learning objectives**

- Chain ordinary features across two APIs: build with REST, download with SOAP, and use what one step returns in the next.
- Find a retired API version that still answers, from the current reference and the v1 document.
- Read a configuration file the application hands out to learn the layout of the worker (where the key lives).
- Inject an option into an argument vector: an element that starts with a dash is an option to tar (`-C<dir>` changes the directory the next paths are read from), even though it is neither absolute nor contains `..`.
- Use the application's own output (the bundle it serves) as the exfiltration channel.
- Fix it with a check against the real tree and `--` before the paths.

**Prerequisites**

- Lab 18 (a retired v1 endpoint) and lab 28 (tar options from a SOAP array).
- curl, Python or any HTTP/SOAP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. REST v2 `POST /api/v2/config/bundles {"preset": "agent"}` builds bundle CB-1001; SOAP `ConfigBundles.FetchBundle(CB-1001)` returns it, and its `nexaops-agent/agent.yaml` names `signing_key_file: /srv/agent/conf/bundle-signing.key`.
2. The v2 reference notes that v1 was retired; `/api/v1/openapi.json` still documents `POST /v1/config/bundles` with a free `paths` array, and the route still answers.
3. The client posts `{"paths": ["-C/srv/agent/conf", "bundle-signing.key"]}` to `/api/v1/config/bundles`; NexaOps forwards the list to `bundle-api-01` as `bundles.create.v1`.
4. `vulnerable_create_paths()` checks that no path starts with `/` or contains `..`, then runs `["tar", "-czf", "bundles/CB-1002.tar.gz", "-C", "etc", "-C/srv/agent/conf", "bundle-signing.key"]`: the first element is an option that changes tar's directory, the second is read from there.
5. SOAP `FetchBundle(CB-1002)` returns the archive with `bundle-signing.key` inside.

**Root cause.** The v1 endpoint treats caller strings as paths but passes them to tar where an element starting with a dash is an option. Its check only looks for the two path tricks it knew (absolute paths and `..`); `-C<dir>` changes the base directory without being either. A retired endpoint kept alive, with an older and weaker check, is the door; the legacy download channel hands the result back.

**Remediation**

- Retire endpoints by removing them, not by hiding them from the current reference.
- Resolve each requested path against the real tree and accept only paths that exist inside it; refuse a leading dash.
- Put `--` before positional arguments so that no caller value can be read as an option.
- Keep signing keys out of the worker's reach (a separate signing service), so a bundle can never contain one.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the configuration tree, an empty bundle area, the bundle settings and a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/rest-config-bundle-v1-chain/walkthrough.md`](../labs/rest-config-bundle-v1-chain/walkthrough.md)

<a id="soap-log-rotation-xml-encoding"></a>
## 47. Legacy agent service: log rotation behind an XML threat filter

`soap-log-rotation-xml-encoding` · SOAP API · Output redirection · **Very Hard** · CWE-78, CWE-116, CWE-180, CWE-184

Log management tools rotate the monitoring agents' logs through the `LogRotation` SOAP service and fetch the archived copies later. After lab 27's note went past the old rule, the XML threat protection rule set was tightened: it now reads every element value of the raw body, refuses shell characters and the redirection sign, and refuses numeric character references outright. The agent checks what it receives once more. A rotation still runs through /bin/sh (dash) on `rotate-agent-01`, and it never returns anything but whether the copy worked.

**Objective:** Make `rotate-agent-01` run `id` while it rotates a log, and read the output back from the agent's archive with `FetchArchivedLog`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — LogRotation (`POST /soap/LogRotation (RotateLog copies a log into the archive, FetchArchivedLog serves the archive)`) |
| API | SOAP · entry point `/soap/LogRotation?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soaprotate` (rotate-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | `FetchArchivedLog` returns an archived file that holds the output of `id`, and the audit wrapper on `rotate-agent-01` recorded that `id` ran inside a `logs.rotate` operation (a rotation) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_log_rotation.py::secure_rotate` |
| Regression test | `tests/e2e/test_api_lab47.py` |
| Availability | linux-docker |

**Learning objectives**

- Map two filters in front of one command — a raw-body rule set and the worker's own check — from their faults, and find what each one does not cover.
- Explain what an XML parser does after a raw-body filter has looked: CDATA sections and comments are joined into one text value, and `&gt;` and `&amp;` are resolved.
- Get output out of a command that never returns it: a command substitution runs, a redirection writes into a folder another operation serves.
- Explain why validating the decoded value against a strict allowlist, and copying the file in code, ends it.

**Prerequisites**

- Lab 27 (a note past the XML filter) and lab 4 (output redirected into a folder the application serves).
- curl or any HTTP client (SoapUI, Postman, Burp Suite) that sends the XML exactly as you write it.
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `RotateLog` with `<logName>agent.log</logName><suffix>1 $<![CDATA[(]]>id &gt; archive/id.txt)</suffix>`.
2. `threat_protection()` reads the element values of the raw body — the text between a `>` and the next `<` — skipping `&lt;`, `&gt;`, `&amp;`, `&quot;` and `&apos;`: it sees `1 $` and `id &gt; archive/id.txt)`, neither of which holds `;`, `|`, `&&`, `$(`, a backtick, `>` or `&#`.
3. defusedxml parses the envelope: the CDATA section and the text around it become one value and `&gt;` becomes `>`, so `call.text("suffix")` is `1 $(id > archive/id.txt)`.
4. `rotate_log()` forwards it to `rotate-agent-01` as `logs.rotate`; `vulnerable_rotate()` finds no `;`, `|`, `&` or line break and runs `cp logs/agent.log archive/agent.log.1 $(id > archive/id.txt)` with `/bin/sh -c`.
5. dash runs `id` with its output redirected into `archive/id.txt`; the substitution is empty, so `cp` succeeds and the reply says only `rotated`.
6. `FetchArchivedLog` with `name` `id.txt` returns the file from the archive folder.

**Root cause.** Two layers see two different strings: the rule set checks the bytes of the request, the worker uses the text the XML parser makes of them, and the parser joins CDATA sections and comments and resolves entity references after the check. Behind it, the worker's own denylist covers command separators but not command substitution or redirection, and the suffix is pasted into a shell command line. Hiding the output does not help while another operation serves the folder the command can write to.

**Remediation**

- Validate the decoded value the application will use, against a strict allowlist (digits or a date for a suffix) — never the raw request.
- Copy, move and rename files in code (`shutil.copyfile`), not through a shell.
- Serve only the files the service wrote itself (by an index it keeps), not whatever is in a folder.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the three logs (agent.log, nginx-access.log, syslog), the two archived copies and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-log-rotation-xml-encoding/walkthrough.md`](../labs/soap-log-rotation-xml-encoding/walkthrough.md)

<a id="soap-alert-rule-replyto"></a>
## 48. Legacy agent service: an alert rule's WS-Addressing reply address

`soap-alert-rule-replyto` · SOAP API · Second-order injection · **Very Hard** · CWE-78, CWE-184, CWE-20

The monitoring agents' `AlertRules` SOAP service creates alert rules — a metric, a threshold, a name — and sends a test notification for a rule on request. Its operation bodies are strictly typed: names, metric names and numbers, nothing else. Where a rule's notifications go was never part of the body. The integration takes it from somewhere else in the request, stores it with the rule, and checks it against a list of characters that the first version of the service considered dangerous. The notifier that reads it later is a bash command line.

**Objective:** Make the alerting agent `alerts-agent-01` execute `whoami` while it sends a rule's test notification.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — AlertRules (`POST /soap/AlertRules (CreateRule, TestRule)`) |
| API | SOAP · entry point `/soap/AlertRules?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapalerts` (alerts-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | bash -c (GNU bash 5.2): printf '%s\n' "Rule …: test notification" \| sh bin/nxo-notify ADDRESS / shell |
| Completion | The audit wrapper on `alerts-agent-01` records `whoami` running inside a `rules.test` operation (a rule's test notification) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_alert_rules.py::secure_create` |
| Regression test | `tests/e2e/test_api_lab48.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a WSDL past its operation bodies: a `soap:header` part in the binding is an input too, and WS-Addressing's `ReplyTo` is a header a client may set freely.
- Recognise a second-order flow: one operation stores a value without running anything, another one uses it later in a command line.
- Map a character denylist from its refusals, then find a command separator it does not list — a line break, which XML carries as the character reference `&#10;`.
- Explain why a strictly typed body does not make a service safe when other parts of the message reach the same sink.
- Fix it with a whole-value allowlist of real notification addresses and an argument vector, checked again when the stored value is used.

**Prerequisites**

- Lab 26 (a SOAP header value that reaches a shell) and lab 27 (a stored note written with XML character references).
- curl, Python or any HTTP/SOAP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The WSDL's `CreateRule` binding declares a `soap:header` part `wsa:ReplyTo`; its documentation says a rule's notifications go to the ReplyTo address of the request that created it.
2. The client sends `CreateRule(name, metric, threshold)` with `<wsa:ReplyTo><wsa:Address>urn:nexaops:notify:ops-oncall&#10;whoami</wsa:Address></wsa:ReplyTo>` in the SOAP header. NexaOps validates the typed body, reads the header and forwards the address to `alerts-agent-01` as `rules.create` (`replyTo`).
3. `vulnerable_create()` checks the address: it starts with `urn:`, contains no space, `;`, `&`, `|`, backtick or `$(` and is under 100 characters. The line break is none of those; the rule is stored (AR-104) with the address as it is.
4. `TestRule(AR-104)` → `rules.test` → `vulnerable_test()` runs bash `printf '%s\n' "Rule AR-104 (…): test notification" | sh bin/nxo-notify urn:nexaops:notify:ops-oncall⏎whoami`; bash runs the second line as its own command, and its output comes back in the reply's `output`.

**Root cause.** A value from the SOAP header — outside the typed body, so outside its validation — is stored with the rule and later pasted into a bash command line. Its only check is a denylist of the separators the developer thought of; a line break separates commands just as well, and XML carries one as `&#10;`. Storing the value first hides the link between the request that sets it and the operation that runs it.

**Remediation**

- Validate every input of a message — headers included — against what the value really is (a whole-value allowlist), when it is stored and again when it is used.
- Never build a command line from data: pass the address as an argument (`subprocess.run([...])` or `"$1"` of a fixed script) and the message on standard input.
- Denylists of shell characters always miss one; a line break, a tab or a redirection is enough.
- Treat WS-Addressing headers (`ReplyTo`, `FaultTo`, `To`) as attacker-controlled: they are set by the client, not by the service.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the notifier `bin/nxo-notify`, the three seeded rules (AR-101 to AR-103), an empty notification log and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-alert-rule-replyto/walkthrough.md`](../labs/soap-alert-rule-replyto/walkthrough.md)

<a id="soap-schedule-comment-dash-echo"></a>
## 49. Legacy agent service: a schedule comment that dash's echo rewrites

`soap-schedule-comment-dash-echo` · SOAP API · Environment-specific behaviour · **Very Hard** · CWE-78, CWE-116, CWE-150

Partner tools schedule recurring checks on `cron-agent-01` through the `AgentSchedules` SOAP service. A schedule is a small file — a header, an optional line for the operators and the check's command — that the agent's cron runs with sh; `PreviewSchedule` shows the file and `RunScheduledCheck` runs it once. Operators' notes are screened strictly: no quotes, no shell characters, one line, 120 characters. Backslashes are allowed, because the Windows team writes paths into them. The agent writes the note line with its shell, inside single quotes; on Debian, /bin/sh is dash.

**Objective:** Add a scheduled check that makes `cron-agent-01` execute `whoami` when the schedule is run with `RunScheduledCheck`.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — AgentSchedules (`POST /soap/AgentSchedules (AddScheduledCheck writes the file, PreviewSchedule shows it, RunScheduledCheck runs it)`) |
| API | SOAP · entry point `/soap/AgentSchedules?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapcron` (cron-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 (its echo builtin decodes backslash escapes) / shell |
| Completion | The audit wrapper on `cron-agent-01` records `whoami` running inside a `schedules.run` operation (a run of a scheduled check) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_agent_schedules.py::secure_add` |
| Regression test | `tests/e2e/test_api_lab49.py` |
| Availability | linux-docker |

**Learning objectives**

- Recognise when a strict character filter and single quotes really do hold, and look for what the command itself does with the value instead.
- Fingerprint dash's echo: unlike bash's, it decodes `\n`, `\t` and `\c` in its arguments, even inside single quotes.
- Turn one line written into a file into two, when the file is later run line by line by a shell.
- Explain why writing the file in code (or `printf '%s\n'`) fixes it, and why the same schedule is harmless on a bash-based agent.

**Prerequisites**

- Lab 11 (a POSIX shell's own rules: newlines on BusyBox) and lab 23 (WSDL, SOAP envelope, UsernameToken).
- curl or any HTTP client (SoapUI, Postman, Burp Suite).
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts `AddScheduledCheck` with `<name>ops-review</name><check>disk-usage</check><comment>requested by ops\nwhoami</comment>` — a backslash and an `n`, not a line break.
2. `add_scheduled_check()` forwards the three values to `cron-agent-01` as `schedules.add`.
3. `vulnerable_add()` checks the note: no `; | & $ ` ' " < >`, no line break, 120 characters — it passes. It writes the header in Python, then runs `echo '# requested by ops\nwhoami' >> schedules/ops-review` with `/bin/sh -c`.
4. The single quotes hold, but dash's echo decodes `\n` into a line break: the file now has a line `whoami` between the note and the check.
5. `RunScheduledCheck` runs `sh schedules/ops-review`; sh skips the `#` lines and runs `whoami`, then the check.

**Root cause.** The filter and the single quotes protect the note from the shell's parser, but not from the command that receives it: dash's echo interprets backslash escapes in its arguments (POSIX leaves it to the implementation). A note that is one line in the request becomes two lines in a file that is later run by a shell. The filter allows backslashes on purpose, for Windows paths.

**Remediation**

- Write files in code; when a shell must print user text, use `printf '%s\n' "$value"`, never `echo`.
- Never build a file that a shell will run from user text; keep notes in a separate file or a structured field.
- Validate the note's characters where it is used, and keep the run step from running anything but the check.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed the two schedules (nightly-disk, loadwatch); the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-schedule-comment-dash-echo/walkthrough.md`](../labs/soap-schedule-comment-dash-echo/walkthrough.md)

<a id="soap-snmp-reach-prefix-rules"></a>
## 50. Legacy agent service: a reachability check behind prefix-bound rules

`soap-snmp-reach-prefix-rules` · SOAP API · Basic command injection · **Very Hard** · CWE-78, CWE-184, CWE-436, CWE-697

Before a device is added to SNMP polling, monitoring tools ask the `SnmpReach` SOAP service whether the SNMP agent can reach it, and the agent's ping output comes back in the reply. A SOAP rule set screens the device and community elements of every request for shell characters — after decoding CDATA sections and character references — and the agent itself refuses spaces and whole command names. The rule set reads the XML as the integration guide writes it, though, and the service reads it as XML.

**Objective:** Make the SNMP agent `snmp-agent-01` execute `whoami` through `CheckReach` and return its output, past the SOAP rule set.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — SnmpReach (`POST /soap/SnmpReach (CheckReach)`) |
| API | SOAP · entry point `/soap/SnmpReach?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapsnmp` (snmp-agent-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash; dedicated worker for this lab |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash (ping -c 1 -W 1 HOST) / shell |
| Completion | The audit wrapper on `snmp-agent-01` records `whoami` running inside an `snmp.reach` operation while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_snmp_reach.py::secure_reach` |
| Regression test | `tests/e2e/test_api_lab50.py` |
| Availability | linux-docker |

**Learning objectives**

- Explain XML namespaces: an element is identified by its namespace URI and local name; the prefix is only a local alias the sender chooses.
- Recognise a rule set that matches the raw text of a structured document, and why it and the parser disagree about what an element is.
- Get past a denylist of command names in BusyBox ash with quote splitting (`who''ami`).
- Explain why validation belongs in the component that uses the value, with an allowlist, and why an argument vector removes the shell.

**Prerequisites**

- Lab 23 (WSDL, SOAP envelope, UsernameToken), lab 27 (a note past the XML filter) and lab 1 (command separators).
- curl or any HTTP client (SoapUI, Postman, Burp Suite) that sends the XML exactly as you write it.
- Your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client posts a `CheckReach` body to `/soap/SnmpReach` whose device element is `<x:host xmlns:x="urn:nexaops:agent:snmpreach:v1">127.0.0.1;who''ami</x:host>`.
2. The SOAP rule set (rule 933-SNMP) searches the raw body for `<t:host>`, `<tns:host>`, `<t:community>` and `<tns:community>`, decodes CDATA and character references inside them and refuses shell characters. `<x:host>` matches none of its patterns, so the request passes.
3. The XML parser resolves `x:` to the service namespace: `Call.text("host")` returns `127.0.0.1;who''ami`, and NexaOps sends it to `snmp-agent-01` as `snmp.reach`.
4. `vulnerable_reach()` checks the length (48 at most), whitespace and whole command names: `who''ami` is not the word `whoami`, so it passes.
5. It formats `ping -c 1 -W 1 127.0.0.1;who''ami` and runs it with `/bin/sh -c`; BusyBox ash pings, removes the empty quotes and runs `whoami`, whose output is returned with the ping output.

**Root cause.** Two components read the same request differently. The rule set treats the XML as text and recognises the screened elements by the prefixes the integration guide uses; the service parses it, and for the parser a prefix is any alias bound to the namespace (or no prefix at all with a default namespace). The SNMP agent trusts the rule set, keeps only a denylist, and pastes the value into a shell command line.

**Remediation**

- Validate in the SNMP agent, on the value it is about to use, with an allowlist: an IP address or an RFC 1123 host name, full match; a community from the configured list.
- Run ping with an argument vector and `--`; never through a shell.
- If a gateway screens XML, it must parse it (namespace-aware, on the same document the service sees) — never match prefixes in the raw text.
- Treat a rule set in front of an application as defence in depth, not as the validation.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it (SNMP targets and agent configuration); the audit log is cleared.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-snmp-reach-prefix-rules/walkthrough.md`](../labs/soap-snmp-reach-prefix-rules/walkthrough.md)

<a id="soap-firmware-stage-filename-chain"></a>
## 51. Legacy agent service: a firmware image staged under its own name

`soap-firmware-stage-filename-chain` · SOAP API · File-based injection · **Insane** · CWE-78, CWE-73, CWE-200

Appliance firmware is staged on a firmware agent before each maintenance window. Monitoring reads the staged images and their SHA-256 checksum files through the `FirmwareStaging` SOAP service, as its integration guide describes. How images get there is change management's business, and change management has its own tickets. The agent signs what it stages with a key it keeps to itself; none of the documented operations comes close to it. Somewhere between the service description, the Automation API and the way the agent names its files there is a way to read it.

**Objective:** Read the firmware signing key of the firmware staging agent `fw-agent-01` (`fsk-…`, rotated on every reset).

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — FirmwareStaging (and the Automation API's firmware change tickets) (`POST /soap/FirmwareStaging (ListImages, GetFirmwareChecksum)`) |
| API | SOAP · entry point `/soap/FirmwareStaging?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapfw` (fw-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim), dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 (sha256sum IMAGE \| sed "s\|IMAGE\|NAME\|" > "staging/NAME.sha256") / shell |
| Completion | A `GetFirmwareChecksum` reply from `fw-agent-01` contains the current firmware signing key — a value rotated on every reset and kept outside the staging area — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_firmware_stage.py::secure_stage` |
| Regression test | `tests/e2e/test_api_lab51.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a whole WSDL: a service can have several ports, and an operation that only one binding lists is still answered at the same address.
- Follow a fault message to the ordinary workflow it asks for (a change ticket from the Automation API) and chain two APIs.
- Fingerprint a blind sink from its side effects: a command substitution in a file name changes the name of the file that appears.
- Use a feature's own output files as the exfiltration channel: redirect a command into a file another operation serves.
- Fix it with a strict file-name allowlist, an argument vector and a reader that only serves files it wrote.

**Prerequisites**

- Lab 25 (a SOAP upload written to a file) and lab 45 (a ticket from one API for another).
- curl, Python or any HTTP/SOAP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `/soap/FirmwareStaging?wsdl` documents ListImages and GetFirmwareChecksum, but its service has a second port, `FirmwareAdminPort`, whose binding offers `StageFirmware(ticket, fileName, image)` at the same address.
2. `StageFirmware` without a ticket faults: "StageFirmware needs a firmware change ticket (Automation API: POST /api/v2/maintenance/firmware-tickets)." The REST route issues `FWT-…` tickets (30 minutes, several images).
3. `StageFirmware(ticket, fileName, image)` → `firmware.stage` → `vulnerable_stage()` checks the name (a firmware suffix, no leading `/`, no `..`), saves the image as `staging/images/FW-100N.bin` and runs dash `sha256sum staging/images/FW-100N.bin | sed "s|staging/images/FW-100N.bin|NAME|" > "staging/NAME.sha256"`; only `staged` comes back.
4. The name `x";cat conf/firmware-signing.key>staging/k.bin.sha256;#.bin` closes the double quotes, runs `cat` with its output redirected into a checksum file, and comments out the rest.
5. `GetFirmwareChecksum(k.bin)` → `firmware.checksum` → `vulnerable_checksum()` returns `staging/k.bin.sha256`: the signing key.

**Root cause.** The client's file name is pasted into a shell command line twice, between double quotes, where `\"`, `$(…)` and backticks keep their meaning. The name check only guards against the path tricks its author expected (an absolute path and `..`). The output never comes back, but the feature itself serves any checksum file by name, so a redirection turns the blind sink into a readable one. An operation left out of the integration guide is not a hidden one: the WSDL publishes it.

**Remediation**

- Never build a command line from a file name; run `sha256sum` (or `hashlib`) without a shell and write the checksum file yourself.
- Allowlist file names (letters, digits, `.`, `_`, `-`, a known suffix), or better, generate names and keep the client's name as data only.
- Serve only the files the service wrote and indexed, never any path a name happens to reach.
- Do not rely on documentation to hide an operation; protect it with authorisation and remove what is not used.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: two staged images with their checksum files, the staging index, no tickets, the staging settings and a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-firmware-stage-filename-chain/walkthrough.md`](../labs/soap-firmware-stage-filename-chain/walkthrough.md)

<a id="soap-package-manifest-file-chain"></a>
## 52. Legacy agent service: a package manifest verified option by option

`soap-package-manifest-file-chain` · SOAP API · Argument injection · **Insane** · CWE-78, CWE-88, CWE-209

Before the monitoring agents install a release, the legacy `PackageVerify` SOAP service checks that every file in the release's package manifest is a Debian package and reports the media type of each one. Manifests are uploaded by the release pipeline through an Automation API route that the API reference leaves out. The check runs a program directly, with no shell in between, so the pipeline's developers considered it safe. The agent's package signing key sits next to the packages; NexaOps never shows it.

**Objective:** Make `VerifyManifest` on `pkg-agent-01` return the agent's package signing key (`pks-` and 24 hexadecimal characters).

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — PackageVerify (with the release pipeline's manifest upload) (`POST /soap/PackageVerify (VerifyManifest)`) |
| API | SOAP · entry point `/soap/PackageVerify?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soappkg` (pkg-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with file 5.46, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector (file -b --mime-type LINE…) / argv |
| Completion | A `VerifyManifest` reply from `pkg-agent-01` carries the current package signing key — a value rotated on every reset and never returned by NexaOps otherwise — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_package_verify.py::secure_verify` |
| Regression test | `tests/e2e/test_api_lab52.py` |
| Availability | linux-docker |

**Learning objectives**

- Follow a SOAP fault's detail to a second API, and call a REST route that is not in the API reference.
- Recognise a second-order flaw: what one API stores without harm, another API hands to a program later.
- Inject an option into an argument vector: a manifest line that starts with a dash is an option to `file`, even though it is relative, has no spaces and no `..`.
- Read a file with an option that was meant to read a list of names (`file -f`), and use the error message as the output channel.
- Fix it with an allowlist for package paths and `--` before them.

**Prerequisites**

- Lab 28 or 46 (options inside an argument vector) and lab 23 (SOAP from a WSDL).
- curl, Python or any HTTP/SOAP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. SOAP `PackageVerify.VerifyManifest(MF-1001)` verifies a seeded manifest and names the agent's `signingKeyFile`: `conf/pkg-signing.key`.
2. `VerifyManifest(MF-4242)` for a manifest that does not exist faults with the detail "Upload manifests with PUT /api/v2/packages/manifests/{id}." — a route missing from `/api/openapi.json`.
3. The client sends `PUT /api/v2/packages/manifests/MF-4242` (text/plain) with the lines `packages/nginx_1.24.0-1_amd64.deb` and `-fconf/pkg-signing.key`; NexaOps forwards the body to `pkg-agent-01` as `manifest.put`.
4. `vulnerable_put()` checks that no line starts with `/`, contains `..` or whitespace, and stores the manifest.
5. `VerifyManifest(MF-4242)` reaches `vulnerable_verify()`, which runs `["file", "-b", "--mime-type", "packages/nginx_1.24.0-1_amd64.deb", "-fconf/pkg-signing.key"]`: `-f` makes `file` read the names to check from the key file, and it answers "cannot open `pks-…' (No such file or directory)".
6. The SOAP reply's `results` carry that line, and with it the signing key.

**Root cause.** The manifest lines are passed to `file` as arguments with no `--` before them, so a line that starts with a dash is an option. The upload check only looked for the path tricks its authors knew (absolute paths, `..`, spaces); `-fconf/pkg-signing.key` is none of them. Running a program without a shell stops shell injection, not option injection, and the check runs later, through another API, than the one that stored the line.

**Remediation**

- Put `--` before positional arguments so that no caller value can be read as an option.
- Validate stored input against what it must be (an allowlist for package paths), not against a list of known tricks — and check it again where it is used.
- Do not return a tool's raw output and error messages to the caller; report the result the feature needs.
- Keep signing keys out of the verification worker's reach.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the package files, the two release manifests, the verification settings and a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-package-manifest-file-chain/walkthrough.md`](../labs/soap-package-manifest-file-chain/walkthrough.md)

<a id="soap-inventory-sync-grep-chain"></a>
## 53. Legacy agent service: an inventory sync that only says in sync

`soap-inventory-sync-grep-chain` · SOAP API · Blind command injection · **Insane** · CWE-78, CWE-88, CWE-203

The monitoring agents ask the legacy `InventorySync` SOAP service whether a host's package and service inventory matches what they expect. The only answer is `inSync`, true or false. Every sync needs a ticket for the host, and the SOAP service does not issue them. The check runs a program directly, with no shell in between. The agent's sync signature is kept in a key file on the agent and never returned; NexaOps can only tell you whether a signature you give it is the right one.

**Objective:** Recover the sync signing key of `sync-agent-01` and have `ConfirmSync` accept it.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — InventorySync (with the ops console's sync tickets) (`POST /soap/InventorySync (SyncInventory)`) |
| API | SOAP · entry point `/soap/InventorySync?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapsync` (sync-agent-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with GNU grep 3.11, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector (grep -c FILTER… inventory/HOST.csv) / argv |
| Completion | `ConfirmSync` is called with the sync signing key of `sync-agent-01` — 12 hexadecimal characters, rotated on every reset and never returned by NexaOps — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_inventory_sync.py::secure_sync` |
| Regression test | `tests/e2e/test_api_lab53.py` |
| Availability | linux-docker |

**Learning objectives**

- Follow a SOAP fault to a second API, and find a GraphQL field the console never asks for through introspection.
- Send an array parameter in SOAP and see how each item becomes an argument of a program.
- Recognise that an argument vector still lets a caller add operands: a filter after the pattern is one more file for grep to read.
- Turn a true/false answer into a question about a file on the worker, and script a binary search (four questions per hexadecimal character).
- Fix it with an allowlist, `-e` before every pattern and `--` before the one file grep may read.

**Prerequisites**

- Lab 45 or 22 (blind answers read with a script), lab 28 (SOAP arrays) and lab 31 (GraphQL introspection).
- Python 3 or any scripting language, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. SOAP `InventorySync.SyncInventory` without a ticket faults: "A valid sync ticket is required; the ops console issues sync tickets per host." The WSDL says the same.
2. GraphQL introspection of `Host` shows `syncTicket`; `{ host(name: "db-01") { syncTicket { ticket } } }` calls `sync.ticket` on `sync-agent-01` and returns `IST-…` (15 minutes, one host).
3. `ConfirmSync` with a wrong signature faults and names the key file: `conf/sync-signing.key`.
4. The client sends `SyncInventory` with the ticket and the filters `-e`, `^[01234567][0-9a-f]…[0-9a-f]$` (12 positions) and `conf/sync-signing.key`; NexaOps forwards the array to `sync-agent-01` as `sync.run`.
5. `vulnerable_sync()` checks that no filter contains `..` or starts with `/`, then runs `["grep", "-c", "-e", "^[01234567]…$", "conf/sync-signing.key", "inventory/db-01.csv"]`: the third filter is one more file, and `inSync` is true exactly when the key matches the pattern.
6. 48 such questions read the key; `ConfirmSync(ticket, key)` accepts it.

**Root cause.** The filters are passed to grep as arguments with no `-e` and no `--`, so a filter can be an option or an extra file name. The check only refuses the path tricks its authors knew (`..` and absolute paths); a relative path to the key file is neither. Hiding grep's output does not help: its exit status is the answer, and a pattern can ask any question about the file.

**Remediation**

- Pass each caller value in a position that can only be data: `-e PATTERN` for patterns and `--` before file names.
- Allow only the filters the feature needs (plain words), not everything that is not a known trick.
- Remember that a boolean answer is an output channel: hiding output does not make an injection harmless.
- Keep signing keys out of the worker that runs caller-controlled commands.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the host inventories, the sync settings, a new sync signing key, no sync tickets and an empty sync history.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-inventory-sync-grep-chain/walkthrough.md`](../labs/soap-inventory-sync-grep-chain/walkthrough.md)

<a id="soap-backup-catalog-label-chain"></a>
## 54. Legacy agent service: a backup label the catalog rebuild runs

`soap-backup-catalog-label-chain` · SOAP API · Second-order injection · **Insane** · CWE-78, CWE-184, CWE-209, CWE-116

Partner backup tools read the signed backup catalog through the `BackupCatalog` SOAP service, and operators label each backup set with what it holds. A new label only reaches the catalog once the catalog has been rebuilt — nightly, or when an administrator asks the Automation API for it — and until then the service says so in a fault. The label check keeps command separators and line breaks out; the rebuild writes the catalog one shell command at a time. Store the right label, find who can rebuild, and read the catalog.

**Objective:** Read the backup catalog signing key of `catalog-agent-01` (rotated on every reset) through the `BackupCatalog` SOAP service.

| | |
|---|---|
| Feature | Monitoring-agent SOAP service — BackupCatalog, and the Automation API's catalog rebuild (`POST /soap/BackupCatalog (ListBackupSets, AnnotateBackupSet, GetCatalog)`) |
| API | SOAP · entry point `/soap/BackupCatalog?wsdl` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-soapcatalog` (catalog-agent-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash; dedicated worker for this lab |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash (echo "SET-ID  LABEL" >> catalog.txt, once per backup set) / shell |
| Completion | A `GetCatalog` reply from `catalog-agent-01` contains the current backup catalog signing key (`bck-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/soap_backup_catalog.py::secure_rebuild` |
| Regression test | `tests/e2e/test_api_lab54.py` |
| Availability | linux-docker |

**Learning objectives**

- Follow a stored value from the request that stores it to the later operation, in another API, that runs it.
- Explain which expansions a POSIX shell still performs inside double quotes (`$( )`, backticks, `$VAR`) and why a separator denylist misses them.
- Use an error message (a SOAP fault's detail) as the map to the next step of a chain.
- Use a second account's role, taken from the application's own pages, as one step of a chain.
- Script a multi-step, multi-role, multi-API chain end to end.

**Prerequisites**

- Lab 8 (second-order injection), lab 27 (a stored note run later) and lab 44 (an administrator's key as one step of a chain).
- curl or any HTTP client (SoapUI, Postman, Burp Suite) and the API keys of `marcus.chen` and `dana.whitfield` from Account → API access.

**Source to sink**

1. The operator calls `AnnotateBackupSet` on `/soap/BackupCatalog` with `<t:setId>BS-1001</t:setId><t:label>Ops shares $(cat conf/catalog.key)</t:label>`; NexaOps sends it to `catalog-agent-01` as `catalog.annotate`.
2. `vulnerable_annotate()` refuses `;`, `|`, `&` and line breaks and more than 120 characters — the label holds none of them — stores it in `state/sets.json` and marks the catalog out of date.
3. `GetCatalog` now answers with a `soap:Server` fault whose detail reads `The catalog is rebuilt nightly or by an administrator (POST /api/v2/admin/backup-catalog/rebuild).` The operator's key gets `403` there; the key of `dana.whitfield` (from that account's My account page) is accepted, and NexaOps sends `catalog.rebuild`.
4. `vulnerable_rebuild()` runs `echo "BS-1001  Ops shares $(cat conf/catalog.key)" >> catalog.txt` with `/bin/sh -c` for every set: BusyBox ash performs command substitution inside double quotes, so the key is written into the catalog.
5. The next `GetCatalog` (`catalog.get`) returns the catalog lines, the signing key among them.

**Root cause.** A stored value is pasted into a shell command line long after it was checked. The check looks for command separators, but inside double quotes the shell still expands `$( )`, backticks and variables, so the quotes around the label are no protection. The administrator-only rebuild and the stale-catalog fault are barriers, not fixes: the fault tells everyone where the rebuild is, and an administrator's key is one sign-in away for anyone who has the account.

**Remediation**

- Write files from the application, not with `echo` through a shell: a label is data, so it never belongs in a command line.
- Validate stored values with an allowlist of what the feature needs when they are stored, and treat them as untrusted again when they are used.
- Never rely on double quotes to neutralise a value in a shell command: `$( )`, backticks and `$VAR` expand inside them.
- Keep error messages for clients about the client's request; internal routes and procedures belong in the operator documentation.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the four backup sets and their labels, a current catalog, the catalog configuration and a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/soap-backup-catalog-label-chain/walkthrough.md`](../labs/soap-backup-catalog-label-chain/walkthrough.md)

<a id="graphql-smtp-probe-alias-oracle"></a>
## 55. Ops console GraphQL: one bit per alias against a rate limit

`graphql-smtp-probe-alias-oracle` · GraphQL API · Blind command injection · **Very Hard** · CWE-78, CWE-20, CWE-799, CWE-203

Before a site's outbound mail moves to another relay, engineers ask the mail gateway whether the relay's SMTP port answers. The ops console GraphQL gives them exactly one bit back — open or not — with no output and no errors. Probes leave the data centre, so they are fenced three ways: a cap per operation, a cap per batch and a per-key rate counted across every web process. The gateway also holds the credential it uses for the upstream relay; NexaOps never shows it, but it will tell you whether a credential you found is the right one.

**Objective:** Recover the 8-character SMTP relay credential of `smtp-gql-01` (rotated on every reset, never returned by any operation) and prove it with `verifyRelayCredential`.

| | |
|---|---|
| Feature | Ops console GraphQL — mail relay probes and the relay credential (`POST /graphql (Query.probeSmtp, Query.mailRelay, Mutation.verifyRelayCredential)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlsmtp` (smtp-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with OpenBSD netcat, dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 (nc -z -w 1 HOST 25 >/dev/null 2>&1) / shell |
| Completion | `verifyRelayCredential` is called with the correct SMTP relay credential of `smtp-gql-01` — a value rotated on every reset and never returned by any operation — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_smtp_probe.py::secure_probe` |
| Regression test | `tests/e2e/test_api_lab55.py` |
| Availability | linux-docker |

**Learning objectives**

- Map layered limits from their refusals: what each one counts (fields, operations, HTTP requests) and per what (operation, batch, API key).
- Confirm a shell behind a one-bit answer with a calibration pair (a command that succeeds, one that fails) when output and errors are discarded.
- Budget an extraction: 16 candidates per character as 16 aliases in one operation, 5 operations in one batch, so two HTTP requests read 8 characters.
- Explain why counting requests does not limit work when one request can carry many aliases and operations, and why the real fix is in the worker.

**Prerequisites**

- Lab 34 (aliases against a request-counting rate limit) and lab 38 (batched GraphQL operations).
- Python 3 (or any scripting language) to build the requests, and your NexaOps API key from My account → API access.

**Source to sink**

1. The client sends a batch of up to 5 operations, each with up to 16 aliases such as `c3: probeSmtp(host: "x;[ $(cut -c1 conf/smtp-relay.pass) = 3 ] #") { open }`.
2. NexaOps' policy `probe_limits()` counts the probeSmtp selections of every operation (at most 16), the operations of the batch (at most 5) and the key's requests with probes in the shared audit log (at most 5 a minute), then lets the request through.
3. Each alias is a separate `smtp.probe` call to `smtp-gql-01`; `vulnerable_probe()` checks only the length and runs `nc -z -w 1 x;[ $(cut -c1 conf/smtp-relay.pass) = 3 ] # 25 >/dev/null 2>&1` with dash: `#` comments out the port and the redirection, and the exit status of the test becomes `open`.
4. Exactly one alias per operation answers true: two requests read the 8 characters, and `verifyRelayCredential` with them completes the lab.

**Root cause.** The gateway builds a shell command line from the probe's host and trusts that discarding the output hides everything. The exit status still leaks one bit per call, and the limits in front of it count requests, operations and fields — never what a single field can be made to ask.

**Remediation**

- Validate the host as an IP address or host name in the worker and run nc from an argument vector, ending options with `--`.
- Limit the work a request causes (a cost per field, aliases included), not only the number of HTTP requests.
- Treat a boolean answer as an output channel: it is enough to read any file the worker can read.
- Rate-limit and alert on credential checks, and keep long-lived credentials out of files the probe's user can read.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: a new relay credential, the relay list and an empty audit log.
- Trigger from the Academy (Reset lab environment). The per-key probe counter lives in NexaOps' audit log and simply ages out after a minute.
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-smtp-probe-alias-oracle/walkthrough.md`](../labs/graphql-smtp-probe-alias-oracle/walkthrough.md)

<a id="graphql-cert-upload-multipart-name"></a>
## 56. Ops console GraphQL: a certificate upload's file name

`graphql-cert-upload-multipart-name` · GraphQL API · File-based injection · **Very Hard** · CWE-78, CWE-73, CWE-184

Platform engineers keep the TLS certificates of the internal services in a store behind the ops console's GraphQL backend. `uploadCertificate` takes the certificate as a file: the request is a GraphQL multipart request, with the query in one form field, a map in another and the certificate as a file part. Three layers stand in front of the store: a request screening policy that refuses shell characters in every value given to the mutation, NexaOps' own checks of the upload, and the store's rule for the names it keeps. The store identifies every certificate with a command before it reads the subject and expiry.

**Objective:** Make the certificate store `certs-gql-01` execute `whoami` while it stores an uploaded certificate.

| | |
|---|---|
| Feature | Ops console GraphQL — certificate store (`POST /graphql (Mutation.uploadCertificate, multipart/form-data)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlcerts` (certs-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with file 5.46 and OpenSSL 3.5, dedicated worker for this lab |
| Shell / invocation | bash -c (GNU bash 5.2): file -b 'certs/<uploaded file name>' / shell |
| Completion | The audit wrapper on `certs-gql-01` records `whoami` running inside a `certs.upload` operation (a certificate stored through uploadCertificate) while the store uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_cert_upload.py::secure_upload` |
| Regression test | `tests/e2e/test_api_lab56.py` |
| Availability | linux-docker |

**Learning objectives**

- Send a GraphQL multipart request (operations, map, file part) with curl and from a script, and see where each part of it ends up in the resolver.
- Find what a request policy does not see: it screens GraphQL values, but an Upload's file name comes from the part's Content-Disposition header, not from the document or the variables.
- Map layered checks — the screening policy, NexaOps' upload checks, the store's name rule — from their refusals before choosing a way through.
- Break out of single quotes with a quote and use bash command substitution where separators and redirections are blocked.
- Explain why a generated storage name and an argument vector remove the bug, where more blocked characters would not.

**Prerequisites**

- Lab 42 (a file name inside an upload reaching bash) and lab 31 (GraphQL with curl and introspection).
- curl 7.x or later (its -F option sends multipart/form-data) or Python, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. The client sends `POST /graphql` as multipart/form-data: `operations` = `{"query": "mutation ($file: Upload!) { uploadCertificate(file: $file) { name } }", "variables": {"file": null}}`, `map` = `{"0": ["variables.file"]}` and a file part `0` with `filename="a'$(whoami)'.crt"`.
2. NexaOps' GraphQL framework puts the part into `variables.file` as `{filename, content_type, content}`. The request screening policy (`_upload_screening`) checks every string value given to `uploadCertificate` — the file is not a string, so its name is never screened.
3. `_upload()` checks the upload: a `.crt`/`.pem` suffix, at most 100 characters, no `/` or `\`, PEM content under 64 KB. It sends the name and the content to `certs-gql-01` as `certs.upload`.
4. `vulnerable_upload()` refuses names with `;`, `&`, `|`, backticks, `<`, `>` or line breaks, writes the file as `certs/a'$(whoami)'.crt` and runs `bash -c "file -b 'certs/a'$(whoami)'.crt'"`: the quote closes the quoting and bash expands `$(whoami)`.
5. `file` answers that it cannot open `certs/asvc-agent.crt`, and the store's error message carries that answer — the output of `whoami` — back to the client.

**Root cause.** The store pastes the uploaded file name into a bash command line. Each layer checks what its author expected: the screening policy only sees GraphQL values, NexaOps checks the suffix and path, and the store blocks command separators. None of them makes a name safe for a shell — the single quote and `$(…)` stay — and the name that arrives in a multipart part's header is not where the policy looks.

**Remediation**

- Never build a command line from a file name: store uploads under generated names and keep the original name as data.
- Run tools with an argument vector (`subprocess.run(["file", "-b", "--", path])`), or do the work in the application (parse the certificate with a library).
- When a request policy screens input, screen every input the resolver uses — upload names, content types, headers — or better, validate inside the resolver where the value is used.
- Validate names with an allowlist, not a list of forbidden characters.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the three certificates of the store, its index and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-cert-upload-multipart-name/walkthrough.md`](../labs/graphql-cert-upload-multipart-name/walkthrough.md)

<a id="graphql-job-env-bash-env"></a>
## 57. Ops console GraphQL: job environment overrides and bash

`graphql-job-env-bash-env` · GraphQL API · Environment-specific behaviour · **Very Hard** · CWE-78, CWE-15, CWE-184, CWE-454

The ops console runs maintenance jobs on a job runner, and an operator may override a job's settings for one run. The jobs read their settings from environment variables, so an override is a variable name and a value. After a 2025 review the runner checks both: a strict name format, a denylist of the variables that change how programs are found or how the shell behaves, and a character set for values with no spaces, quotes or shell metacharacters. Operators may also keep free-form notes with each job. Nothing you send is ever pasted into a command line.

**Objective:** Make the job runner `jobs-gql-01` execute `whoami` while it runs a job.

| | |
|---|---|
| Feature | Ops console GraphQL — job runs with setting overrides, and job notes (`POST /graphql (Query.jobs, Mutation.saveJobNotes, Mutation.runJob)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqljobs` (jobs-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with GNU bash 5.2, dedicated worker for this lab |
| Shell / invocation | bash 5.2 — bash bin/nxo-job JOB from an argument vector, with the overrides in its environment / argv |
| Completion | The audit wrapper on `jobs-gql-01` records `whoami` running inside a `jobs.run` operation (a job run) while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_job_env.py::secure_run` |
| Regression test | `tests/e2e/test_api_lab57.py` |
| Availability | linux-docker |

**Learning objectives**

- Map an input policy rule by rule from its refusals (name format, denylist, value character set) before attacking it.
- Fingerprint the interpreter from an error message: `FILE: line N: …` is bash; dash says `FILE: N: …`.
- Know the variables a shell acts on at startup: a non-interactive bash runs the file named by BASH_ENV before the script.
- Combine two harmless features — a file you can write (job notes) and a variable you can set — into execution.
- Replace an environment denylist with an allowlist of the settings a job documents.

**Prerequisites**

- Lab 10 (behaviour only bash has) and lab 41 (a layered denylist).
- curl or any HTTP client, and your NexaOps API key from My account → API access.

**Source to sink**

1. The client saves the notes `whoami` with `saveJobNotes(job: "disk-report", notes: "whoami")`; the runner writes them to `jobs/disk-report/notes.txt`.
2. The client sends `runJob(input: {job: "disk-report", env: [{name: "BASH_ENV", value: "jobs/disk-report/notes.txt"}]})`; NexaOps forwards the input to `jobs-gql-01` as `jobs.run`.
3. `vulnerable_run()` applies the override policy: `BASH_ENV` has a valid name, is not on the denylist (PATH, LD_*, IFS, ENV, PS4, SHELLOPTS, BASHOPTS, PROMPT_COMMAND) and its value uses allowed characters.
4. The runner executes `["bash", "bin/nxo-job", "disk-report"]` with `BASH_ENV=jobs/disk-report/notes.txt` in its environment; a non-interactive bash sources that file before the script, so `whoami` runs and its output is the first line of the job's output.

**Root cause.** The runner lets callers set environment variables for a shell and decides which ones are dangerous with a denylist. bash acts on more variables than the list names — BASH_ENV makes every non-interactive bash run a file first — and another feature lets the same caller write that file.

**Remediation**

- Allowlist the settings a job documents (names and strict values); never denylist environment variables.
- Start jobs with a clean environment (`env -i` plus the allowed settings), or pass settings as arguments or a file the runner writes.
- Keep user-writable files (notes, uploads) out of the paths a shell or interpreter may load code from.
- Prefer `bash --norc --noprofile` and `sh` for non-interactive runners only as defence in depth, not as the fix.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the job runner script, the three jobs, their notes and data, and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-job-env-bash-env/walkthrough.md`](../labs/graphql-job-env-bash-env/walkthrough.md)

<a id="graphql-resolver-test-dig-options"></a>
## 58. Ops console GraphQL: resolver test options past a denylist

`graphql-resolver-test-dig-options` · GraphQL API · Argument injection · **Very Hard** · CWE-78, CWE-88, CWE-184

Engineers debug DNS from the ops console: the GraphQL query `resolverTest` asks one of the data centre resolvers a question with dig and returns dig's whole answer, and engineers may add a few dig settings of their own. dig runs from an argument vector, without a shell. After a review, a resolver test policy was put in front of it: a shape for every setting, at most six of them, a character set for values and a list of the dig options that read files or keys. Signed tests use the node's own TSIG key, which NexaOps never shows.

**Objective:** Make `resolverTest` on `resolve-gql-01` return the node's TSIG secret (the `secret` of the key `resolver-test`, 44 base64 characters).

| | |
|---|---|
| Feature | Ops console GraphQL — resolver tests (`POST /graphql (Query.resolverTest)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlresolve` (resolve-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with BIND dig 9.20, dedicated worker for this lab |
| Shell / invocation | none — execve() argument vector (dig +time=1 +tries=1 SETTINGS… @SERVER NAME) / argv |
| Completion | A `resolverTest` reply from `resolve-gql-01` carries the current TSIG secret of the key `resolver-test` — a value rotated on every reset and never returned by NexaOps otherwise — while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_resolver_test.py::secure_test` |
| Regression test | `tests/e2e/test_api_lab58.py` |
| Availability | linux-docker |

**Learning objectives**

- Use a GraphQL input object type found by introspection, and read every refusal of a policy before attacking it.
- Recognise an argument vector that stops shell injection but still hands the caller's settings to a program as options.
- Fingerprint the program behind a feature from its output (dig's `; <<>> DiG 9.20 <<>>` header echoes its command line) and read its manual for options that read files.
- Explain why comparing whole arguments against a denylist misses options written with their value attached (`-fFILE`).
- Replace the denylist with an exact allowlist of settings and typed values.

**Prerequisites**

- Lab 41 or 52 (options inside an argument vector) and lab 31 (GraphQL with curl and introspection).
- curl or any GraphQL client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `resolvers` names the resolver `core-fra1` and the key file signed tests use: `conf/resolver.tsig`.
2. The client sends `resolverTest(input: {name: "web-01.nexaops.internal", server: "core-fra1", options: ["-fconf/resolver.tsig"]})`; NexaOps forwards the input to `resolve-gql-01` as `resolver.test`.
3. `vulnerable_test()` applies the resolver test policy: the setting starts with `-`, has no spaces and is not `-f`, `-k` or `-y` — the denylist compares whole arguments.
4. The node runs `["dig", "+time=1", "+tries=1", "-fconf/resolver.tsig", "@127.0.0.11", "web-01.nexaops.internal"]`: dig reads the value attached to `-f` as a batch file and runs each of its lines as a query, printing every line in its `; <<>> DiG 9.20 <<>>` header.
5. One of those lines is `secret "…";` — the reply's `output` carries the TSIG secret.

**Root cause.** The policy decides what a setting is by comparing it, whole, against a list of option names, while dig decides by its own parser, which accepts an option's value attached to its letter. An argument vector keeps the shell out but still hands the caller's settings to dig as options, and dig has an option that reads any file the node can read and repeats it line by line.

**Remediation**

- Allowlist exact settings and typed values; never denylist option names.
- Better: expose typed fields (`type: MX`, `tcp: true`) and build the argument vector yourself.
- Keep keys the feature does not need out of its worker's reach, and do not return a tool's raw output to the caller.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the resolver test settings, a new TSIG key and an empty audit log.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-resolver-test-dig-options/walkthrough.md`](../labs/graphql-resolver-test-dig-options/walkthrough.md)

<a id="graphql-deprecated-facts-chain"></a>
## 59. Ops console GraphQL: a deprecated facts import

`graphql-deprecated-facts-chain` · GraphQL API · Basic command injection · **Insane** · CWE-78, CWE-77, CWE-20, CWE-477

Provisioning scripts describe a new host in a small facts file, upload it through the Automation API and import it into the fleet inventory with the ops console GraphQL. The import checks that the host answers a ping from the facts gateway, and the current importer is strict about what it pings. But schemas keep their history: an older importer is still there for old scripts, and the schema no longer lists it by default. Find it, find out what it does with the file you uploaded, and make the facts gateway show you its signing key.

**Objective:** Read the fleet enrolment key of `facts-gql-01` (rotated on every reset) through the ops console GraphQL.

| | |
|---|---|
| Feature | Ops console GraphQL — host facts import (with the Automation API's facts uploads) (`POST /graphql (mutation importFacts)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlfacts` (facts-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim) with iputils ping, dedicated worker for this lab |
| Shell / invocation | /bin/sh → dash 0.5.12 / shell |
| Completion | A host facts import reply from `facts-gql-01` contains the current fleet enrolment key (`fek-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_host_facts.py::secure_import_legacy` |
| Regression test | `tests/e2e/test_api_lab59.py` |
| Availability | linux-docker |

**Learning objectives**

- Know that GraphQL introspection hides deprecated fields by default, and list them with `fields(includeDeprecated: true)`.
- Treat a deprecated field as live code: it answers, and it may be older than the checks its replacement has.
- Recognise second-order injection across APIs: a value accepted as free text by a REST upload is run later by a GraphQL mutation.
- Use command separators in a stored value and read the command's output in the mutation's reply.
- Chain a REST upload and a GraphQL mutation into one exploit and script it end to end.

**Prerequisites**

- Labs 31 (GraphQL introspection) and 21 (a stored value run later).
- curl or any HTTP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `POST /api/v2/facts/uploads` (text/plain) stores the facts file on `facts-gql-01` (`facts.upload`): keys must be lower-case words and a `hostname=` line must exist, but values are free text. The reply names the import mutation, `importFacts(uploadId)`.
2. `mutation { importFacts(uploadId: "FU-…") { … } }` refuses a host name that is not one: `hostname must be a host name or IP address`.
3. `__type(name: "Mutation") { fields(includeDeprecated: true) { name isDeprecated deprecationReason } }` shows `importHostFacts`, deprecated with "Use importFacts." — default introspection leaves it out.
4. `mutation { importHostFacts(uploadId: "FU-…") { output } }` sends `facts.import.legacy`; `vulnerable_import_legacy()` reads the stored `hostname=` value and runs `ping -c 1 -W 1 {hostname}` through /bin/sh.
5. With `hostname=127.0.0.1;ls conf` and then `hostname=127.0.0.1;cat conf/fleet-enrolment.key`, the reply's `output` holds the ping and then the key.

**Root cause.** The fix that made host names safe was written into the new importer only. The old one was deprecated — hidden from default introspection, not removed — and still pastes a stored value into a shell command line. The upload accepts any text as a value because it cannot know which importer will read it.

**Remediation**

- Remove deprecated fields once their callers are gone; until then, give them the same checks as their replacement (share one code path).
- Validate a stored value where it is used, not only where it is accepted: `require_host(hostname)` before every import.
- Never build command lines from data: `["ping", "-c", "1", "-W", "1", "--", host]`.
- Include deprecated fields in security reviews and tests; they are part of the API surface.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the sample facts upload, the import history, the importer configuration and a new fleet enrolment key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-deprecated-facts-chain/walkthrough.md`](../labs/graphql-deprecated-facts-chain/walkthrough.md)

<a id="graphql-admin-export-redirect-chain"></a>
## 60. Ops console GraphQL: an administrator's export job

`graphql-admin-export-redirect-chain` · GraphQL API · Output redirection · **Insane** · CWE-78, CWE-73, CWE-184

Administrators export the access audit trail for auditors and the SIEM with the ops console's export jobs, and the console's GraphQL schema shows them to everyone who asks — but they refuse an operator. A job answers with nothing more than an id and a status, and the file it wrote is collected later from the Automation API. The export tool runs on a BusyBox node that only checks the end of what it is given. Find the role that may run the jobs, then make one job leave behind a file nobody asked for, and collect it.

**Objective:** Read the export signing key of `exportjobs-gql-01` (rotated on every reset) through the Automation API.

| | |
|---|---|
| Feature | Ops console GraphQL — audit trail export jobs, and the Automation API's export downloads (`POST /graphql (Query.exportJobs, Mutation.createExportJob)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlexports` (exportjobs-gql-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash; dedicated worker for this lab |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash (sh scripts/nxo-export.sh FORMAT > exports/FILE) / shell |
| Completion | A download from the export folder of `exportjobs-gql-01` (`GET /api/v2/exports/{file}`) returns the current export signing key (`exs-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_export_jobs.py::secure_create` |
| Regression test | `tests/e2e/test_api_lab60.py` |
| Availability | linux-docker |

**Learning objectives**

- Read a GraphQL schema for features the current role cannot use, and recognise a role check as a barrier, not a fix.
- Use a second account's role, taken from the application's own pages, as one step of a chain.
- Exploit a blind command injection by redirecting a second command's output into a folder another API serves.
- Explain why checking a file name's suffix, a leading `/` and `..` says nothing about the shell syntax it holds.
- Script a multi-role, multi-API chain end to end.

**Prerequisites**

- Lab 32 (a GraphQL export written into a served folder), lab 44 and lab 54 (an administrator's key as one step of a chain).
- curl or any HTTP client (Altair, Insomnia, Burp Suite) and the API keys of `marcus.chen` and `dana.whitfield` from Account → API access.

**Source to sink**

1. `{ exportJobs { id } }` with the operator's key answers `Export jobs are an administrator feature.`; the key of `dana.whitfield` (from that account's My account page) lists the jobs, each with a `download` path under `/api/v2/exports/`.
2. `createExportJob(input: {format: CSV, fileName: "a.csv;cat conf/export-signing.key>exports/k.csv"})` reaches `exportjobs-gql-01` as `exports.create` with `fileName` unchanged.
3. `vulnerable_create()` checks the `.csv` suffix, the length, a leading `/` and `..` — the name passes all four — and runs `sh scripts/nxo-export.sh csv > exports/a.csv;cat conf/export-signing.key>exports/k.csv` with `/bin/sh -c`. BusyBox ash runs both commands; only `{"id": "EXJ-…", "status": "completed"}` comes back.
4. `GET /api/v2/exports/k.csv` with the administrator's key sends `exports.fetch`; `fetch_file()` returns the file the second command wrote — the signing key.

**Root cause.** A client-supplied file name is pasted into a shell command line after a `>` redirection. The checks look at what a file name should end with and where it may point, not at what the shell does with it, so a `;` ends the export and starts any other command, whose own redirection writes into a folder another API serves. The administrator role and the missing output are barriers, not fixes: the schema shows the jobs to everyone, an administrator's key is one sign-in away for anyone with the account, and the download API gives every blind command a way to talk.

**Remediation**

- Never build a shell command line to write a file: run the tool from an argument vector and write its output from the application.
- Accept file names from an allowlist (letters, digits, `._-`, the expected suffix) and keep them inside the export folder.
- Do not hand export folders to clients wholesale; serve the files the jobs created, by job id.
- Hide administrator-only fields from other roles' schemas, and treat role checks as access control, not input validation.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: the audit trail, the export tool, three export jobs and their files, the export configuration and a new signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-admin-export-redirect-chain/walkthrough.md`](../labs/graphql-admin-export-redirect-chain/walkthrough.md)

<a id="graphql-fleet-relay-quoting-chain"></a>
## 61. Fleet GraphQL: a relay task quoted for the wrong shell

`graphql-fleet-relay-quoting-chain` · GraphQL API · Environment-specific behaviour · **Insane** · CWE-78, CWE-77, CWE-116, CWE-436

Edge sites reach the core datacenter through relays. The Automation API lists the relays and what waits in their queues; fleet tooling queues tasks and flushes the queues through the fleet gateway's GraphQL endpoint, which answers no introspection. Each task is a command line the relay runs. Its text is refused if it contains a separator, and the queue quotes it carefully — with bash. Find the gateway's relay operations, find out which shell runs the queue, and make the relay show you its signing key.

**Objective:** Read the relay signing key of `relay-gql-01` (rotated on every reset) through the fleet GraphQL endpoint.

| | |
|---|---|
| Feature | Fleet GraphQL — relay queue (with the Automation API's relay list) (`GET /api/v2/fleet/relay`) |
| API | GraphQL · entry point `/graphql/fleet` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqlrelay` (relay-gql-01) |
| Environment | Linux container — Debian 13 (python:3.12-slim): the queue is quoted by bash 5.2, the relay's /bin/sh is dash 0.5.12 |
| Shell / invocation | bash 5.2 (printf %b and %q when a task is queued) → /bin/sh = dash 0.5.12 (when the queue is flushed) / shell |
| Completion | A relay queue flush reply from `relay-gql-01` contains the current relay signing key (`rsk-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_fleet_relay.py::secure_flush` |
| Regression test | `tests/e2e/test_api_lab61.py` |
| Availability | linux-docker |

**Learning objectives**

- Make a GraphQL endpoint without introspection name its mutations through field suggestions, starting from the words another API uses.
- Read how bash's `printf %q` quotes a string: backslashes for printable text, ANSI-C `$'…'` quoting as soon as a control character appears.
- Fingerprint the shell that runs a command line from what it does to `$'…'`: bash decodes it, dash forwards `$` and the backslashes literally.
- Recognise quoting written for one shell and run by another as an injection, and turn decoded escapes (`\001`, `\047`, `\073`) into a breakout that the typed-text filter never sees.
- Chain a REST lookup and two GraphQL mutations (store, then run) into one exploit and script it end to end.

**Prerequisites**

- Lab 37 (field suggestions on the fleet gateway) and lab 49 or 44 (shell differences on Linux).
- curl or any HTTP client, and your NexaOps API key from Account → API access (or Developers).

**Source to sink**

1. `GET /api/v2/fleet/relay` lists the relays (`rly-ams1-…`, rotated on every reset), each task's `nxo-relay` command line and the last flush, and says that tasks are queued and flushed through the fleet gateway (GraphQL, /graphql/fleet).
2. `/graphql/fleet` refuses introspection, but `mutation { queueRelay }` answers "Did you mean 'queueRelayTask'?" and `mutation { flushQueue }` "Did you mean 'flushRelayQueue'?"; argument and field names come the same way.
3. `queueRelayTask(relayId, label)` sends `relay.queue`: `queue_task()` refuses a label containing `;`, `|`, `&`, `$`, backticks or control characters as typed, decodes its escapes with bash `printf '%b'`, quotes the result with bash `printf '%q'` and stores `nxo-relay --relay … --label <quoted>`.
4. A tab (`probe\tA`) is stored as `$'probe\tA'`, and the flush forwards `$probe\tA`: the relay's shell does not know ANSI-C quoting — it is dash.
5. `flushRelayQueue(relayId)` sends `relay.flush`; `vulnerable_flush()` runs each stored line with /bin/sh. The label `\001\047\073cat conf/relay-signing.key\073#` is stored as `$'\001\';cat conf/relay-signing.key;#'`; dash reads `$` and the single-quoted `\001\`, then `;cat conf/relay-signing.key;` and a comment, and the key is in the flush's `output`.

**Root cause.** The queue quotes each label correctly — for bash. `printf %q` may use `$'…'`, which only bash, ksh and zsh understand, and the line is run by /bin/sh, which on Debian is dash. The filter only looks at the label as typed, before the escapes it allows are decoded, so it never sees the quote and separators it was written to stop.

**Remediation**

- Do not build command lines at all: run `nxo-relay` with an argument vector (`["sh", "bin/nxo-relay", "--relay", relay, "--label", label]`).
- If a command line must be stored, quote it for the shell that will run it — POSIX single quotes (`shlex.quote`) work in every sh — and run it with that shell explicitly.
- Validate data after decoding it, not before: check the decoded label, and refuse control characters.
- Keep the relay signing key away from the process that runs queued tasks.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: two relays with new relay ids and empty queues, `nxo-relay`, the relay configuration and a new relay signing key.
- Trigger from the Academy (Reset lab environment).
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-fleet-relay-quoting-chain/walkthrough.md`](../labs/graphql-fleet-relay-quoting-chain/walkthrough.md)

<a id="graphql-config-template-upload-chain"></a>
## 62. Ops console GraphQL: a configuration template from the file library

`graphql-config-template-upload-chain` · GraphQL API · Second-order injection · **Insane** · CWE-78, CWE-73, CWE-116

The configuration agents render templates for each managed host through the ops console's GraphQL backend before they roll a file out. The console's own pages never ask for a rendering, so nothing on screen says the field exists — only the schema does, and it says the templates come from the file library on the Files page. The library keeps what the uploader's browser called the file, and the renderer, on a BusyBox node, uses whatever the library kept. Find the field, store the right template, and render it.

**Objective:** Read the configuration template signing key of `templates-gql-01` (rotated on every reset) through the ops console GraphQL backend.

| | |
|---|---|
| Feature | Ops console GraphQL — configuration templates, and the Files page (document library) (`POST /graphql (introspection, the schema's Query type)`) |
| API | GraphQL · entry point `/graphql` |
| Vulnerable parameter | found during the lab (walkthrough) |
| Account | `marcus.chen` (operator) |
| Worker | `agent-gqltemplates` (templates-gql-01) |
| Environment | Linux container — Alpine Linux (python:3.12-alpine), BusyBox userland, no bash; dedicated worker for this lab |
| Shell / invocation | /bin/sh → BusyBox 1.37 ash (sed -e "s/{{host}}/HOST/g" … "templates/NAME") / shell |
| Completion | A `renderConfigTemplate` reply from `templates-gql-01` contains the current template signing key (`tpk-…`, rotated on every reset), while the worker uses its vulnerable implementation. |
| Secure implementation | `services/agent/nexaops_agent/labs/gql_config_templates.py::secure_render` |
| Regression test | `tests/e2e/test_api_lab62.py` |
| Availability | linux-docker |

**Learning objectives**

- Use GraphQL introspection to find a field the application's pages never call, and read its description as a map.
- Follow a stored value — an uploaded file's name — from the page that stores it to a later API call that uses it.
- Explain which expansions a POSIX shell performs inside double quotes (`$( )`, `$VAR`) and why a file name is untrusted input.
- Work within a constraint (no `/` in a file name) by changing directory inside the command.
- Script a chain across the normal pages and an API end to end.

**Prerequisites**

- Lab 5 (a file name reaches a command line), lab 8 (second-order injection) and lab 31 (GraphQL introspection).
- curl or any HTTP client and a browser signed in as `marcus.chen`; the API key from Account → API access.

**Source to sink**

1. `{ __type(name: "Query") { fields { name description } } }` lists `renderConfigTemplate(documentId, host)`: "Templates come from the file library (Files → Operations or Network) …". No console page calls it.
2. Files → Operations → Upload with the file name `t$(cd conf&&cat template-signing.key).tmpl`: `library.client_filename()` drops only a directory part, so the document keeps that name; its download link on the Files page shows the document id.
3. `renderConfigTemplate(documentId: "<id>", host: "app-01")` reads the document and sends its name and text to `templates-gql-01` as `templates.render`.
4. `vulnerable_render()` checks the `.tmpl` suffix, the length and that the name has no `/`, writes the text to `templates/<name>` and runs `sed -e "s/{{host}}/app-01/g" … "templates/t$(cd conf&&cat template-signing.key).tmpl"` with `/bin/sh -c`: BusyBox ash runs the command substitution inside the double quotes.
5. sed cannot open `templates/ttpk-….tmpl`; its error message, with the key in it, is the rendering's `output`.

**Root cause.** A file name chosen by whoever uploaded the file is stored, then pasted into a shell command line by another feature, long after the upload. Double quotes keep spaces together but still expand `$( )` and `$VAR`, and the only rule on the name — no directory part — does not stop a command that changes directory itself. Keeping the field off the console's pages hides nothing: introspection lists it.

**Remediation**

- Never put a stored or client-supplied file name into a command line: store files under names the application generates, and run tools from an argument vector.
- Treat every stored value as untrusted when it is used, whichever feature stored it and however long ago.
- Validate uploaded file names against an allowlist when they are stored, and display the original name only as text.
- Turn introspection off where clients do not need it, and remove fields no client uses.

**Reset procedure**

- Wipe the worker workspace `/srv/agent` and re-seed it: an empty template folder, the renderer configuration and a new signing key.
- Trigger from the Academy (Reset lab environment). Templates uploaded to the file library stay there; delete them on the Files page.
- NexaOps datasets restored: none

Walkthrough: [`labs/graphql-config-template-upload-chain/walkthrough.md`](../labs/graphql-config-template-upload-chain/walkthrough.md)
