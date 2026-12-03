# API labs plan: 25 REST, SOAP and GraphQL labs for the NexaOps OS Command Injection range

Spec: `../../templates/api-labs.md` (user decision 2026-12-03). This file is the plan the build follows.

## Where the APIs live in NexaOps

All three are part of NexaOps (the target app), served by the `web` service and reached through the existing
gateway on the NexaOps port (8480). No new published port; the gateway is unchanged (it passes every path through
and only touches HTML).

| API | Story in NexaOps | Entry points | Documented by |
|---|---|---|---|
| REST | the **Automation API** for scripts and CI pipelines | `/api/v2/...`, the retired `/api/v1/...` (still answering) | OpenAPI 3.0 at `/api/openapi.json` |
| SOAP | the **legacy monitoring-agent integration** kept for older agents and partner tools | `/soap/<Service>` | a WSDL per service at `/soap/<Service>?wsdl` |
| GraphQL | the **ops console GraphQL** behind the newer console client | `/graphql` (introspection on), `/graphql/fleet` (introspection off, lab 37 only) | introspection |

- **Access, as a real product gives it:** every user has an API key on **Account → API access** (`nxo_live_…`).
  REST and GraphQL take it as `Authorization: Bearer <key>` (or `X-API-Key`); SOAP takes a WS-Security
  `UsernameToken` with the NexaOps user name and the key as the password. A **Developers** page (`/developers`)
  lists the base URLs, the OpenAPI document, every WSDL and the GraphQL endpoint with a sample request.
- Session cookies and CSRF are not used on `/api`, `/soap` and `/graphql` (key-only, as an automation API is).
- **SOAP parsing:** `defusedxml` with DTDs forbidden (no DTD, no entities, no XXE); character references and
  CDATA work. **GraphQL:** `graphql-core`. Both pinned in `services/web/requirements.txt` and installed at image
  build time.
- **Isolation unchanged:** each API lab has its **own worker container** (`agent-<name>`, one lab module each,
  same hardening, `labnet` only). NexaOps only forwards the request to that worker, as for the 13 existing labs.
  The vulnerable/secure switch, reset and completion evidence live in the worker, exactly as today.

## The 25 labs

Numbers continue after the 13 existing labs. Ids follow this range's own kebab-case scheme (no code prefixes).
Category = the API type (`rest-api`, `soap-api`, `graphql-api`); `technique` = one of the range's 7 categories.

| # | id | Title | API | Level | technique | Worker (shell) | API-only skill | Completion |
|---|---|---|---|---|---|---|---|---|
| 14 | rest-ping-path-target | Automation API: a ping target in the URL path | REST | beginner | basic | agent-apiping (dash) | path parameter, percent-encoding a payload in a path segment | audit-command |
| 15 | rest-report-nested-json | Automation API: report export from a nested JSON body | REST | beginner | output-redirection | agent-apireport (dash) | nested JSON objects in a typed body | served-file |
| 16 | rest-upload-path-filename | Automation API: a raw upload named in the path | REST | beginner | file-based | agent-apifiles (BusyBox ash) | `PUT` with a raw `application/octet-stream` body, name in the path | audit-command |
| 17 | rest-traceroute-content-type | Automation API: traceroute through a legacy content type | REST | intermediate | basic | agent-apitrace (dash) | switching the content type (JSON is schema-checked; form and XML bodies are not) | audit-command |
| 18 | rest-v1-log-export-find | Automation API: the retired v1 log export | REST | intermediate | argument-injection | agent-apilogexport (argv: `find`) | an old API version still live (`/api/v1` beside `/api/v2`) | audit-command |
| 19 | rest-log-cursor-file | Automation API: a forged pagination cursor | REST | intermediate | file-based | agent-apilogs (dash) | decoding and re-encoding a base64url JSON pagination cursor | returned-value |
| 20 | rest-host-export-fields-bash | Automation API: field selection in a bash export | REST | advanced | environment-specific | agent-apiexport (bash) | field-selection (`fields=`) parameter; bash brace expansion past a filter | returned-value |
| 21 | rest-check-method-override | Automation API: a synthetic check saved through a method override | REST | advanced | second-order | agent-apichecks (dash) | `X-HTTP-Method-Override` (validation keys on the real method) | audit-command |
| 22 | rest-batch-dns-blind | Automation API: a lookup queued through the batch endpoint | REST | advanced | blind | agent-apibatch (dash) | the batch endpoint (sub-requests skip the per-route validation) | timing |
| 23 | soap-agent-ping-wsdl | Legacy agent service: reading the WSDL to ping a host | SOAP | beginner | basic | agent-soapping (dash) | reading the WSDL (operation, namespace, types) and building the envelope | audit-command |
| 24 | soap-history-export-soapaction | Legacy agent service: an export behind its SOAPAction | SOAP | beginner | output-redirection | agent-soaphistory (BusyBox ash) | the `SOAPAction` header (the service dispatches on it) | served-file |
| 25 | soap-config-upload-base64 | Legacy agent service: a base64 configuration upload | SOAP | beginner | file-based | agent-soapconfig (dash) | WSDL complex types: `xsd:base64Binary` content beside a file name | audit-command |
| 26 | soap-wssecurity-created-timing | Legacy agent service: a WS-Security timestamp checked by the shell | SOAP | intermediate | blind | agent-soapauth (dash) | WS-Security `UsernameToken` header fields (`wsu:Created`) | timing |
| 27 | soap-maintenance-note-charref | Legacy agent service: a maintenance note past the XML filter | SOAP | intermediate | second-order | agent-soapmaint (dash) | character references (`&#x3b;`) and CDATA past a raw-body input filter | audit-command |
| 28 | soap-bundle-options-array | Legacy agent service: an array of extract options | SOAP | intermediate | argument-injection | agent-soapbundle (argv: `tar`) | array (`ArrayOfString`) parameters | audit-command |
| 29 | soap-health-threshold-bash | Legacy agent service: a SOAP 1.2 threshold that bash evaluates | SOAP | advanced | environment-specific | agent-soaphealth (argv → a bash script, `[[ -gt ]]` arithmetic) | SOAP 1.2 (`application/soap+xml; action=…`, 1.2 envelope and faults) | audit-command |
| 30 | soap-check-script-fault-oracle | Legacy agent service: faults that leak the error stream | SOAP | advanced | blind | agent-soapscripts (dash) | SOAP faults as an error oracle (`<detail>` carries stderr) | returned-value |
| 31 | graphql-dns-introspection | Ops console GraphQL: a lookup found by introspection | GraphQL | beginner | basic | agent-gqldns (dash) | introspection to find a field the console never uses | audit-command |
| 32 | graphql-inventory-export-mutation | Ops console GraphQL: an export mutation and its file | GraphQL | beginner | output-redirection | agent-gqlexport (BusyBox ash) | mutations, and reading the result through another query | served-file |
| 33 | graphql-archive-scalar-variables | Ops console GraphQL: a custom scalar trusted in variables | GraphQL | intermediate | file-based | agent-gqlarchive (dash) | a custom scalar checked for literals but not for variables (JSON-typed variables) | audit-command |
| 34 | graphql-port-check-aliases | Ops console GraphQL: many port checks in one request | GraphQL | intermediate | blind | agent-gqlports (dash) | aliases (many boolean attempts in one rate-limited request) | returned-value |
| 35 | graphql-maintenance-input-object | Ops console GraphQL: a nested input object run later | GraphQL | intermediate | second-order | agent-gqlmaint (bash) | mutations with nested input objects | audit-command |
| 36 | graphql-host-logfiles-nested-args | Ops console GraphQL: arguments on a nested field | GraphQL | advanced | argument-injection | agent-gqlfiles (argv: `find`) | arguments on a nested field (the argument check only reads top-level fields) | audit-command |
| 37 | graphql-fleet-suggestions-procfs | Fleet GraphQL: a hidden field named by suggestions | GraphQL | advanced | environment-specific | agent-gqlfleet (dash, Linux procfs) | field suggestions ("Did you mean …?") with introspection off | returned-value |
| 38 | graphql-runbook-batch-second-order | Ops console GraphQL: a runbook note in a batched request | GraphQL | advanced | second-order | agent-gqlrunbook (dash) | batched operations (the input check reads only the first operation) | audit-command |

### Check against the spec's split table

| API | Labs | Beginner | Intermediate | Advanced | Spec |
|---|---|---|---|---|---|
| REST | 9 (14–22) | 14, 15, 16 | 17, 18, 19 | 20, 21, 22 | 9: 3/3/3 ✓ |
| SOAP | 8 (23–30) | 23, 24, 25 | 26, 27, 28 | 29, 30 | 8: 3/3/2 ✓ |
| GraphQL | 8 (31–38) | 31, 32 | 33, 34, 35 | 36, 37, 38 | 8: 2/3/3 ✓ |
| **Total** | **25** | **8** | **9** | **8** | 25: 8/9/8 ✓ |

### Check against the technique rule (every existing category at least once)

| technique (existing category) | API labs | Count |
|---|---|---|
| basic | 14, 17, 23, 31 | 4 |
| blind | 22, 26, 30, 34 | 4 |
| output-redirection | 15, 24, 32 | 3 |
| file-based | 16, 19, 25, 33 | 4 |
| argument-injection | 18, 28, 36 | 3 |
| second-order | 21, 27, 35, 38 | 4 |
| environment-specific | 20, 29, 37 | 3 |
| **all 7 used** | | **25** ✓ |

### Spread over the range's shells and platforms (as the 13 existing labs are spread)

| Worker shell / platform | Existing labs | API labs |
|---|---|---|
| Debian, `/bin/sh` → dash | 1, 2, 3, 4, 5, 8, 9, 12 | 14, 15, 17, 19, 21, 22, 23, 25, 26, 27, 30, 31, 33, 34, 37, 38 |
| Debian, `bash -c` | 10 | 20, 35 |
| Debian, a bash script started by argument vector (bash arithmetic) | — | 29 |
| Alpine, BusyBox ash | 11 | 16, 24, 32 |
| no shell: argument vector | 6 (`zip`), 7 (`tar`) | 18 (`find`), 28 (`tar --to-command`), 36 (`find`) |
| Windows, `cmd.exe /c` (Windows container host only) | 13 | — |

Every API lab runs on the Linux Docker host. Lab 29 was first planned on a Windows worker (`cmd.exe`); it now
teaches a Linux-only shell behaviour instead — bash arithmetic evaluation — which labs 10, 12, 20 and 37 don't
cover. Only lab 13 needs a Windows container host.

### API skills covered (spec list)

REST: path (14), nested JSON (15), method + raw body (16), content type switching (17), old version live (18),
encoded cursor (19), field selection (20), method override (21), batch (22). SOAP: WSDL (23), SOAPAction (24),
WSDL types (25), WS-Security fields (26), character references / CDATA (27), arrays (28), SOAP 1.2 (29), faults
(30); namespaces are needed by every SOAP lab. GraphQL: introspection (31), mutations (32), custom scalars and
JSON-typed variables (33), aliases (34), input objects (35), nested-field arguments (36), suggestions with
introspection off (37), batched operations (38). Not used as a lab's main skill: undocumented endpoints, REST
number-vs-string typing, GraphQL fragments and GET queries (GET queries work on `/graphql` for every lab).

## Per-lab design notes

Every lab: a worker module `services/agent/nexaops_agent/labs/<module>.py` with `vulnerable_*` / `secure_*`,
`seed()`, `evaluate()`; a regression test in `services/agent/tests/test_api_<name>.py` (exploit works in the
vulnerable build, blocked in the secure build, legitimate use works in both); a NexaOps handler; a manifest and
walkthrough in `labs/<id>/`; an end-to-end test through the gateway in `tests/e2e/test_api_<type>.py`. Secrets
rotate on reset. In every secure build the worker never hands the value to a shell (argument vector or native
code) and validates it against an allowlist.

- **14** `GET /api/v2/diagnostics/ping/{target}?count=1` → `ping -c N -W 2 {target}` via `/bin/sh`. Payload in
  the path: `127.0.0.1%3Bwhoami`. Evidence: `whoami` in `api.ping`.
- **15** `POST /api/v2/reports` `{"type", "period": {"from", "to"}, "output": {"title", "format"}}`;
  `output.title` lands inside double quotes of `nxo-report … > exports/EXP-<date>-<seq>.txt`. Payload writes `id` into
  `exports/x.txt`; `GET /api/v2/reports/files/{name}` serves it. Evidence: served file holds `id` output from a
  command run inside `reports.export`.
- **16** `PUT /api/v2/files/{name}` raw body → saved, then `sha256sum "inbox/{name}"` and `wc -c` in BusyBox ash.
  Name `x";id;"`. Evidence: `id` in `files.ingest`.
- **17** `POST /api/v2/diagnostics/traceroute`: JSON bodies are validated against the OpenAPI schema (target
  pattern) by NexaOps; form and XML bodies (legacy clients) are accepted on the same endpoint without that check.
  Shell `traceroute … {target}`. Evidence: `whoami` in `api.traceroute`.
- **18** v2 `GET /api/v2/logs/exports?pattern=&older_than_days=` uses enums; the retired v1
  `GET /api/v1/logs/export?filter=-name%20*.log` still answers and splits `filter` into `find` arguments →
  `-exec id ;`. Evidence: `id` in `logs.export` (v1 path).
- **19** `GET /api/v2/logs/{source}/entries?limit=&cursor=` with cursor = base64url JSON `{"file", "offset"}`;
  the cursor's `file` lands in `tail -n +{offset} "archive/{file}"`. Evidence: the archive signing key (rotated)
  returned in an `entries` response.
- **20** `GET /api/v2/hosts/export?fields=hostname,address` → bash `cut`/`paste` pipeline; unknown field names
  pass a filter that removes spaces, `$`, `;`, `|`, `&`, `<`, `>` but not backticks, braces and commas →
  `` `{cat,conf/export.key}` `` (bash brace expansion; does nothing in dash). Evidence: key in the response.
- **21** `GET /api/v2/checks`, `PATCH /api/v2/checks/{id}` (NexaOps validates the host for PATCH),
  `POST /api/v2/checks/{id}` + `X-HTTP-Method-Override: PATCH` reaches the same update without the check; the
  worker stores it; `POST /api/v2/checks/{id}/run` later runs `nc -z -w 2 {host} {port}` via `/bin/sh`.
  Evidence: `whoami` in `checks.run`.
- **22** `POST /api/v2/dns/lookups` validates `name` in NexaOps and queues; `POST /api/v2/batch` dispatches
  sub-requests to the same service without the route's validator. Lookups return only `202 queued` (blind).
  `sleep 5` → evidence: injected `sleep` ≥ 4 s and the lookup took ≥ 4 s.
- **23** `/soap/AgentDiagnostics` `PingHost(hostName, count)` → `ping` via `/bin/sh`. The UI has no SOAP client;
  the WSDL gives the operation and namespace. Evidence: `whoami` in `soap.ping`.
- **24** `/soap/CheckHistory` dispatches on `SOAPAction` (`ExportHistory`, `GetExport`); without the right
  header it faults. `ExportHistory(hostName, fileName)` → BusyBox ash `grep … | awk … > "exports/{fileName}"`.
  Evidence: `GetExport` serves a file holding `id` output from a command run inside `history.export`.
- **25** `/soap/AgentConfig` `UploadConfig(fileName, content: base64Binary)` → `gzip -t`/`head` via `/bin/sh`
  on `"staging/{fileName}"`. Evidence: `id` in `config.upload`.
- **26** every `/soap/AgentStatus` call carries a `UsernameToken` with `wsu:Created`; the worker checks freshness
  with `date -u -d "{created}" +%s` via `/bin/sh`; only "fresh"/"expired" comes back. Evidence: injected `sleep`
  ≥ 4 s and the call took ≥ 4 s.
- **27** NexaOps' "XML threat protection" rejects raw bodies containing `;`, `|`, `&&`, `` ` `` or `$(`;
  character references decode after that check. `ScheduleWindow(hostName, note)` stores the note;
  `RunWindow(windowId)` later runs `printf "%s\n" "Maintenance … {note}"` (the pager line) via `/bin/sh`. Evidence: `whoami` in
  `maintenance.run`.
- **28** `/soap/AgentBundles` `RestoreBundle(bundleName, options: ArrayOfString)` → `tar -xf bundle … {options}`
  as an argument vector; the only check is "each option starts with `-`" → `--to-command=id`. Evidence: `id` in
  `bundles.restore`.
- **29** `/soap/ServiceHealth` (SOAP 1.2 only; a 1.1 envelope gets a VersionMismatch fault)
  `CheckRestarts(serviceName, maxRestarts)` → `["bash", "scripts/restart-check.sh", service, max]` (argument
  vector, no command line); the script compares `[[ $count -gt $max ]]`, and bash expands the array subscript in
  `x[$(whoami)]` while it evaluates the number. `3; whoami` only gets a bash syntax error; dash's `[ -gt ]` would
  answer "Illegal number". Evidence: `whoami` in `health.restarts`.
- **30** `/soap/CheckScripts` `ValidateCheck(checkName, arguments)` runs the check through `/bin/sh` and discards
  stdout; a non-zero exit returns a SOAP Fault whose `<detail>` carries the last stderr lines. Payload sends the
  key to stderr and fails. Evidence: the scripts key (rotated) inside a fault returned to the caller.
- **31** `Query.dnsLookup(name, type)` exists in the schema but the console never calls it → `nslookup` via
  `/bin/sh`. Evidence: `whoami` in `gql.dns`.
- **32** `mutation exportInventory(site, fileName)` → BusyBox ash `… > "exports/{fileName}"`;
  `query exportedFile(name)` returns the file. Evidence: served file with `id` output from `inventory.export`.
- **33** custom scalar `ArchiveName`: `parse_literal` validates, `parse_value` (variables) does not.
  `archiveInfo(name)` → `gzip -l "archives/{name}"` via `/bin/sh`. Evidence: `id` in `archives.info`.
- **34** `portOpen(host, port): Boolean` → `nc -z -w 1 {host} {port}` via `/bin/sh`, true/false only; 10
  requests a minute per key (setting). Aliases test every digit of the 6-digit maintenance PIN in one request;
  `mutation unlockMaintenance(pin)` proves it. Evidence: the rotated PIN, never displayed, submitted correctly.
- **35** `mutation scheduleMaintenance(input: {hostName, window: {start, minutes}, notify: {channel, message}})`
  stores; `mutation runMaintenanceQueue` later runs a `printf` notification line with `"{message}"` via `bash -c`.
  Evidence: `whoami` in `maintenance.run`.
- **36** `host(name) { logFiles(namePattern) }`: NexaOps' argument check inspects top-level field arguments only;
  the nested `namePattern` is split into `find` arguments → `-exec id ;`. Evidence: `id` in `files.list`.
- **37** `/graphql/fleet` has introspection off; a misspelt field gets "Did you mean 'agentDiagnostics'?". The
  hidden `agentDiagnostics(probe)` reaches `/bin/sh`. The enrolment token lives only in the environment of the
  worker's long-running enrolment helper (rotated on reset) → `/proc/*/environ`. Evidence: token in a response.
- **38** batched request (JSON array): NexaOps' input check reads only the first operation. Second operation
  `addRunbookNote(runbookId, note)` stores; `renderRunbook(id)` later runs a `printf` line with `"{note}"` via
  `/bin/sh`. Evidence: `whoami` in `runbook.render`.

## Academy and README

- Categories `rest-api`, `soap-api`, `graphql-api` after the 7 existing ones; chips with counts.
- Manifests of API labs add `api: rest | soap | graphql`, `technique: <existing category>` and
  `application.entry_point` (base URL, WSDL URL or GraphQL endpoint); the academy validates them.
- Card and lab page: the technique as a second category badge after the API category badge; the lab page names
  the API type and entry point. Existing labs already name their vulnerable input, so API labs do too.
- Progress, totals and difficulty bars include the new labs (38 labs, 36 deployable on Linux).
- README: lab list under the three API categories, every count updated, an "API labs" section.

## Build order and checks

1. Shared: academy categories and badges; NexaOps API key, Developers page, REST/SOAP/GraphQL frameworks;
   compose services for the 25 workers (added per phase); test helpers.
2. REST labs 14–22 → `./nexaops test` (0 failed, 0 skipped) → commit.
3. SOAP labs 23–30 → `./nexaops test` → commit.
4. GraphQL labs 31–38 → `./nexaops test` → commit.

Must not change: any existing lab, vulnerability, exploit path, completion condition, validator or secure build;
existing ports and the gateway's published ports; `/__solve/` and the shared notify files.

---

# Very Hard and Insane labs: 24 API labs (39–62)

Spec: `../../templates/hard-labs.md` (user decision 2026-12-03 18:08 IST, replacing "8 labs, API or not"). Two levels
above Advanced, all API labs: 4 Very Hard and 4 Insane for each of REST, SOAP and GraphQL. Built one API type at a
time (REST, then SOAP, then GraphQL), one commit each; the dashboard learns the two levels in the REST commit.

## Shared decisions

- **Levels:** `difficulty: very-hard` and `difficulty: insane` (this range writes levels in lower case). Shown as
  "Very Hard" and "Insane". Sorted, filtered and counted Beginner, Intermediate, Advanced, Very Hard, Insane.
  Academy: five difficulty bars, five filter options, badges `b-very-hard` (violet) and `b-insane` (solid deep rose),
  copied from `templates/academy-layout/academy.css` with the `--insane` / `--insane-bg` tokens, checked in both themes.
- **The lab page does not name the vulnerable parameter** for these two levels: "Vulnerable input" reads "Found
  during the lab — the hints lead to it", and an Insane lab's "Endpoint/Operation" shows only the documented
  starting point (its hidden route is part of the lab). Summaries and objectives do not name the parameter either.
  Hints stay behind the hint button; the walkthrough, source-to-sink and code stay in their closed sections.
- **Workers:** one new worker container per lab (`agent-<name>`, the same hardening, `labnet` only), Debian
  (dash / bash / argument vector) or Alpine (BusyBox ash), as the other labs. Every lab runs on Linux.
- **NexaOps side:** each lab adds its own module(s) under `services/web/nexaops/api/{rest,soap,graphql}/`. A chain's
  second API is a module in that API's package calling the same worker. GraphQL request policies and SOAP request
  filters only look at the lab's own fields/service, so no other lab's exploit changes.
- **Solution script:** `labs/<id>/solve.py`, Python standard library only (urllib, http.cookiejar, zipfile, json),
  `python3 solve.py [--url http://127.0.0.1:8480]`. It signs in through the NexaOps login page like a learner,
  copies the API key from My account (and the admin's, where a chain needs that role), runs the whole exploit or
  chain, prints what it found and exits 0; it exits 1 as soon as a step is refused. The walkthrough ends with the
  same script ("Solution script"); a test keeps the two identical. Finishes in well under 5 minutes, no internet.
- **Tests:** a worker regression test (`services/agent/tests/test_api_<name>.py`: exploit works in vulnerable mode,
  blocked in secure mode, feature still works), NexaOps tests for the routes/operations/fields
  (`services/web/tests/test_api_<name>.py`), and an end-to-end test (`tests/e2e/test_api_lab<NN>.py`, the
  manifest's `regression_test`) that runs `solve.py` against the gateway, waits for the solve, then runs it again
  against the secure build (it must fail and not solve) and checks the feature still works.
- **Completion** is decided by the worker, as for every lab: `audit-command` (the audit wrapper records `whoami`
  inside the lab's operation), `returned-value` (a rotated secret, never shown otherwise, comes back in a reply or is
  submitted correctly after blind extraction), or `served-file`.

## The 24 labs

| # | id | Title | API | Level | technique | Worker (shell) |
|---|---|---|---|---|---|---|
| 39 | rest-tls-probe-unicode-rules | Automation API: a TLS probe behind normalising edge rules | REST | very-hard | basic | agent-apitls (dash) |
| 40 | rest-metrics-v1-timing-token | Automation API: a retired metrics push that only answers in time | REST | very-hard | blind | agent-apimetrics (BusyBox ash) |
| 41 | rest-restore-options-abbrev | Automation API: restore options past an option denylist | REST | very-hard | argument-injection | agent-apirestore (argv: `tar`) |
| 42 | rest-host-import-zip-entries | Automation API: entry names inside a host import archive | REST | very-hard | file-based | agent-apiimport (bash) |
| 43 | rest-report-schedule-patch-chain | Automation API: a report schedule patched, run and collected | REST | insane | second-order | agent-apisched (dash) |
| 44 | rest-login-banner-prompt-chain | Automation API: a login banner that bash expands | REST | insane | environment-specific | agent-apibanner (bash) |
| 45 | rest-zone-import-ticket-chain | Automation API: a zone import behind a legacy ticket | REST | insane | blind | agent-apizone (BusyBox ash) |
| 46 | rest-config-bundle-v1-chain | Automation API: a configuration bundle from the retired v1 | REST | insane | argument-injection | agent-apibundle (argv: `tar`) |
| 47 | soap-log-rotation-xml-encoding | Legacy agent service: log rotation behind an XML threat filter | SOAP | very-hard | output-redirection | agent-soaprotate (dash) |
| 48 | soap-alert-rule-replyto | Legacy agent service: an alert rule's WS-Addressing reply address | SOAP | very-hard | second-order | agent-soapalerts (bash) |
| 49 | soap-schedule-comment-dash-echo | Legacy agent service: a schedule comment that dash's echo rewrites | SOAP | very-hard | environment-specific | agent-soapcron (dash) |
| 50 | soap-snmp-reach-prefix-rules | Legacy agent service: a reachability check behind prefix-bound rules | SOAP | very-hard | basic | agent-soapsnmp (BusyBox ash) |
| 51 | soap-firmware-stage-filename-chain | Legacy agent service: a firmware image staged under its own name | SOAP | insane | file-based | agent-soapfw (dash) |
| 52 | soap-package-manifest-file-chain | Legacy agent service: a package manifest verified option by option | SOAP | insane | argument-injection | agent-soappkg (argv: `file`) |
| 53 | soap-inventory-sync-grep-chain | Legacy agent service: an inventory sync that only says in sync | SOAP | insane | blind | agent-soapsync (argv: `grep`) |
| 54 | soap-backup-catalog-label-chain | Legacy agent service: a backup label the catalog rebuild runs | SOAP | insane | second-order | agent-soapcatalog (BusyBox ash) |
| 55 | graphql-smtp-probe-alias-oracle | Ops console GraphQL: one bit per alias against a rate limit | GraphQL | very-hard | blind | agent-gqlsmtp (dash) |
| 56 | graphql-cert-upload-multipart-name | Ops console GraphQL: a certificate upload's file name | GraphQL | very-hard | file-based | agent-gqlcerts (bash) |
| 57 | graphql-job-env-bash-env | Ops console GraphQL: job environment overrides and bash | GraphQL | very-hard | environment-specific | agent-gqljobs (bash) |
| 58 | graphql-resolver-test-dig-options | Ops console GraphQL: resolver test options past a denylist | GraphQL | very-hard | argument-injection | agent-gqlresolve (argv: `dig`) |
| 59 | graphql-deprecated-facts-chain | Ops console GraphQL: a deprecated facts import | GraphQL | insane | basic | agent-gqlfacts (dash) |
| 60 | graphql-admin-export-redirect-chain | Ops console GraphQL: an administrator's export job | GraphQL | insane | output-redirection | agent-gqlexports (BusyBox ash) |
| 61 | graphql-fleet-relay-quoting-chain | Fleet GraphQL: a relay task quoted for the wrong shell | GraphQL | insane | environment-specific | agent-gqlrelay (bash `printf %q` → dash) |
| 62 | graphql-config-template-upload-chain | Ops console GraphQL: a configuration template from the file library | GraphQL | insane | second-order | agent-gqltemplates (BusyBox ash) |

### Check against the spec's spread table

| API type | Very Hard | Insane | Spec |
|---|---|---|---|
| REST | 39, 40, 41, 42 | 43, 44, 45, 46 | 4 / 4 ✓ |
| SOAP | 47, 48, 49, 50 | 51, 52, 53, 54 | 4 / 4 ✓ |
| GraphQL | 55, 56, 57, 58 | 59, 60, 61, 62 | 4 / 4 ✓ |
| **Total** | **12** | **12** | 12 / 12 ✓ |

Order: REST Very Hard, REST Insane, SOAP Very Hard, SOAP Insane, GraphQL Very Hard, GraphQL Insane ✓. Ids follow
the range's own kebab-case scheme (no code prefixes). Categories `rest-api` / `soap-api` / `graphql-api`, `api`
`rest` / `soap` / `graphql`.

### Check against the technique rule (every existing category at least once)

| technique | Labs (main technique) | Count | Also used inside a chain |
|---|---|---|---|
| basic | 39, 50, 59 | 3 | 54 |
| blind | 40, 45, 53, 55 | 4 | 60 |
| output-redirection | 47, 60 | 2 | 43, 46, 51 |
| file-based | 42, 51, 56 | 3 | 45, 62 |
| argument-injection | 41, 46, 52, 58 | 4 | 53 |
| second-order | 43, 48, 54, 62 | 4 | 44, 52, 59, 61 |
| environment-specific | 44, 49, 57, 61 | 4 | — |
| **all 7 used** | | **24** ✓ | |

### Spread over the range's engines

| Engine | Labs |
|---|---|
| Debian, `/bin/sh` → dash | 39, 43, 47, 49, 51, 55, 59 (and the far end of 61) |
| Debian, bash | 42, 44, 48, 56, 57, 61 |
| Alpine, BusyBox ash | 40, 45, 50, 54, 60, 62 |
| no shell: argument vector | 41 (`tar`), 46 (`tar`), 52 (`file`), 53 (`grep`), 58 (`dig`) |

## Very Hard: the rules each lab meets (at least two)

Rules: **L** layered defences · **O** weak oracle · **Q** a quirk to identify first · **W** an unusual way in.

- **39** (L, Q) `POST /api/v2/network/tls-probe {host, port}` → dash `nc -vz -w 2 {host} {port}`, output returned.
  The edge rule set refuses ASCII separators, `$(`, backticks, redirections, spaces and the usual command words, and
  hosts over 40 characters; *after* the rules, NexaOps NFKC-normalises the host "for internationalised names". The
  learner fingerprints the normalisation (full-width letters come back as ASCII in the reply) and uses full-width
  `；` and letters. Evidence: `whoami` in `tls.probe`.
- **40** (O, W) v2 `POST /api/v2/metrics` is schema-validated JSON. The retired v1 `POST /api/v1/metrics` (still in
  `/api/v1/openapi.json`) takes the Prometheus text format (`name{label="value"} 1`), not validated; the worker
  appends each sample with BusyBox ash `echo "…{label}…" >> spool`. Every reply is `202 {"accepted": n}`: no output,
  no errors — time is the only signal. A script reads the 8-hex relay token one character at a time (`case … in
  [0-7]) sleep 2`), about 32 requests. `POST /api/v2/metrics/relay-token/verify` with the token solves the lab.
- **41** (L, Q) `POST /api/v2/backups/{set}/restores {archive, options[]}` → `tar -xzf … {options}` (argument
  vector). The restore policy: long options only (`--name[=value]`), a denylist of exec-capable option names
  (`--to-command`, `--checkpoint-action`, `--use-compress-program`, `--info-script`, `--new-volume-script`,
  `--rsh-command`, `--rmt-command`, …), a value character set, four options at most. GNU getopt accepts unambiguous
  abbreviations; tar's own "option '--to' is ambiguous; possibilities: …" error (returned to the caller) shows it.
  `--to-comm=whoami`. Evidence: `whoami` in `restore.run`.
- **42** (W, L) `POST /api/v2/inventory/imports` (multipart, a ZIP of CSV files). NexaOps checks the upload's name,
  size and ZIP signature; the worker checks every entry name (no `/`, `\`, `..`, spaces, `;`, `&`, `|`, `$`,
  backticks, `<`, `>`; ends with `.csv`; 64 characters) and then runs `bash -c "file -b --mime-type 'imports/…/{entry}'"`.
  A quote and newlines in an entry name (`a'⏎whoami⏎'.csv`) get through. Evidence: `whoami` in `imports.process`.
- **47** (L, Q) `/soap/LogRotation` `RotateLog(logName, suffix)` → dash `cp logs/{log} archive/{log}.{suffix}`; the
  output is never returned, `FetchArchivedLog(name)` serves `archive/`. NexaOps' XML threat filter refuses raw
  bodies containing `;`, `|`, `&&`, `$(`, backticks, `>` and numeric character references (`&#`); the worker refuses
  `;`, `|`, `&` and newlines; 80 characters. The parser joins CDATA sections and comments into one text value and
  resolves `&gt;`, which the raw filter never sees: `$<![CDATA[(]]>id) &gt; archive/…`. Evidence: a served archive
  file holding the output of `id` run by `logs.rotate` (served-file).
- **48** (W, L) `/soap/AlertRules`: the body of `CreateRule` is strictly typed, but the WS-Addressing header
  `wsa:ReplyTo/wsa:Address` is stored as the rule's notification address. `TestRule(ruleId)` later runs bash
  `printf '%s\n' "…" | nxo-notify {address}`. The address check (`http://` or `urn:`, no spaces, `;`, `&`, `|`,
  backticks or `$(`, 100 characters) misses newlines, written `&#10;`. Evidence: `whoami` in `rules.test`.
- **49** (Q, L) `/soap/AgentSchedules` `AddScheduledCheck(name, check, comment)`: the worker writes the comment with
  `sh -c "echo '# {comment}' >> schedules/{name}"` and `RunScheduledCheck(name)` runs the file with `sh`. The comment
  may not contain `;|&$`'"<>` or line breaks, but backslashes are allowed (Windows paths in comments). dash's `echo`
  turns `\n` into a line break: `x\nwhoami`. Fingerprint: `a\tb` comes back with a tab in `PreviewSchedule`.
  Evidence: `whoami` in `schedules.run`.
- **50** (L, Q) `/soap/SnmpReach` `CheckReach(host, community)` → BusyBox ash `ping -c 1 -W 1 {host}`, output
  returned. NexaOps' SOAP rule set scans `<t:host>…</t:host>` for shell characters (it assumes the `t` prefix); the
  worker refuses spaces, tabs and the command words `whoami`, `id`, `sh`, …; 48 characters. A different prefix (or a
  default namespace) for the same element passes the rule set; `who''ami` passes the word list. Evidence: `whoami` in
  `snmp.reach`.
- **55** (O, L) `query { probeSmtp(host) { open } }` → dash `nc -z -w 1 {host} 25 >/dev/null 2>&1`: one bit (the
  exit status), output suppressed. Layered limits, only for requests that select `probeSmtp`: 5 requests a minute
  per key (counted in the audit log, so both web processes share it), 16 aliases per operation, batches of up to 5.
  The 8-hex relay password is read with aliases (one alias per candidate character, one operation per character),
  so two batched requests read all 8. `mutation verifyRelayCredential(secret)` solves the lab.
- **56** (W, L) GraphQL multipart upload (`operations`, `map`, file parts) for `uploadCertificate(file: Upload!)`.
  The console's screening policy checks every string argument and variable of this field for shell characters,
  but the file name comes from the multipart part, not from the document; the resolver checks only the suffix
  (`.crt`/`.pem`) and length. bash `file -b 'certs/{name}'` → `a'$(whoami)'.crt`. Evidence: `whoami` in `certs.upload`.
- **57** (L, Q) `mutation runJob(input: {job, env: [{name, value}]})` → `bash bin/nxo-job {job}` (argument
  vector) with the overrides in its environment. Names must match `[A-Z_][A-Z0-9_]*`, and a denylist refuses `PATH`, `LD_*`,
  `IFS`, `ENV`, `PS4`, `SHELLOPTS`, `BASHOPTS`, `PROMPT_COMMAND`; values have a character set (no spaces, quotes or
  `;|&$`). Missing: `BASH_ENV`, which non-interactive bash sources first. The job's notes (`saveJobNotes`) are a file
  on the worker: `BASH_ENV=jobs/<id>/notes.txt`. Names starting with `LAB_` are refused too. Fingerprint: error
  lines read `bin/nxo-job: line N: …`, bash's format. Evidence: `whoami` in `jobs.run`.
- **58** (L, Q) `query { resolverTest(input: {name, server, options: [String!]}) { output } }` → `dig {options}
  @{server} {name}` (argument vector). Options must start with `+` or be one of `-4 -6 -t -c -p -b`; the denylist
  refuses `-f`, `-k`, `-y` as whole arguments. dig accepts attached values: `-fconf/resolver.tsig` reads queries from
  the TSIG key file and prints each line. Evidence: the rotated TSIG secret in a `resolver.test` reply.

## Insane: the chains

Every chain: at least three dependent steps, at least two techniques, the lab's own API carries the key step,
another API or the normal pages carry at least one, the way in has to be found, the objective is a rotated secret
that only the last step reveals, and the walkthrough ends with the solution script.

- **43** second-order + output-redirection · way in: `OPTIONS` on a schedule shows `Allow: GET, OPTIONS, PATCH`;
  PATCH is not in the OpenAPI document and answers `415` until it gets `application/merge-patch+json`.
  1. REST `GET /api/v2/reports/schedules` → the operator's schedule ids. 2. REST `PATCH …/schedules/{id}`
  `{"archiveName": …}` — stored; PATCH only checks the `.tar.gz` suffix. 3. GraphQL (other API)
  `mutation runReportSchedule(id)` → dash `cd exports && tar -czf {archiveName} …`; only a status comes back.
  4. REST `GET /api/v2/reports/exports/{file}` serves the file the payload wrote → the delivery key.
- **44** environment-specific + second-order · way in: the banner preview's `Link: </api/v2/fleet/banners/{site}>;
  rel="template"` header (the route is not documented); editing needs the admin role.
  1. REST `GET /api/v2/fleet/hosts/{host}/banner` (operator) → rendered banner + the Link header. 2. Normal pages:
  sign in as `dana.whitfield`, copy the admin's API key from My account (only admins may PUT). 3. REST `PUT
  /api/v2/fleet/banners/{site}` — the template filter refuses `$(`, backticks and `;|&<>`. The renderer is bash
  `${template@P}` (prompt expansion, like `PS1`): `\044(cat conf/banner-signing.key)` decodes to `$(…)` and is
  expanded. 4. REST preview again → the banner signing key.
- **45** blind + file-based · way in: `POST /api/v2/dns/zones/{zone}/imports` answers `428` "needs an
  X-Zone-Ticket from the legacy ZoneTickets service"; the WSDL at `/soap/ZoneTickets?wsdl` has `IssueImportTicket`.
  1. SOAP (other API) `IssueImportTicket(zone)` → ticket. 2. REST multipart import with the ticket: the uploaded
  zone file's *name* reaches BusyBox ash `zonecheck {zone} imports/{filename}`; the reply only says `valid`
  true/false (exit status). 3. A script reads the 12-hex TSIG key with `case` one bit-group at a time (~48
  requests). 4. REST `POST /api/v2/dns/zones/{zone}/tsig/verify` with the key solves the lab.
- **46** argument-injection + output-redirection · way in: the retired v1 document (`/api/v1/openapi.json`) still
  lists `POST /api/v1/config/bundles` with a free `paths` array; v2 only offers presets.
  1. REST v2 `POST /api/v2/config/bundles {"preset": "nginx"}` → a bundle and the workspace layout in its listing.
  2. REST v1 `POST /api/v1/config/bundles {"paths": […]}` → `tar -czf bundles/{id}.tgz -C etc {paths}` (argument
  vector). Paths must be relative and free of `..`; `-C/srv/agent/conf` and `bundle-signing.key` are neither.
  3. SOAP (other API) `/soap/ConfigBundles` `FetchBundle(bundleId)` → base64 archive. 4. Unpack → the signing key.
- **51** file-based + output-redirection · way in: `/soap/FirmwareStaging?wsdl` has a second port
  (`FirmwareAdminPort`) with `StageFirmware`, which the integration guide never mentions.
  1. REST (other API) `POST /api/v2/maintenance/firmware-tickets` → a change ticket. 2. SOAP `StageFirmware(ticket,
  fileName, image)` saves the image under a generated name and builds its checksum file with dash
  `sha256sum {stored} | sed "s|{stored}|{fileName}|" > "staging/{fileName}.sha256"`; only "staged" comes back.
  3. The file name (a `.bin`, `.img` or `.fw` suffix, no leading `/`, no `..`) carries
  `x";cat conf/firmware-signing.key>staging/k.bin.sha256;#.bin`. 4. SOAP `GetFirmwareChecksum("k.bin")` returns
  that file → the signing key.
- **52** argument-injection + second-order · way in: `VerifyManifest(manifestId)` faults with "upload manifests
  with PUT /api/v2/packages/manifests/{id}" — a route not in the OpenAPI document.
  1. REST (other API) `PUT /api/v2/packages/manifests/{id}` (text/plain, one package file per line) — stored; lines
  must be relative and free of spaces and `..`. 2. SOAP `VerifyManifest(id)` → `file -b --mime-type {names}`
  (argument vector, no `--`). 3. The line `-fconf/pkg-signing.key` makes `file` read names from the key file and
  print "cannot open `pks-…'" → the signing key.
- **53** blind + argument-injection · way in: `SyncInventory` needs a sync ticket that only appears on the
  GraphQL `Host.syncTicket` field (introspection shows it; the console never asks for it).
  1. GraphQL (other API) `host(name: "db-01") { syncTicket }`. 2. SOAP `SyncInventory(ticket, filters: ArrayOfString)`
  → `grep -c {filters} inventory/{host}.csv` (argument vector); the reply only says `inSync` true/false.
  3. Filters `-e`, `^…`, `conf/sync-signing.key` turn it into a one-bit oracle on the key: a script finds 12 hex
  characters with `^[0-7]`-style ranges (~48 requests). 4. SOAP `ConfirmSync(ticket, signature)` with the key.
- **54** second-order + basic · way in: `GetCatalog` faults with "the catalog is rebuilt nightly or by an
  administrator (POST /api/v2/admin/backup-catalog/rebuild)" — an admin-only route.
  1. SOAP `AnnotateBackupSet(setId, label)` (operator) — stored; the label refuses `;|&` and line breaks.
  2. Normal pages: sign in as `dana.whitfield` and copy the admin key. 3. REST (other API, admin) rebuild →
  BusyBox ash `echo "{setId}  {label}" >> catalog.txt` for every set: `$(cat conf/catalog.key)` expands.
  4. SOAP `GetCatalog()` → the catalog key.
- **59** basic + second-order · way in: the mutation `importHostFacts` is deprecated and hidden from default
  introspection; `fields(includeDeprecated: true)` shows it.
  1. REST (other API) `POST /api/v2/facts/uploads` (text/plain `key=value` lines) → an upload id. 2. GraphQL
  `importHostFacts(uploadId)` → dash `ping -c 1 -W 1 {hostname}` with the file's `hostname=` value, output returned.
  3. `hostname=127.0.0.1;cat conf/fleet-enrolment.key` → the enrolment key in the import output.
- **60** output-redirection + blind · way in: `exportJobs` / `createExportJob` refuse operators ("an administrator
  feature"); the admin key comes from the admin's My account page.
  1. Normal pages: sign in as `dana.whitfield`, copy the key. 2. GraphQL `createExportJob(input: {format,
  fileName})` → BusyBox ash `sh scripts/nxo-export.sh {format} > exports/{fileName}`; only a job id and status come
  back. 3. The file name redirects `cat conf/export-signing.key` into a second export file. 4. REST (other API,
  administrators only) `GET /api/v2/exports/{file}` → the signing key.
- **61** environment-specific + second-order · way in: `/graphql/fleet` has introspection off; field suggestions
  name `queueRelayTask` and `flushRelayQueue`.
  1. REST (other API) `GET /api/v2/fleet/relay` → the relay id the task needs. 2. GraphQL fleet
  `queueRelayTask(relayId, label)` — stored; the label as typed may not contain `;|&$`, backticks or control
  characters, and is decoded with bash `printf %b` (escapes such as `\t` and octal `\NNN`, decoded after the check)
  and quoted with bash `printf %q`. 3. `flushRelayQueue` runs each stored `nxo-relay --relay … --label {quoted}` line with dash: a
  control character makes `%q` use `$'…'` quoting, which dash does not know; the label
  `\001\047\073cat conf/relay-signing.key\073#` becomes `$'\001\';cat conf/relay-signing.key;#'` and breaks out.
  4. The flush output holds the key.
- **62** second-order + file-based · way in: the Query field `renderConfigTemplate(documentId, host)` is in the
  schema (introspection) but the console never calls it; its description says templates come from the file library.
  1. Normal pages: upload a template to Files (Operations folder) — the browser's file name is kept. 2. Files page →
  the document id. 3. GraphQL `renderConfigTemplate(documentId, host)` → BusyBox ash `sed … "templates/{name}"`
  with the stored file name: `$(…)` in the name runs (no `/`, the library drops directory parts:
  `t$(cd conf&&cat template-signing.key).tmpl`). 4. sed's error in the rendering output holds the template key.

## Build order (one commit per API type)

1. This plan. 2. The dashboard's two levels + labs 39–46 (REST), every solution script run end to end on a
throwaway copy, full `./nexaops test </dev/null` (0 failed, 0 skipped), commit. 3. Labs 47–54 (SOAP), the same.
4. Labs 55–62 (GraphQL), the same. README (lab list, counts, a short "Very Hard and Insane" section), the
catalogue, MECHANICS and the counts are updated in each commit. Never pushed.
