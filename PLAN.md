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
