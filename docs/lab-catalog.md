# Lab catalog

> Generated from `labs/*/lab-manifest.yaml` by `services/academy/tools/generate_lab_catalog.py`.
> Do not edit by hand. Full walkthroughs live in `labs/<lab-id>/walkthrough.md` and in the Academy.

The range contains **13 labs**. Each runs in its own worker container. Accounts: operator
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

## Coverage

- **Basic command injection** (Visible output, separators, chaining and substitution) — labs 1, 2
- **Blind command injection** (Execution without output: timing, boolean and asynchronous signals) — labs 3, 9
- **Output redirection** (Redirecting command output into files the application serves) — labs 4
- **File-based injection** (File names and processing options reaching a shell) — labs 5
- **Argument injection** (No shell involved: attacker-controlled options and argument boundaries) — labs 6, 7
- **Second-order injection** (Input stored safely today, executed by a later operation) — labs 8
- **Environment-specific behaviour** (Bash, POSIX sh, Linux and Windows interpreters) — labs 10, 11, 12, 13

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
| Regression test | `services/agent/tests/test_log_search.py` |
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
