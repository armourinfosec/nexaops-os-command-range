# Windows command injection

Windows has no `/bin/sh`. Command lines are parsed in two independent stages, each with its own rules: the
**command interpreter** (cmd.exe, or PowerShell) and each program's **own argument parser**. Payloads and
defences built for POSIX shells do not transfer. Lab 13 (`env-windows-probe`) demonstrates this with a
probe whose Linux-era denylist (`;` and `|`) lets cmd.exe's `&` straight through.

## 1. How Windows starts processes

* The kernel API is `CreateProcessW(application, commandLine, …)`. A process receives **one string**,
  its command line, not an argument vector.
* Each program splits that string into `argv` itself. Most C/C++ programs use the Microsoft C runtime rules
  (`CommandLineToArgvW`): whitespace separates arguments, `"…"` groups, `\"` is a literal quote, and
  backslashes are special only before a quote. Programs are free to use other rules.
* **cmd.exe** is involved only when something asks for it: `system()`, `_popen()`, Python
  `subprocess.run(..., shell=True)` (which runs `%COMSPEC% /c "<string>"`), `start`, or running a `.bat`/`.cmd`
  file.

## 2. cmd.exe metacharacters

| Syntax | Meaning | Injection use |
|---|---|---|
| `&` | run the next command unconditionally | `127.0.0.1 & whoami` (Lab 13) |
| `&&` | run if the previous succeeded | `127.0.0.1 && whoami` |
| <code>&#124;&#124;</code> | run if the previous failed | <code>nohost &#124;&#124; whoami</code> |
| <code>&#124;</code> | pipe | <code>127.0.0.1 &#124; whoami</code> |
| `^` | escape the next character (outside quotes) | `w^h^o^a^m^i` still runs `whoami` (filter bypass) |
| `%NAME%` | environment variable expansion, at parse time | `%COMSPEC%`, `%USERNAME%`, `%PATH:~0,1%` (substring) |
| `!NAME!` | delayed expansion, at execution time (if enabled with `/V:ON` or `setlocal EnableDelayedExpansion`) | |
| `( … )` | command grouping | `(whoami & hostname)` |
| `<` `>` `>>` `2>&1` | redirection | `whoami > C:\agent\out.txt` |
| `"` | toggles quote mode; `&` and <code>&#124;</code> are literal inside quotes | break out of a quoted argument with `"` |
| newline (`%0a`) | ends a command in batch files and in some `cmd /c` uses | not reliable as a separator for `cmd /c "…"` |

**There is no `;` separator in cmd.exe.** `;` is a delimiter like a space or comma in some contexts
(`ping 127.0.0.1;whoami` simply passes a strange host name). A denylist that blocks `;` and `|` therefore
blocks nothing that matters on Windows.

Useful substitutes for POSIX tricks:

| POSIX idea | cmd.exe |
|---|---|
| `${IFS}` for a space | `,` `;` `=` act as delimiters for many built-ins (`dir,C:\`); `%PROGRAMFILES:~10,1%` yields a space |
| `$(cmd)` substitution | `for /f "delims=" %a in ('whoami') do @echo %a` |
| `sleep 5` | `timeout /t 5 /nobreak` (needs a console) or `ping -n 6 127.0.0.1 > nul` |
| `#` comment | `rem` (only at command start), or `&::` in batch files |

## 3. PowerShell is a different language again

`powershell -Command "<string>"` and `pwsh -c` parse PowerShell syntax: `;` **is** a statement separator,
`$(…)` is a subexpression, `&` is the call operator (not a separator), `|` pipes objects, `` ` `` is the
escape character, and `$env:NAME` reads the environment. Windows PowerShell 5.1 and PowerShell 7 also differ
in how they pass quotes to native programs (`$PSNativeCommandArgumentPassing`). Identify the interpreter
before choosing a payload.

## 4. Argument quoting and BatBadBut

Even without cmd.exe, Windows argument passing needs care:

* Python's `subprocess.run([...])` on Windows calls `list2cmdline()`. It quotes each element for the
  Microsoft C runtime rules, then calls `CreateProcess`. That is safe for ordinary `.exe` programs that use
  those rules.
* **Batch files are different.** If the target is a `.bat` or `.cmd` file, Windows runs it through
  `cmd.exe /c`, and cmd.exe re-parses the command line with **its** rules. C-runtime quoting does not
  neutralise `&`, `%` or `"` for cmd.exe. In 2024 this class of issue ("BatBadBut") produced advisories
  for many language runtimes (Rust CVE-2024-24576, plus fixes in Node.js, PHP, Haskell, Go and others).
  Rule: never pass user data to batch files. Call the real executable instead.
* Programs that parse their command line differently from the C runtime (some installers, `cmd` itself,
  scripts launched through `wscript`) can be argument-injected even when the caller quoted correctly.

## 5. Lab 13 in detail

```python
# vulnerable_run (windows_probe.py)
if ";" in target or "|" in target:                # Linux habits
    raise UserError("Target contains invalid characters.")
command = f"ping -n {count} -w 1000 {target}"
res = ctx.shell(command, timeout=20)               # subprocess.run(command, shell=True) → cmd.exe /c
```

* `127.0.0.1 & whoami` → `cmd.exe /c "ping -n 3 -w 1000 127.0.0.1 & whoami"`, which runs ping and then
  whoami. The output shows `user manager\containeruser`.
* The secure implementation validates the host with a full-match allowlist and runs
  `["ping", "-n", str(count), "-w", "1000", target]` with `shell=False`. No cmd.exe, and the C-runtime
  quoting of `ping.exe` is correct.
* Completion: the probe computes its own `whoami` value at start-up and checks whether a diagnostics
  response contains it.

## Running the Windows lab

Windows containers need a **Windows kernel**. On a Linux Docker host they cannot run, and the range never
emulates cmd.exe with a Linux shell (that would teach the wrong behaviour). On Linux hosts the Academy
therefore shows Lab 13 and Lab 29 (the SOAP 1.2 Windows agent, `/soap/WindowsAgent`) as **Unavailable on this
host**, with their walkthroughs and code still readable.

To run it on a Windows host (Windows Server 2022, or Windows 10/11 Pro with Docker Desktop in **Windows
containers** mode):

1. Bring the Linux part of the range up first.
2. Follow [`deploy/windows/README.md`](../deploy/windows/README.md). In short: export `AGENT_API_KEY` and
   `LAB_CONTROL_TOKEN` (same values as `app/.env`) and run
   `docker compose -f deploy/windows/docker-compose.windows.yml up -d --build`. This builds
   `services/agent/Dockerfile.windows` (`python:3.12-windowsservercore-ltsc2022`) and starts the probe with
   Hyper-V isolation as `ContainerUser` on `127.0.0.1:8701`, and lab 29's agent from the same image on
   `127.0.0.1:8702`.
3. Set `AGENT_WIN_URL` and `AGENT_SOAPWIN_URL` in `app/.env` (for example `http://host.docker.internal:8701`
   and `http://host.docker.internal:8702`) and run `./nexaops up` again. NexaOps then offers the *Windows site*
   probe and answers on `/soap/WindowsAgent`, and the Academy enables Labs 13 and 29.

**Isolation is weaker on Windows.** Windows containers have no read-only root filesystem, no capability
dropping, no seccomp, and no equivalent of the internal network with an isolated gateway. Use Hyper-V
isolation and a disposable VM, keep the port on `127.0.0.1`, and stop the probe when you are done
(`docker compose -f deploy/windows/docker-compose.windows.yml down --rmi local`). The Windows build was
written for this range but **has not been built or exercised on the Linux development host**. Treat it as
untested until you have run it.
