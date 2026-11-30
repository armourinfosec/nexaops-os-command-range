# Walkthrough — Windows site probe: cmd.exe separators a Linux filter misses

**Account:** `marcus.chen` (Operator) · **Feature:** Monitoring → Diagnostics (probe: Windows site probe) · **Worker:** `win-probe-01` (Windows Server Core, `cmd.exe`)

> **Availability.** This lab needs a Docker host running **Windows containers**. It cannot run on a Linux
> Docker host, and it is never simulated with a Linux shell. See `docs/windows-command-injection.md` for
> deployment. On other hosts, read the walkthrough and the code comparison for the lesson.

## 1. Baseline

1. Open **Monitoring → Diagnostics**, select the **Windows site probe**, tool **Ping**, target
   `win-ad-01.nexaops.internal`. Windows `ping` output looks different from Linux:
   `Pinging … with 32 bytes of data:` / `Reply from …`.

## 2. Try the Linux habits

2. `127.0.0.1; whoami` → *"Target contains invalid characters."*
3. `127.0.0.1 | whoami` → refused as well.
   The port of this probe kept the Linux denylist: `;` and `|` only.

## 3. Use cmd.exe's separator

The probe calls `subprocess.run(f"ping -n {count} -w 1000 {target}", shell=True)`. On Windows,
`shell=True` means `%COMSPEC% /c "<command>"`, which is `cmd.exe`. In cmd.exe:

- `&` runs the next command unconditionally. This is cmd.exe's separator; `;` is *not* one.
- `&&` runs the next command if the previous one succeeded.
- `||` runs the next command if the previous one failed.
- `|` pipes output into the next command.
- `^` is the escape character.

4. Target:

   ```
   127.0.0.1 & whoami
   ```

   (In a hand-crafted request body, encode `&` as `%26`.) The output ends with the container account, for
   example `user manager\containeruser`. The lab is solved.

Variants: `127.0.0.1 && whoami`, `nonexistent || whoami`, `127.0.0.1 & echo %USERNAME%` (environment
variables expand with `%NAME%` in cmd.exe).

## How completion is detected

At start-up the probe records its own `whoami` value. The lab is solved when a `diagnostics.run` response
contains that value in vulnerable mode.

## Try it in secure mode

Switch to **Secure**: `127.0.0.1 & whoami` is rejected as an invalid host. Plain targets still ping.

## Why the fix works

```python
target = validate_host(params["target"])
subprocess.run(["ping", "-n", str(count), "-w", "1000", target], shell=False, timeout=20)
```

With a list and `shell=False`, Python calls `CreateProcess` for `ping.exe` directly. It builds the
command line with `list2cmdline`, which quotes each argument for the Microsoft C runtime parser, and
cmd.exe never runs. One Windows-specific caveat: if the target program is a `.bat` or `.cmd` file,
Windows always runs it through cmd.exe, and argument quoting no longer protects you (the "BatBadBut"
class of bugs, CVE-2024-24576 and related). Never pass user data to batch files.
