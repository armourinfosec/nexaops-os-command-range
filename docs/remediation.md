# Remediation

Every lab in the range ships a secure implementation next to the vulnerable one
(`services/agent/nexaops_agent/labs/<module>.py`), and the Academy can switch a worker to it at runtime. This
document collects the patterns those implementations use, in order of preference.

## The order of preference

1. **Don't run a program at all.** Use a library in your own language (sockets, DNS resolver, image library,
   archive module, regex engine).
2. **If you must run a program, don't use a shell.** Pass an argument vector to `execve`/`CreateProcess`.
3. **Validate with an allowlist** what remains user-controlled, at the point of use, with full-match rules.
4. **End option parsing** (`--`) and **anchor relative paths** (`./name`) so values cannot become options.
5. **Contain the blast radius**: least privilege, minimal environment, timeouts, resource limits,
   isolation.

Escaping for a shell (`shlex.quote`) is a last resort for the rare case where shell features (pipes) are
genuinely needed, and it is shell-specific. `shlex.quote` is correct for POSIX shells and wrong for
cmd.exe.

## 1. Replace OS commands with native code

| Vulnerable pattern | Native replacement (used in the range) | Lab |
|---|---|---|
| `nc -z host port` | `socket.create_connection((host, port), timeout=3)` | 3, 9 |
| `nslookup host` | `socket.getaddrinfo(host, None)`; dnspython for other record types | 2 |
| `convert in.png -resize …` | Pillow: `Image.open(...).thumbnail(...)` | 5 |
| `zip out.zip file` | `zipfile.ZipFile(out, "w").write(path, arcname)` | 6 |
| `tar -czf out.tgz files…` | `tarfile.open(out, "w:gz").add(path, arcname="./" + name)` | 7 |
| `grep -E -c pattern file` | `re.compile(pattern)` and a loop over lines | 8, 12 |
| report CLI with `> file` | build text in Python, `tempfile.mkstemp()` + `os.replace()` | 4 |

```python
# Lab 3 — secure_check (host_monitoring.py)
address = require_host(address)                      # IP or RFC 1123 host name, full match
started = time.monotonic()
try:
    with socket.create_connection((address, port), timeout=3):
        reachable = True
except OSError:
    reachable = False
```

## 2. Argument vectors, never shell strings

```python
# Vulnerable: one string, parsed by /bin/sh
subprocess.run(f"ping -c {count} {target}", shell=True)

# Secure: a list, passed to execve() unchanged
subprocess.run(["ping", "-c", str(count), "-W", "2", "--", target], shell=False, timeout=20)
```

Equivalents: Node `execFile(file, args)` / `spawn(file, args)` without `shell: true`; Java
`new ProcessBuilder(List.of("ping", "-c", n, "--", target))`, never `Runtime.exec(String)`, which splits on
whitespace; Go `exec.Command("ping", "-c", n, "--", target)`; PHP `proc_open([...])` with an array (PHP ≥ 7.4).

**Never build the list by splitting a string** (`cmd.split()`, `shlex.split(f"...{user}...")`, Java's
`Runtime.exec(String)`). That reintroduces argument injection (Lab 6).

## 3. Allowlist validation at the point of use

```python
HOSTNAME = re.compile(r"(?=.{1,253}\Z)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*")

def require_host(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not HOSTNAME.fullmatch(value):
        raise UserError("Enter a valid host name or IP address.")
    return value
```

* Use **`re.fullmatch`** (or `\A…\Z`). `re.match` checks only a prefix (Lab 9), and `$` in Python also
  matches before a trailing newline, so `^…$` accepts `"host\n"` (relevant to Lab 11).
* Map choices to **enumerations**: a maintenance task's service is one of five known names (Lab 10),
  a record type is one of eight, a report type one of four.
* Re-validate stored values **when they are used**, not only when they are saved (Labs 8, 9).
* Validate types and ranges for numbers (`int`, clamp ranges) instead of concatenating strings.

## 4. Options and file names

```bash
tar -czf backup.tgz -- ./--checkpoint=1 ./run.sh   # after --, nothing is an option; ./ prevents a leading -
```

* Put `--` before positional arguments, for programs that support it (most getopt-based tools do).
* Prefix relative names with `./`.
* Store uploads under **server-generated names** (UUIDs), and keep the user's name as metadata only (Labs 5, 7).
* Reject names starting with `-` where they must stay as given.
* Know your tools' dangerous options: `tar --checkpoint-action`, `--to-command`, `--use-compress-program`;
  `zip -TT`; `rsync -e`; `ssh -oProxyCommand`; `git --upload-pack`, `-c core.sshCommand`; `find -exec`;
  `curl -o`/`-K`; `sendmail -X`; `wget --use-askpass`. GTFOBins catalogues many more.

## 5. When a shell is genuinely needed

```python
cmd = f"grep -F -e {shlex.quote(keyword)} -- {shlex.quote(path)} | head -n {int(limit)}"
subprocess.run(["/bin/sh", "-c", cmd], timeout=10, env=MINIMAL_ENV)
```

* Quote **every** interpolated value with `shlex.quote` (POSIX only), and still validate it.
* Prefer composing pipelines in code (`Popen(..., stdout=PIPE)` chains) over shell strings.
* On Windows there is no reliable general-purpose quoting for cmd.exe. Avoid `shell=True` and batch
  files completely (see [windows-command-injection.md](windows-command-injection.md)).

## 6. Least privilege and containment

These do not fix injection, but they decide how bad it is:

* **Minimal child environment.** Pass `env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}` and nothing
  secret (Lab 12).
* **Timeouts and process groups.** `subprocess.run(..., timeout=…)` plus `start_new_session=True`, and kill
  the group on timeout.
* **Resource limits.** `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`; cgroup `pids.max`,
  `memory.max`, `cpu.max`.
* **Unprivileged, read-only, capability-free execution**: a dedicated uid, read-only root filesystem,
  `cap_drop: ALL`, `no-new-privileges`, and an internal network with no route out. The range's
  [security model](security-model.md) is a worked example.
* **Don't reflect raw tool output** to users when it is not needed. It turns blind bugs into visible ones
  (Labs 1, 2).

## 7. Regression tests

Each lab has regression tests that assert, inside the real worker image (`services/agent/tests/test_lab_*.py`
for the page labs, `test_api_*.py` for the API labs):

1. legitimate input works with both implementations;
2. the exploit completes the lab against the vulnerable implementation (behaviour, not strings: an audit
   record, a marker, a served file, a token in a response);
3. the same exploit is rejected or inert against the secure implementation, and nothing executes.

The end-to-end tests (`tests/e2e/`) do the same through the gateway, the way a learner would. For the Very Hard
and Insane labs (`tests/e2e/test_api_lab39.py` … `test_api_lab62.py`) they run the lab's solution script, wait
for the Academy to mark the lab solved, then run it again against the secure build, where it must fail.

Keep tests like these next to any code that starts processes. A refactor that reintroduces `shell=True`
fails them immediately.

## 8. Code review checklist

- [ ] No `shell=True`, `os.system`, `os.popen`, backticks, `exec`/`shell_exec`/`system`/`passthru`
      (PHP), `child_process.exec` (Node) or `Runtime.exec(String)` (Java) with any non-constant input.
- [ ] Every external program call uses an argument list built element by element.
- [ ] Every user-controlled argument is validated with a full-match allowlist, or is an enum value.
- [ ] `--` precedes positional arguments; file names are server-generated or `./`-prefixed.
- [ ] Stored values are re-validated when used by jobs, schedulers and templates.
- [ ] Child processes get a minimal environment, a timeout, and run as an unprivileged user.
- [ ] A native library was considered before an external program.
