# Linux shell behaviour

Payloads are only as portable as the shell that runs them. This document covers what `/bin/sh` actually is
on common Linux systems and the differences between **dash**, **Bash** and **BusyBox ash** that matter for
command injection. All behaviour marked ✔︎/✘ below was verified inside the range's own worker images
(Debian 13: dash 0.5.12 and GNU bash 5.2.37; Alpine: BusyBox 1.37.0 ash).

## 1. What runs your string

`system()`, `popen()`, Python `shell=True`, PHP `exec()`/`shell_exec()`, Ruby backticks and most "run
this command line" APIs execute `/bin/sh -c "<string>"`. **`/bin/sh` is not the same program everywhere:**

| Distribution family | `/bin/sh` is | Notes |
|---|---|---|
| Debian, Ubuntu, Linux Mint | **dash** | Debian's `python:*-slim` images too. Used by Labs 1–5, 8, 9, 12, 14, 15, 17, 19, 21–23, 25–27, 30, 31, 33, 34, 37–39, 43, 47, 49, 51, 55, 59 and the far end of 61; tar and zip start it in Labs 6, 7, 28, 41 |
| RHEL, CentOS, Rocky, Alma, Fedora, Amazon Linux | **bash** (in POSIX mode when invoked as `sh`) | Bash extensions still work in POSIX mode (brace expansion, `$'…'`) |
| Alpine, BusyBox-based appliances, many routers | **BusyBox ash** | Labs 11, 16, 24, 32, 40, 45, 50, 54, 60, 62; no Bash installed |
| Arch, openSUSE | bash | |
| macOS | bash 3.2 in POSIX mode (newer releases may use dash via `/bin/sh` shim) | |

Applications that explicitly call `bash -c` (Labs 10, 20, 35, 42, 48, 56) or run a Bash script (Labs 29, 44, 57)
get full Bash regardless of `/bin/sh`.

## 2. Feature matrix

| Feature | dash 0.5.12 | Bash 5.2 | BusyBox ash 1.37 | Notes |
|---|:-:|:-:|:-:|---|
| `;` `&&` <code>&#124;&#124;</code> <code>&#124;</code> `&` newline | ✔︎ | ✔︎ | ✔︎ | POSIX |
| `$(…)` and `` `…` `` | ✔︎ | ✔︎ | ✔︎ | POSIX |
| `$((…))` arithmetic | ✔︎ | ✔︎ | ✔︎ | POSIX |
| `${IFS}` field splitting | ✔︎ | ✔︎ | ✔︎ | default IFS is space, tab, newline |
| `${#var}` length | ✔︎ | ✔︎ | ✔︎ | POSIX |
| Brace expansion `{a,b}` `{a..c}` | ✘ (literal) | ✔︎ | ✘ (literal) | Bash-only. Lab 10 relies on it, Lab 11 shows it failing |
| `$'…'` ANSI-C quoting | ✘ (prints `$'…'` literally) | ✔︎ | ✔︎ | Lab 61 relies on dash not knowing it |
| `${var:offset:len}` substring | ✘ "Bad substitution" | ✔︎ | ✔︎ | |
| `<<<` here-string | ✘ syntax error | ✔︎ | ✘ syntax error | |
| `<(…)` process substitution | ✘ syntax error | ✔︎ | ✔︎ | this BusyBox build supports it |
| `[[ … ]]` | ✘ "not found" | ✔︎ | ✔︎ | |
| <code>&#124;&amp;</code> (pipe stderr too) | ✘ syntax error | ✔︎ | ✘ syntax error | |
| `&>file` | **different meaning** (see below) | redirect stdout+stderr | redirect stdout+stderr | |
| `/dev/tcp/host/port` | ✘ | ✔︎ | ✘ | Bash pseudo-device |

### `&>` in a POSIX shell

In Bash and BusyBox ash, `cmd &> file` redirects both output streams into `file`. dash follows POSIX,
where `&>` is not an operator. It parses as `cmd &` (run in the background) followed by `> file` (an empty
command that truncates or creates `file`). Verified: `echo hi &> out.txt` prints `hi` to the terminal
and leaves `out.txt` empty under dash. A payload that "redirects" this way on Debian quietly fails, and
it also empties the target file. Use `> file 2>&1` for portable redirection.

## 3. Separators and the newline

All three shells end a command at `;`, `&`, `&&`, `||`, `|` and **newline**. Filters often forget the newline
because a browser input box cannot type one. In a URL-encoded body it is `%0a` (Lab 11), and `%0d%0a` also
works because `\r` becomes part of the preceding word. Through a proxy, `curl --data-urlencode` or DevTools,
it is trivial to send.

## 4. Whitespace without spaces

| Technique | Works in | Example |
|---|---|---|
| `${IFS}` / `$IFS` | all | `cat${IFS}/etc/passwd` · `id${IFS}-u` |
| Tab character (`%09`) | all | `id%09-u` |
| Brace expansion | Bash | `{cat,/etc/passwd}` |
| Input redirection without a space | all | `cat</etc/passwd` |
| `$'\x20'` | Bash, BusyBox ash | `id$'\x20'-u` |

`${IFS}` works because unquoted expansions are **field-split** on IFS characters after expansion, so
`id${IFS}-u` becomes the two fields `id` and `-u`. The expansion must be unquoted, so inside `"…"` it is
just whitespace in one argument.

## 5. Defeating word filters

The shell removes quotes and backslashes **after** the application has inspected the text:

| Input | After quote removal / expansion |
|---|---|
| `pr''intenv` / `pr""intenv` | `printenv` |
| `e\nv` | `env` |
| `/usr/bin/print?nv` | `/usr/bin/printenv` (pathname expansion, if the file exists) |
| `/???/?at` | `/bin/cat` (and other matches) |
| `$(printf '\143\141\164')` | `cat` (built at run time) |
| `c${x}at` (x unset) | `cat` |

Lab 12 uses the first three. Pathname expansion happens only for unquoted words, and only if something
matches. Otherwise the pattern stays literal.

## 6. Comments and trailing arguments

Your input is rarely at the end of the command. Something is usually appended: a port (Lab 3), a log path
(Lab 12), redirections (Labs 4 and 9). Options:

* End your command and **comment out** the rest: `…; id #`. `#` starts a comment only at the beginning of
  a word, so `a#b` is not a comment but `a #b` or `;#` is.
* **Absorb** the rest into a harmless command: `…; id; echo ` (the remainder becomes `echo`'s arguments), or
  re-open a quote that the template closes (`…; echo '` in Lab 4).
* Account for it: GNU `sleep 5 443` sleeps 448 seconds because GNU sleep sums its arguments.

## 7. Environment and `/proc`

* `env`, `printenv` and `set` print the environment. A process can read its own environment from
  `/proc/self/environ` (NUL-separated, `tr '\0' '\n' < /proc/self/environ`).
* Children inherit the parent's environment unless the parent passes a reduced one. Lab 12's worker hands
  a token to `grep`'s shell this way, which is the lesson behind CWE-526.
* `/proc/<pid>/environ` of other processes is readable only by the same user (and root). In the range,
  workers run commands under the same uid as the worker itself, so injected commands can read the
  worker's environment. See [security-model.md](security-model.md).

## 8. Shell behaviour the Very Hard and Insane labs rely on

Each of these was verified in the worker image that runs the lab:

| Behaviour | Shell | Lab |
|---|---|---|
| `echo` decodes backslash escapes, so `x\nwhoami` written by `echo` becomes two lines | dash (Bash's `echo` does not, without `-e`) | 49 |
| `printf %q` quotes a value with a control character as `$'…'`; dash reads that as `$` plus a plain single-quoted string, so a `\'` inside ends the quote | Bash quotes, dash runs | 61 |
| `${var@P}` (prompt expansion, as for `PS1`) decodes `\NNN` escapes and then runs `$(…)` | Bash | 44 |
| `[[ $a -gt $b ]]` evaluates both operands as arithmetic, including array subscripts: `x[$(cmd)]` runs `cmd` | Bash | 29 |
| A non-interactive Bash first sources the file named by `BASH_ENV` | Bash | 57 |
| A file name placed inside double quotes still runs `$(…)` (Lab 62: BusyBox ash) and can close the quotes with `"` (Lab 51: dash) | all three | 51, 62 |

## 9. Practical portability rules for payloads

1. Prefer POSIX syntax: `;`, newline, `$(…)`, `${IFS}`, `> file 2>&1`.
2. Fingerprint the shell when it matters: `echo $0`, `readlink /proc/$$/exe`, `echo {a,b}` (Bash prints
   `a b`), `echo $'\x41'`.
3. Remember the timeout. Long-running payloads are killed in the range (and often in real apps too). Use
   `sleep` values of a few seconds.
4. BusyBox applets accept fewer options than GNU tools (for example BusyBox `ping -W` and `traceroute`
   flags), so check `busybox <applet> --help`.

## 10. Safe patterns (for comparison)

```python
# Python: no shell, explicit argument vector, end of options
subprocess.run(["grep", "-F", "-i", "-e", keyword, "--", path], shell=False, timeout=10, env={"PATH": "/usr/bin:/bin"})

# If a shell is truly required (pipelines), quote every value for POSIX sh
subprocess.run(f"grep -F -e {shlex.quote(keyword)} -- {shlex.quote(path)} | head -n 50", shell=True)
```

`shlex.quote` is correct for POSIX shells (dash, Bash, ash). It is **not** correct for cmd.exe. See
[windows-command-injection.md](windows-command-injection.md).
