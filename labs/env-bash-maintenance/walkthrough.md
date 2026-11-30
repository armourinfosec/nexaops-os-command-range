# Walkthrough — Maintenance tasks: Bash brace expansion beats a character filter

**Account:** `dana.whitfield` (Administrator) · **Feature:** Admin → Maintenance · **Worker:** `maint-agent-01` (Debian, `bash -c`)

## 1. Use the feature normally

1. Sign in as `dana.whitfield` and open **Admin → Maintenance**.
2. Run **Rotate service logs** for service `nginx`, retention `7` days. The result:
   *"Log rotation completed for nginx."* There is no command output, only success or failure.

## 2. Map the filter

3. Try service `nginx; id` → *"Service name contains invalid characters."* (the space is blocked).
4. Try `nginx;id`. You get *"Log rotation completed…"* or *"failed…"*, but no error about characters.
   `;` is allowed.
   The filter blocks space, tab, CR, LF, `$`, backtick, `|`, `&`, `<`, `>`, `\`, `'` and `"`.
   Without spaces and `$`, `${IFS}` tricks are out. The remaining question is how to give `uname` an
   argument.

## 3. Use a Bash-only expansion

The helper runs as:

```
bash -c "nxo-logrotate --service <service> --keep <days>"
```

Bash performs **brace expansion** before running a command: `{uname,-a}` expands to the two words
`uname` and `-a`. No whitespace or `$` is needed.

5. Service:

   ```
   nginx;{uname,-a}
   ```

   The command line becomes `nxo-logrotate --service nginx;{uname,-a} --keep 7`. After `;`, Bash expands
   `{uname,-a}`, so `uname -a --keep 7` runs. `uname` rejects `--keep` and the task shows *failed*, but
   `uname -a` was invoked and the lab is solved.
6. A tidier variant that keeps the task "completed": `nginx;{uname,-a};#`. The `#` comments out
   `--keep 7`, so `uname -a` succeeds.

## 4. Compare with dash

Under `/bin/sh` on Debian (dash) the same payload fails:

```
$ sh -c '{uname,-a}'
sh: 1: {uname,-a}: not found
$ bash -c '{uname,-a}'
Linux maint-agent-01 6.x … x86_64 GNU/Linux
```

dash implements POSIX `sh`, which has no brace expansion. A payload that works against one shell can be
inert against another. The filter's author assumed "no spaces, no arguments", and that is true for
POSIX `sh` but false for Bash.

## How completion is detected

`uname` is an audit wrapper. The lab is solved when the maintenance agent records `uname` with `-a`
among its arguments during `maintenance.run` in vulnerable mode. The argument proves the whitespace
restriction was bypassed.

## Try it in secure mode

Switch to **Secure** and resend `nginx;{uname,-a}`. NexaOps answers *"Select one of the managed services."*
Selecting `nginx` still rotates its logs.

## Why the fix works

```python
SERVICES = {"nginx", "postgresql", "rabbitmq", "nexaops-api", "sshd"}
if service not in SERVICES: raise UserError("Select one of the managed services.")
ctx.run(["nxo-logrotate", "--service", service, "--keep", str(days)])
```

An allowlist of known values replaces character filtering. Without `bash -c`, no shell grammar applies at all.
