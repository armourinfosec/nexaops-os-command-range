# Walkthrough — Host monitoring: blind injection with time delays

**Account:** `marcus.chen` (Operator) · **Feature:** Monitoring → Hosts (Ad-hoc connectivity check) · **Worker:** `monitor-agent-01` (Debian, dash)

## 1. Baseline

1. Open **Monitoring → Hosts**. The board lists servers with their last status and response time.
2. In the **Ad-hoc connectivity check** form, enter address `web-01.nexaops.internal` and port `443`. Result: **Reachable**,
   a few milliseconds.
3. Check `legacy-erp-01.nexaops.internal` port `443`. Result: **Unreachable**, quickly, because the name does not
   resolve. These two response times are your baseline.

## 2. How your input is used

The worker runs, through `/bin/sh -c`:

```
nc -z -w 3 <address> <port> >/dev/null 2>&1
```

Only the exit status (Reachable when it is 0) and the elapsed time come back. Notice that **the port is
appended after your address**, so whatever you inject is followed by ` 443 >/dev/null 2>&1`.

## 3. Confirm execution with a delay

4. Address:

   ```
   127.0.0.1; sleep 5 #
   ```

   with any port. The check now takes about five seconds. `;` ends the `nc` command. `sleep 5` runs.
   `#` turns the appended port and redirection into a comment.

5. Without the `#`, the command becomes `sleep 5 443`. GNU `sleep` adds up its arguments, so it would
   sleep for 448 seconds. The worker kills every command after 15 seconds. That bound is what keeps blind
   timing payloads from tying up the service.
6. Repeat with `sleep 2 #` and `sleep 0 #`. The response time follows the number. Nothing in the normal
   feature can take that long (the connect timeout is 3 seconds), so the timing is a reliable oracle.

## 4. Boolean oracle (optional)

The status is the exit code of the whole command line:

- `nonexistent || true #` → **Reachable**: `true` exits 0 after `nc` fails.
- `web-01.nexaops.internal && false #` → **Unreachable**: `false` exits 1 after `nc` succeeds.
- `x || test -f /etc/passwd #` → **Reachable**: the file exists.
- `x || test -f /etc/no-such-file #` → **Unreachable**: the file does not exist.

With conditional commands you can ask the server yes/no questions, one bit at a time, without any output.

## How completion is detected

`sleep` on the worker is an audit wrapper. The lab is solved when the worker records `sleep` adding up to
**at least 4 seconds** during an `availability.check`, **and** that request itself took at least 4 seconds.
A backgrounded `sleep 10 &` does not count, because the delay must be observable.

## Try it in secure mode

Switch to **Secure** and send `127.0.0.1; sleep 5 #` again. NexaOps immediately reports an invalid
address. Normal checks still work, now with a native TCP connect.

## Why the fix works

```python
address = require_host(address)                     # IP or host name, full match
with socket.create_connection((address, port), timeout=3):
    reachable = True
```

No process is started, so there is nothing for an injected command to run in.
