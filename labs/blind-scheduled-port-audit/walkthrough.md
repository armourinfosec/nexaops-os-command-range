# Walkthrough — Scheduled port audit: asynchronous, conditional blind injection

**Account:** `dana.whitfield` (Administrator) · **Feature:** Admin → Scheduled jobs · **Worker:** `job-runner-01` (Debian, dash)

## 1. Understand the job

1. Sign in as `dana.whitfield` and open **Admin → Scheduled jobs**. Open the **Perimeter port audit** job:
   targets (one per line), ports, interval.
2. Click **Run now**. The run is queued and executed asynchronously by the scheduler service. The run
   history shows status **Succeeded**, a summary such as `6 of 6 endpoints reachable`, and a duration.
   That is all the output you will ever get.

## 2. Find the weak validation

3. Edit the job and add a target line `!bad`. NexaOps refuses it.
4. Add `app-01.nexaops.internal!!!` instead. NexaOps **accepts** it. The validator only checks that the
   line *starts* with host-name characters (`re.match(r"[A-Za-z0-9.-]+", line)` without an end anchor).
5. At run time the job runner executes, for every target and port, through `/bin/sh -c`:

   ```
   nc -z -w 2 <target> <port> >/dev/null 2>&1
   ```

   A run is **Succeeded** only if every probe exits with 0 (open) or 1 (closed) and none times out.

## 3. Confirm blind execution

6. Set the targets to a single line `app-01.nexaops.internal;sleep 4;#` and the ports to `22`, then Run
   now. The run duration grows by about 4 seconds. That is a timing oracle, read from the job history
   instead of the HTTP response.
7. Conditional (boolean) confirmation. `test` exits 1 when false, which the job tolerates, so turn
   "false" into an exit code the job does not accept:

   - `app-01.nexaops.internal;test -x /usr/bin/id||exit 3;#` → **Succeeded**: `/usr/bin/id` exists.
   - `app-01.nexaops.internal;test -x /usr/bin/nope||exit 3;#` → **Failed**: it does not.

   Exit codes turn any condition into the status column, one bit per run.

## 4. Execute the objective without breaking the job

8. Targets:

   ```
   app-01.nexaops.internal;id;#
   ```

   ports `22`. Run now. The probe line becomes
   `nc -z -w 2 app-01.nexaops.internal;id;# 22 >/dev/null 2>&1`:
   - `nc` without a port fails with exit code 1, which is tolerated.
   - `id` runs and exits 0. That is the probe's exit code.
   - `#` comments out the port and the redirection, so the line stays valid.
9. The run finishes **Succeeded**. The lab is solved. A payload like `app-01.nexaops.internal;id` without `#`
   also runs `id`, but `22` then executes as a command (exit 127) and the run is **Failed**, so the
   objective is not met. A real attacker wants the job to keep looking healthy.

## How completion is detected

`id` is an audit wrapper on the job runner. The lab is solved when `id` runs during an `audit.run`
triggered by the scheduler **and** that run's final status is `succeeded`. This is the "scheduled job
reaches its expected completion state" check.

## Try it in secure mode

Switch to **Secure** and Run now with the same targets. The run fails with your line skipped as an invalid
target. Valid targets are still probed (with native sockets). No command runs.

## Why the fix works

- Validation must match the whole value: `re.fullmatch(HOSTNAME, line)`. `^…$` alone is not enough in
  Python, because `$` matches before a trailing newline. Use `\Z` or `fullmatch`.
- The job runner re-validates at run time, so stored data is never trusted blindly.
- Ports are probed with `socket.create_connection`, so no shell and no `nc`.
