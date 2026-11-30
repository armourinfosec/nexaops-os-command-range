# Walkthrough — Log digest rules: second-order command injection

**Account:** `marcus.chen` (Operator) · **Feature:** Logs → Digest rules · **Worker:** `logproc-worker-01` (Debian, dash), run by the scheduler

## 1. Follow the data

1. Open **Logs → Digest rules**. Existing rules count events such as failed SSH logins
   (`Failed password`) in a chosen log source.
2. Create a rule: name `Disk warnings`, source **application**, pattern `disk (usage|space)`. Saving
   only checks that the pattern compiles. The preview is computed by NexaOps itself.
3. Click **Run digest now**. The page says the digest was queued. A few seconds later the run appears in the
   digest history with a match count per rule. The scheduler service picked up the job asynchronously and
   sent all enabled rules to the log processing worker.

## 2. What happens at digest time

For each rule the worker runs, through `/bin/sh -c`:

```
grep -E -c '<pattern>' /srv/agent/logs/<source>.log
```

Only the count is shown (restricted output). The pattern is safe in the request that stores it and
dangerous in the job that uses it.

## 3. Store the payload

4. Create a rule with this pattern:

   ```
   x' /dev/null; whoami; echo '
   ```

   NexaOps accepts it, because it is a valid regular expression (`'`, `;` and spaces are literal characters
   in a regex). Nothing executes when you save.

5. At digest time the command becomes:

   ```
   grep -E -c 'x' /dev/null; whoami; echo '' /srv/agent/logs/application.log
   ```

   `grep` counts zero matches in `/dev/null`, `whoami` runs, and `echo` absorbs the rest of the line.

## 4. Trigger the second order

6. Click **Run digest now** (or wait for the scheduled run). When the run finishes, your rule shows an
   error or an odd count, because the output was not a single number. Every other rule is unaffected.
   `whoami` ran inside the worker during the scheduler's job, and the lab is solved.

Running the digest interactively is not enough. Completion requires the scheduler to be the trigger,
because that is what makes the injection second-order.

## How completion is detected

`whoami` is an audit wrapper. The worker records which operation and trigger each command belonged to. The
lab is solved when `whoami` runs inside a `digest.run` whose trigger is `scheduler`, in vulnerable mode.

## Try it in secure mode

Switch to **Secure**, keep your malicious rule, and run the digest again. Every rule gets a count,
including yours (0 matches for the literal regex). Nothing executes.

## Why the fix works

The secure worker counts matches with Python's `re` module: the pattern is compiled (length-limited) and
applied line by line. Data is treated according to the context where it is **used**. Validating at input
time ("it is a regex") said nothing about its safety in a shell.
