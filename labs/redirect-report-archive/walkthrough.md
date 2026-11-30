# Walkthrough — Report generation: exfiltration through output redirection

**Account:** `marcus.chen` (Operator) · **Feature:** Reports → Generate, Reports → Archive · **Worker:** `report-engine-01` (Debian, dash)

## 1. Understand the workflow

1. Open **Reports → Generate**. Pick type **Availability**, a period, and the title `Weekly availability`.
   Generate. NexaOps confirms with a file name like `RPT-20261130-0007.txt` and nothing else.
2. Open **Reports** (the archive) and download the new report. The title appears in the header — the
   engine received it as an argument.
3. Notice the archive download URL: `/reports/files/RPT-20261130-0007.txt`. Files are addressed by name.

## 2. Probe the title

4. A title containing `$` or a backtick is refused (*"Title contains unsupported characters."*).
   Command substitution is filtered.
5. A title containing `'` (for example `Q4 'draft'`) produces a report without the quote, or an error.
   The title sits inside single quotes on a shell command line:

   ```
   cd /srv/agent/reports && nxo-report --type availability --from … --to … --title '<title>' --author '…' > RPT-….txt
   ```

## 3. Inject and redirect

The generation response is blind, but the command runs inside the archive directory and the archive serves
any file by name.

6. Title:

   ```
   Q4'; id > exfil.txt; echo '
   ```

   The command becomes `… --title 'Q4'; id > exfil.txt; echo '' --author '…' > RPT-….txt`.
   - `'Q4'` closes the quote, `;` ends the report command.
   - `id > exfil.txt` writes `id`'s output to a new file in the archive.
   - `echo '` re-opens a quote that the original `'` after the title closes, keeping the line valid.
   - The trailing `> RPT-….txt` only applies to the **last** command (`echo`), so the "report" is a stub.
7. Download `/reports/files/exfil.txt` from your browser (you are signed in). It contains:

   ```
   uid=10001(svc-agent) gid=10001(svc-agent) groups=10001(svc-agent)
   ```

   The lab is solved when NexaOps serves this file.

### Variation: overwrite an existing report

`id > RPT-20261124-0003.txt` overwrites a historical report in place; downloading it from the archive list
works the same way. Redirection with `>` truncates existing files. `>>` appends. On a real system,
overwriting application-generated files can destroy data or plant content other users trust.

## How completion is detected

`reports.download` inspects each file it serves. If the content contains `id` output
(`uid=<number>(`) while the worker is in vulnerable mode, the exfiltration is recorded.

## Try it in secure mode

Switch to **Secure** and generate a report with the same title. The report is created normally. The
title is printed literally in its header, including the quotes, and no `exfil.txt` appears.

## Why the fix works

The secure generator builds the report in Python and passes the title as a string value. It writes to a
`tempfile.mkstemp()` file in the archive and publishes it with `os.replace()` under a server-chosen name.
There is no shell to interpret quotes or redirections, and the user never chooses a path.
