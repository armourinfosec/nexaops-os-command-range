# Walkthrough — File conversion: argument injection without a shell

**Account:** `marcus.chen` (Operator) · **Feature:** Files → Convert · **Worker:** `convert-worker-01` (Debian, Info-ZIP 3.0, no shell)

## 1. Use the feature normally

1. Open **Files → Convert**. Select a document from the library (for example the capacity plan), target
   format **ZIP archive**, compression level **6**, and Save as `capacity-plan.zip`. Convert.
2. The archive is created and added to the library. The conversion log shows zip's output.

## 2. Discover that there is no shell

3. Set Save as to `bundle.zip; id`. No output file is produced, and the log shows
   `zip warning: name not matched: id.zip`. No `id` runs.

   The worker builds a command string and splits it on whitespace:

   ```python
   cmd = f"zip -q -{level} {save_as} {src}"
   ctx.run(cmd.split())   # execve(["zip", "-q", "-6", "bundle.zip;", "id.zip", "Capacity_Plan.xlsx"])
   ```

   `;`, `|`, `$(…)` and quotes mean nothing to `execve()`. They are ordinary characters inside
   arguments. **This is not shell injection.** But every space you type creates a **new argument**, and
   arguments that start with `-` are options to `zip`.

## 3. Find an option that runs a command

Info-ZIP can test the archive it just wrote (`-T`) using a custom test command (`-TT cmd`, long form
`--unzip-command=cmd`). zip runs that command with `system()`, which means `/bin/sh -c`, and appends the
temporary archive name to it.

4. Save as:

   ```
   bundle.zip -T -TT=id;#
   ```

   Splitting produces `zip -q -6 bundle.zip -T -TT=id;#.zip Capacity_Plan.xlsx` (NexaOps appends `.zip`
   because the value does not end with it). zip writes the archive, then calls
   `system("id;#.zip <temp archive>")`. The shell runs `id`, and `#` comments out the rest.
5. The conversion reports a failed archive test (`zip error: Zip file invalid…`) because `id` is not an
   unzip program. The command still ran, and the lab is solved.

   `bundle.zip -T -TT id` also works. In that case `id` receives the archive name as an argument and
   complains about an unknown user, but it still runs.

## Shell injection vs argument injection

| | Shell injection (Labs 1–5) | Argument injection (this lab) |
|---|---|---|
| Who parses the input | `/bin/sh` | the target program's option parser |
| Useful characters | separators, substitution, redirection, newline | whitespace (here) or a leading `-` |
| Typical fix | no shell, argument vector | argument vector built element by element, `--`, allowlisted values |
| CWE | CWE-78 | CWE-88 |

## How completion is detected

`id` is an audit wrapper on the worker. The lab is solved when `id` runs during a `convert.run`
operation in vulnerable mode.

## Try it in secure mode

Switch to **Secure** and resend `bundle.zip -T -TT=id;#`. NexaOps rejects the name: *"Use letters, digits,
dots, dashes and underscores for the output file name."* A normal name still produces a valid archive,
now written by Python's `zipfile`.

## Why the fix works

The secure implementation never starts `zip`. It validates `save_as` against
`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.zip$` and writes the archive with `zipfile.ZipFile(...).write(src, arcname)`.
If an external tool were required, the fix would be to build the vector element by element:
`["zip", "-q", f"-{level}", "--", save_as, src]`.
