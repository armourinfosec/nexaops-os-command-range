# Walkthrough — Ops console GraphQL: arguments on a nested field

**Account:** `marcus.chen` (Operator) · **API:** GraphQL, `http://127.0.0.1:8480/graphql` · **Worker:**
`files-gql-01` (Debian, GNU findutils, no shell)

## 1. Get a key and find the nested field

1. Sign in to NexaOps as `marcus.chen`, open **Developers** and copy your key:

   ```bash
   export NEXAOPS_API_KEY=nxo_live_...        # your key
   export NX=http://127.0.0.1:8480
   gql() { curl -s -H "Authorization: Bearer $NEXAOPS_API_KEY" -H 'Content-Type: application/json' \
             --data-binary "$1" "$NX/graphql"; echo; }
   ```

2. Arguments are not only on `Query` fields. List the fields of `Host` and their arguments:

   ```bash
   gql '{"query":"{ __type(name: \"Host\") { fields { name args { name defaultValue } } } }"}'
   ```

   `logFiles` takes `namePattern` (default `"*.log"`).

## 2. Use the field normally

3. ```bash
   gql '{"query":"{ host(name: \"web-01\") { hostname logFiles } }"}'
   gql '{"query":"{ host(name: \"web-01\") { logFiles(namePattern: \"access.*\") } }"}'
   ```

   `["auth.log","nginx/access.log","nginx/error.log"]`, then `["nginx/access.log","nginx/access.log.1"]`:
   shell-style wildcards matched against file names — the behaviour of `find -name`.

## 3. Map the argument check

4. NexaOps refuses option-like values:

   ```bash
   gql '{"query":"{ host(name: \"-x\") { hostname } }"}'
   ```

   `{"errors":[{"message":"Argument check failed: values for host and log file lookups may not start with '-'
   or contain whitespace."}]}` — with HTTP 400, before anything runs. The same check refuses
   `host(name: "web-01 x")`.

5. Now give the nested field a value with a space:

   ```bash
   gql '{"query":"{ host(name: \"web-01\") { logFiles(namePattern: \"syslog -o -name auth.log\") } }"}'
   ```

   No refusal, and the answer lists `syslog` **and** `auth.log`: the check never read `namePattern`, and the
   worker passed the words to find as separate arguments (`-o` is find's "or").

## 4. Execute the objective

6. find's expression language has actions. `-exec PROGRAM ;` runs a program for every match:

   ```bash
   gql '{"query":"{ host(name: \"web-01\") { logFiles(namePattern: \"*.log -exec id ;\") } }"}'
   ```

   `logFiles` is now `["uid=10001(svc-agent) gid=10001(svc-agent) groups=10001(svc-agent)", …]` — one line
   per matching file. `-execdir id ;` works too.

The same request as raw HTTP:

```http
POST /graphql HTTP/1.1
Host: 127.0.0.1:8480
Authorization: Bearer nxo_live_...
Content-Type: application/json

{"query":"{ host(name: \"web-01\") { logFiles(namePattern: \"*.log -exec id ;\") } }"}
```

Variables do not help the check either: with
`query($p: String) { host(name: "web-01") { logFiles(namePattern: $p) } }` it still reads only `host`'s
arguments.

## How completion is detected

`id` on the worker is an audit wrapper: it records the call and the operation it belongs to. The Academy marks
the lab solved when `files-gql-01` reports `id` inside a `files.list` operation in vulnerable mode.

## Try it in secure mode

1. In the Academy, switch **Implementation** to **Secure**.
2. `logFiles(namePattern: "access.*")` still lists `nginx/access.log` and `nginx/access.log.1`.
3. `logFiles(namePattern: "*.log -exec id ;")` now returns `null` with the error `"namePattern must be one file
   name pattern such as *.log or nginx-*.gz."`.

## Why the fix works

```python
pattern = _pattern(params).strip()
if not GLOB_RE.fullmatch(pattern) or pattern.startswith("-"):        # one pattern, never an option
    raise UserError(PATTERN_MESSAGE)
ctx.run(["find", f"logs/{host}", "-type", "f", "-name", pattern])   # always the operand of -name
```

The worker checks the value where it uses it, and the value can only ever be one operand. The gateway check
was in the wrong place: it covered the arguments its author thought of, while GraphQL lets every field, at any
depth, take arguments.
