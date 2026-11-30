# Walkthrough — Network diagnostics: command separators

**Account:** `marcus.chen` (Operator) · **Feature:** Monitoring → Diagnostics · **Worker:** `diag-probe-01` (Debian, `/bin/sh` = dash)

## 1. Use the feature normally

1. Sign in to NexaOps as `marcus.chen` and open **Monitoring → Diagnostics**.
2. Choose the **Core datacenter (fra1)** probe, tool **Ping**, count **2**, target `app-01.nexaops.internal`, and run it.
3. The result panel shows ordinary `ping` output:

   ```
   PING app-01.nexaops.internal (172.30.40.x) 56(84) bytes of data.
   64 bytes from fleet-dc1 ...: icmp_seq=1 ttl=64 time=0.08 ms
   ```

   Raw tool output in a web page is a strong sign that the server runs an operating system command.

## 2. Test for a shell

4. Run the same tool with target `127.0.0.1; echo nexaops-$((6*7))`.
5. The output ends with `nexaops-42`. Arithmetic expansion only happens in a shell, so the target is parsed
   by `/bin/sh`, and `;` ended the `ping` command.

## 3. Execute the objective

6. Run with target:

   ```
   127.0.0.1; whoami
   ```

7. The last line of the output is the worker's account, `svc-agent`. Other separators work too:

   - `127.0.0.1 && whoami` runs `whoami` only if ping succeeds.
   - `nonexistent || whoami` runs `whoami` only if ping fails.
   - `127.0.0.1 | whoami` pipes ping's output into `whoami` (which ignores it).
   - `127.0.0.1%0awhoami` (sent through a proxy) works because a newline ends a command in every POSIX shell.

## How completion is detected

`whoami` on the worker is an audit wrapper: it records the call and the request it belongs to, then runs the
real binary. The Academy marks the lab solved as soon as the worker reports a `whoami` execution inside a
`diagnostics.run` operation in vulnerable mode. The payload text itself is never inspected.

## Try it in secure mode

1. In the Academy, switch **Implementation** to **Secure**.
2. Run `app-01.nexaops.internal` again — it still works.
3. Run `127.0.0.1; whoami` — NexaOps now answers *"Enter a valid host name or IP address."* and nothing runs.

## Why the fix works

```python
target = validate_host(params["target"])          # IP address or RFC 1123 host name, full match
argv = ["ping", "-c", str(count), "-W", "2", "--", target]
ctx.run(argv, timeout=20)                         # execve(): no shell parses the value
```

There is no shell to interpret `;`, and the allowlist rejects anything that is not a host. `--` guarantees a
value can never be read as a `ping` option.
