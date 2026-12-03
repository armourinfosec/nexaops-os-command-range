# Security model

NexaOps is **deliberately vulnerable to OS command injection**. The range is designed so that this is safe
to run on a workstation: injected commands execute only inside small, unprivileged, network-isolated lab
containers, with hard resource limits, and never on the host. This document lists the controls, how they
were verified, and the limits you should know about.

## Threat model

| Actor | Assumed capability | Must not be able to |
|---|---|---|
| Learner (intended) | full command execution inside a lab worker, as its service account | reach the host, host services, other machines on your LAN, the internet or cloud metadata; persist beyond a reset; exhaust host resources |
| Anyone else on your network | none, if the defaults are kept | reach NexaOps or the Academy (ports are bound to `127.0.0.1` unless you run `./nexaops up <address>`) |

The range does **not** try to stop a learner who already has code execution in a worker from cheating
(for example forging an audit record). That only affects their own training progress. See
*Known limits* below.

## Controls

### Placement

* **One worker container per lab** (`agent-*`). Injected commands can only touch that lab's workspace and
  processes.
* **The business app never executes commands.** `web`, `scheduler` and `academy` contain no command
  sinks. They forward parameters to workers over HTTP.
* **No host mounts, no Docker socket, no privileged containers.** Workers have no volumes at all. Their
  only writable paths are tmpfs mounts.

### Per-container hardening (workers)

| Control | Setting |
|---|---|
| User | `10001:10001` (`svc-agent`), no login shell, owns nothing outside its tmpfs |
| Root filesystem | `read_only: true`; code in `/opt/nexaops` is root-owned and read-only |
| Writable paths | tmpfs `/srv/agent` (32 MB, mode 0700) and `/tmp` (16 MB) |
| Capabilities | `cap_drop: [ALL]` (`CapEff` = `0000000000000000`) |
| Privilege escalation | `security_opt: no-new-privileges:true` (setuid binaries cannot gain privileges) |
| Processes | `pids_limit: 96` (fork bombs stop there) |
| CPU / memory | `cpus: 0.5`, `mem_limit: 192m`, `memswap_limit: 192m` |
| File descriptors / core dumps | `nofile 512`, `core 0` |
| Restart | `unless-stopped`, so a killed worker comes back with a fresh workspace |

`web`, `scheduler` and `academy` are also unprivileged, read-only and capability-free, with their own
limits. Only they have a writable data volume: `web` and `scheduler` share NexaOps' (`web-data`), and the
Academy has its own (`academy-data`).

### Per-command limits (inside the worker)

Every command a lab runs, whether through `ctx.shell()` or `ctx.run()`, is started by `sandbox.py`:

* in a **new session / process group**, killed as a group (`SIGKILL`) at a **wall-clock timeout** (10 s for
  most operations, 30 s at most, 90 s total for a scheduled port audit);
* with `RLIMIT_CPU` (timeout + 2 s), `RLIMIT_FSIZE` 4 MB, `RLIMIT_NOFILE` 128 and `RLIMIT_CORE` 0;
* with **stdin closed** and **output capped** at 64 KB;
* with a **minimal environment** (`PATH`, `HOME`, `LANG`, audit variables). Two labs add to it on
  purpose: Lab 12 a fake token, and Lab 57 the job's environment overrides (`env_extra`), which is that lab's
  flaw.

One process is not started this way: Lab 37's enrolment helper. The worker starts it itself
(`gql_fleet_diagnostics.py`, `_start_helper`) in its own session with a fake enrolment token in its
environment, so that the token can be read from `/proc/<pid>/environ`. It runs `tail -f /dev/null` under
the worker's uid and is restarted with a new token on every reset.

Delays used in blind labs are therefore always bounded.

### Network isolation

| Network | Members | Properties |
|---|---|---|
| `labnet` | gateway, web, scheduler, academy, fleet, all workers | `internal: true`, `com.docker.network.bridge.gateway_mode_ipv4: isolated`, pinned subnet |
| `edge` | gateway | ordinary bridge, used only to publish `<address>:8480` and `<address>:8490` (`127.0.0.1` by default) |

Verified from a worker-equivalent container on a network configured like `labnet`, on the development
host (Docker Engine 28.5):

| Check | Plain `internal: true` | With `gateway_mode_ipv4=isolated` |
|---|---|---|
| TCP to a host service listening on `0.0.0.0` via the bridge gateway | **reachable** | blocked (no address on the bridge) |
| TCP to `1.1.1.1:443` (internet) | network unreachable | network unreachable |
| TCP to `169.254.169.254:80` (cloud metadata) | network unreachable | network unreachable |
| External DNS (`example.com`) | no resolution | no resolution |
| Other containers on the same network, by alias | reachable | reachable |

The first row is why the isolated gateway mode is required. A plain internal network still lets
containers connect to services that listen on all host interfaces. With it, there is no route out of the
network at all: no internet, no host, no metadata service, and no DNS-based exfiltration, because Docker's
embedded resolver does not forward external names for internal networks. Workers can reach the fleet,
each other, `web` and `academy` on `labnet`, which mirrors a real flat server network.

Unprivileged `ping` works without `CAP_NET_RAW` because Docker sets `net.ipv4.ping_group_range` inside
containers, which allows ICMP datagram sockets.

The Academy's **Environment** page shows each worker's own view of these facts (uid, `CapEff`,
`NoNewPrivs`, cgroup limits, whether the internet and a default route are reachable), read live from
`/proc` and the cgroup filesystem.

### Exposure

* Only the `gateway` (nginx, uid 101, read-only, no capabilities) publishes ports, and they bind to `BIND_ADDRESS`,
  default `127.0.0.1`. It adds the solve-notification script to NexaOps' HTML pages; `/__solve/` takes JSON-only
  `POST`s (a cross-site form gets `415`) and changes nothing but those messages.
* Published ports bind to `BIND_ADDRESS`, default `127.0.0.1`. `./nexaops up <address>` publishes them on one of this
  machine's IPv4 addresses for that run only (never `0.0.0.0`, never written to a file) and warns that every machine
  that can reach the address can reach the range; `./nexaops up` returns it to `127.0.0.1`.
* No production credentials anywhere. Every account, host name, document and log line is synthetic.
* Internal secrets (`AGENT_API_KEY`, `LAB_CONTROL_TOKEN`, session keys) are generated per installation
  into `.env`.
* `./nexaops down` removes containers, networks, volumes and images in one command.

### Image builds

Build steps run with `network: host` so that `apt` and `pip` work on hosts whose VPN breaks bridge
networking (see [troubleshooting.md](troubleshooting.md)). This affects only the Dockerfile `RUN` steps of
the range's own images. No running container uses the host network.

## Known limits

Read these before using the range for anything beyond a personal workstation:

1. **Same-uid tokens.** The worker's API process and the commands it runs share uid 10001. A learner with
   command execution can read the worker's environment (`/proc/1/environ`, `/proc/self/…`), including
   `AGENT_API_KEY` and `LAB_CONTROL_TOKEN`. With those they could call other workers' or the Academy's
   control API over `labnet`, for example to reset or "solve" labs. This affects training integrity
   only. Those tokens grant nothing on the host. Separating the uids would require `CAP_SETUID` in the
   worker, which we chose not to grant.
2. **Evidence can be forged by someone who already has execution.** Audit wrappers write to a log the
   service account can also write, and marker files can be created by any executed command. Validation is
   designed to detect genuine exploitation, not to resist tampering after exploitation.
3. **Lateral movement inside `labnet` is possible.** From one worker you can reach other workers' HTTP
   ports, the fleet, `web:8000` and `academy:8100`. This is intentional realism, and none of them run
   on the host.
4. **Container isolation is not VM isolation.** Workers share the host kernel. A kernel or runtime
   vulnerability could break out of any container. Keep Docker and the kernel patched. For classroom or
   shared use, run the range inside a dedicated VM.
5. **Windows probe.** Windows containers lack read-only roots, capability dropping, seccomp and isolated
   internal networks. Lab 13 is opt-in, should use Hyper-V isolation, and is untested on the Linux
   development host. See [windows-command-injection.md](windows-command-injection.md#running-the-windows-lab).
6. **Do not expose it.** Changing `BIND_ADDRESS` to a routable address publishes an application that gives
   remote command execution (inside containers) to anyone who can reach it.

## If something looks wrong

* A worker reports *Internet: reachable* or *Host / default route: reachable* on the Environment page:
  stop the range (`./nexaops down`) and check that your Docker Engine is ≥ 28 and honours
  `gateway_mode_ipv4=isolated`.
* A worker is offline: `./nexaops logs agent-<name>`. Workers restart automatically, and a restart also
  resets that lab.
