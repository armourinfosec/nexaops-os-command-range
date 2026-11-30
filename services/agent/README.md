# NexaOps worker agents (lab command execution service)

> **Intentionally vulnerable.** These containers execute injected OS commands by design.
> Run them only through the project's `docker-compose.yml`, which keeps them unprivileged,
> read-only, capability-free and on an isolated internal network.

Every NexaOps operational feature that touches the operating system (diagnostics, DNS,
availability checks, reports, media processing, conversion, backups, log digests, port
audits, maintenance, log search) is served by one **worker agent** container. Each agent
loads exactly one module from `nexaops_agent/labs/` (`LAB_MODULE`), which holds the
deliberately vulnerable implementation and the hardened one side by side.

| Path | Purpose |
|---|---|
| `nexaops_agent/server.py` | HTTP API (port 8700): `/v1/ops/<operation>`, `/v1/control/{status,reset,mode,info}`, `/healthz` |
| `nexaops_agent/core.py` | lab state, dispatch (vulnerable vs secure), reset, completion checks |
| `nexaops_agent/sandbox.py` | bounded execution: process group, rlimits, wall-clock timeout, 64 KB output cap, minimal env |
| `nexaops_agent/audit.py` + `shims/` | audit wrappers for `whoami id hostname uname sleep` used by validation |
| `nexaops_agent/labs/*.py` | one module per lab (`vulnerable_*` / `secure_*` functions, `seed`, `evaluate`) |
| `nexaops_agent/fleet.py` | simulated server fleet (TCP banners on 22, 25, 80, 443, …) |
| `bin/nxo-report`, `bin/nxo-logrotate` | NexaOps command-line tools called by the report and maintenance workers |
| `Dockerfile.debian` / `.alpine` / `.windows` | Debian 13 (dash + bash), Alpine (BusyBox ash, no bash), Windows Server Core (untested here) |
| `tests/` | regression tests: legitimate use works in both modes, the exploit solves the lab in vulnerable mode, the same exploit fails in secure mode |

## Build

```sh
# from app/ (the build context)
docker build --network host -f services/agent/Dockerfile.debian -t nexaops-osci-lab/agent-debian:1.0 .
docker build --network host -f services/agent/Dockerfile.alpine -t nexaops-osci-lab/agent-alpine:1.0 .
```

## Regression tests (always inside the images)

```sh
docker network create --internal --subnet 172.30.98.0/24 \
  -o com.docker.network.bridge.gateway_mode_ipv4=isolated nxo-agent-test
docker run -d --name nxo-test-fleet --network nxo-agent-test \
  --network-alias web-01.nexaops.internal --user 10001 --read-only --tmpfs /tmp --cap-drop ALL \
  nexaops-osci-lab/agent-debian:1.0 python -m nexaops_agent.fleet
for image in agent-debian agent-alpine; do
  docker run --rm --user 10001 --read-only --tmpfs /tmp:uid=10001,gid=10001,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --network nxo-agent-test \
    -e FLEET_HOST=web-01.nexaops.internal nexaops-osci-lab/$image:1.0 \
    pytest -q -p no:cacheprovider /opt/nexaops/tests
done
docker rm -f nxo-test-fleet && docker network rm nxo-agent-test
```

The Debian image runs every lab except the edge probe; the Alpine image runs the edge
probe and the framework tests. The Windows lab's tests are skipped on Linux.
