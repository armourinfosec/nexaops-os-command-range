# Installation

> **Intentionally vulnerable.** NexaOps contains deliberate OS command injection flaws. Run it only on a
> machine you control, keep it bound to `127.0.0.1`, and remove it with `./nexaops down` when you are done.

## Requirements

| Requirement | Version | Why |
|---|---|---|
| Linux host (x86-64) | any recent distribution | Linux containers; the Windows lab needs a separate Windows host |
| Docker Engine | **28.0 or newer** | `com.docker.network.bridge.gateway_mode_ipv4=isolated` keeps workers away from host services |
| Docker Compose | v2.20 or newer | `docker compose` plugin syntax used by `./nexaops` |
| Disk | ~1.5 GB | images: Debian worker (ImageMagick), Alpine worker, web, academy, tests |
| Memory | ~1.5 GB free | 12 workers × up to 192 MB limit, typically far less |
| Free ports | 8480, 8490 on 127.0.0.1 | NexaOps, Academy (configurable) |

Check your engine version with `docker version --format '{{.Server.Version}}'`.

## Quick start

From the project folder:

```bash
./nexaops up
```

The first run builds the images (a few minutes, mostly package downloads), creates `.env` with random
tokens, starts everything and waits until it is healthy. Then open:

| URL | What |
|---|---|
| http://localhost:8490 | **OpsRange Academy**: start here, pick a lab |
| http://localhost:8480 | **NexaOps**: the business application under test |

Accounts (synthetic): operator `marcus.chen` and administrator `dana.whitfield`. Both use the password
`NexaOps!2026` unless you change `LAB_ACCOUNT_PASSWORD` in `.env`.

`python3 main.py` does the same as `./nexaops up` and opens the Academy in your browser.
`python3 main.py --self-test result.json` starts a disposable copy of the range, plays lab 1 like a learner
(including secure mode, isolation and reset checks), writes the results and removes the copy again.
`python3 main.py --screenshot out.png` renders NexaOps and the Academy locally with seed data (no Docker, no
lab workers, nothing executed) and saves a picture of the Academy's Labs page.

## Helper commands

| Command | Effect |
|---|---|
| `./nexaops up` | build (if needed) and start the environment on 127.0.0.1 |
| `./nexaops down` | **stop and remove** containers, networks, volumes and the range's images |
| `./nexaops stop` | stop containers but keep them |
| `./nexaops status` | container status and health |
| `./nexaops reset` | restore every lab worker and the NexaOps data to their initial state (Academy progress is kept; single labs are reset from the Academy) |
| `./nexaops test` | run every test suite in a separate, throwaway copy of the range (own containers, volumes, networks and random ports); your running range and progress are untouched |
| `./nexaops logs [service]` | follow logs |

Plain Compose works too: `docker compose up -d --build` and `docker compose down -v --rmi all`.

## Configuration (`.env`)

`./nexaops up` creates `.env` from `.env.example` the first time. Values you may want to change:

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDRESS` | `127.0.0.1` | address the two published ports bind to. **Do not** change it to `0.0.0.0` on a shared network |
| `APP_PORT` | `8480` | NexaOps port |
| `DASHBOARD_PORT` | `8490` | Academy port |
| `LAB_ACCOUNT_PASSWORD` | `NexaOps!2026` | password of the two training accounts |
| `LABNET_SUBNET` / `EDGE_SUBNET` | `172.30.40.0/24` / `172.30.41.0/24` | pinned subnets (see below) |
| `AGENT_API_KEY`, `LAB_CONTROL_TOKEN`, `WEB_SECRET_KEY`, `ACADEMY_SECRET_KEY` | random | internal secrets, generated per installation |
| `AGENT_WIN_URL` | empty | URL of a Windows probe; leave empty on Linux hosts |

## Build notes for this kind of host

* **Image builds use the host network** (`build.network: host`). On hosts with a VPN, containers on the
  default bridge often cannot complete TLS handshakes (MTU), so `apt`/`pip` inside a normal build would hang.
  Only the *build steps* use the host network. Running containers never do, and workers stay on the
  internal lab network.
* **Subnets are pinned.** When a VPN installs routes covering all of IPv4 (for example `0.0.0.0/1` and
  `128.0.0.0/1`), Docker's automatic address-pool allocator fails with
  *"all predefined address pools have been fully subnetted"*. Explicit subnets avoid the allocator. Change
  `LABNET_SUBNET` / `EDGE_SUBNET` if they collide with your own networks.

## Verifying the installation

1. Academy → **Environment** shows every worker *online* and, for each, the facts the worker reports
   about itself. That includes uid 10001, read-only root, `CapEff 0000000000000000`, `NoNewPrivs`, the
   cgroup limits, *Internet: blocked* and *Host / default route: blocked*.
2. `./nexaops test` starts a throwaway copy of the range and runs, inside containers:
   * the agents' regression tests (per lab: legitimate use works, the exploit completes the lab in
     vulnerable mode, the same exploit is blocked in secure mode): 99 Debian + 19 Alpine;
   * the NexaOps application tests (48) and the Academy tests (25);
   * the end-to-end tests (53) that sign in to NexaOps, exploit each Linux lab through the real routes,
     wait for the Academy to record completion, replay the payload in secure mode, and check isolation
     (an injected command cannot reach the internet, cloud metadata, outside DNS or the host).

## Windows lab (optional)

Lab 13 needs a Windows host with Docker in **Windows containers** mode. Windows containers cannot run on a
Linux Docker host, and the range never simulates cmd.exe with a Linux shell. The steps are in
[windows-command-injection.md](windows-command-injection.md#running-the-windows-lab). Without it, the lab is
shown as *Unavailable* and its walkthrough and code comparison remain readable.

## Removing everything

```bash
./nexaops down
```

This stops and deletes all containers, both networks, both volumes (NexaOps data and Academy progress) and
the images built for the range. Nothing is installed outside Docker.
