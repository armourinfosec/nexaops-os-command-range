# Installation

> **Intentionally vulnerable.** NexaOps contains deliberate OS command injection flaws. Run it only on a
> machine you control, keep it bound to `127.0.0.1` (the default) or to a trusted, isolated lab network, and remove
> it with `./nexaops down` when you are done.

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
| `./nexaops up [address]` | build (if needed) and start the environment on 127.0.0.1, or on `address` (an IPv4 address of this machine) for that run |
| `./nexaops down` | **stop and remove** containers, networks, volumes and the range's images |
| `./nexaops stop` | stop containers but keep them |
| `./nexaops status` | container status, health and the URLs in use (read from the running containers) |
| `./nexaops reset` | restore every lab worker and the NexaOps data to their initial state (Academy progress is kept; single labs are reset from the Academy) |
| `./nexaops test` | run every test suite in a separate, throwaway copy of the range (own containers, volumes, networks and random ports); your running range and progress are untouched |
| `./nexaops logs [service]` | follow logs |

Plain Compose works too: `docker compose up -d --build` and `docker compose down -v --rmi all`.

## Reaching the range from another machine

By default NexaOps (8480) and the Academy (8490) listen on `127.0.0.1` only. To reach them from another
machine on a **trusted, isolated lab network**, pass one of this machine's IPv4 addresses to `up`:

```bash
./nexaops up 192.168.1.7     # NexaOps http://192.168.1.7:8480 · Academy http://192.168.1.7:8490
./nexaops status             # shows the address in use, read from the running containers
./nexaops up                 # back to 127.0.0.1
```

> ⚠️ On another address this intentionally vulnerable range is reachable by **every machine that can
> reach that address**. Use it only on a trusted, isolated network; `./nexaops up` without an address
> returns it to `127.0.0.1`.

* The address must be an IPv4 address on one of this machine's interfaces (`ip -4 -o addr show`).
  `0.0.0.0`, hostnames and addresses that are not on this machine are refused with a one-line reason,
  before anything is built or started.
* It applies to that run only. It reaches Compose as `BIND_ADDRESS` in the launcher's environment, after
  `.env` is read, and is never written to `.env` or any other file.
* Only the two published ports move. The lab workers stay on the internal lab network; the Academy's links
  to NexaOps (and the walkthrough commands) follow the address; `reset`, `stop`, `logs` and `status` find
  it from the running containers. `./nexaops test` always uses its own copy on loopback.

## Solve notification

When a lab is solved you hear about it at once, in the Academy always and inside NexaOps behind an
**On | Off** switch that starts On (the shared `templates/solve-notification.md` behaviour of every lab):

* **Academy:** a toast ("✓ Lab solved: …"), a banner on that lab's page, a "✓ Solved – " tab title while the
  tab is in the background, and a desktop notification once you allow it with **Desktop alerts** (browsers
  allow that only on `http://127.0.0.1`).
* **NexaOps (On by default):** the gateway adds the shared script to every NexaOps HTML page. When On, a solve
  shows the same toast and a "Congratulations, you solved the lab!" banner at the very top of every NexaOps page,
  in every tab. A solve while Off never pops up later.
* **The pill, first launch only, until you pick:** the "✓ Solve messages On | Off" pill (bottom left) shows only
  on NexaOps' first launch in a browser. That means every page of the tab that first opens NexaOps, including
  reloads and other pages in that tab, until you pick On or Off in it. Your pick sets the switch and the pill
  goes; it does not come back on that tab's other pages or reloads. Tabs opened after the first launch show no
  pill. After that, the switch is in the Academy. The script remembers the first launch in NexaOps'
  `localStorage` (`solve-notify:launched`) and marks the tab in its `sessionStorage`
  (`solve-notify:first-launch`, cleared when you pick). Where the browser blocks storage, the pill shows on
  every launch.
* **The switch:** flip it from the Academy (lab page, Progress page), or from the pill in NexaOps while it shows
  (first launch, until you pick). It is kept in
  the Academy's store: it survives `stop`, `up` and every reset, and `./nexaops down` returns it to On.

How a solve is *decided* does not change. The Academy runs its existing completion check (each lab worker's
status) every 3 s on a server-side timer, in exactly one process, as well as when a lab page polls. A solve
therefore reaches `/__solve/events` with no Academy page open. The stream reads the Academy's shared store, so
every worker process's streams hear it. It sends a switch change and solves in the order they happened, so a solve
made just after the switch went On is never filed as one made while Off. A page opened later replays each lab's latest solve of the last
10 minutes, unless the lab has been reset since. All tabs of a browser share one stream per origin through
`notify-worker.js`; the shared files are cached for an hour. `/__solve/` is served on both ports: the Academy serves it itself,
and the gateway proxies NexaOps' `/__solve/` to it. NexaOps' own code and headers are unchanged; it sends no
Content-Security-Policy, and the script and its stylesheet are same-origin files.

## Configuration (`.env`)

`./nexaops up` creates `.env` from `.env.example` the first time. Values you may want to change:

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDRESS` | `127.0.0.1` | address the two published ports bind to for plain `docker compose`. Keep it at `127.0.0.1`: the launcher always sets it (127.0.0.1, or the address passed to `./nexaops up`) and never writes it here |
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
     vulnerable mode, the same exploit is blocked in secure mode): 99 in the Debian worker image and 18 in the
     Alpine (BusyBox) image, each image running its own labs;
   * the launcher tests (18, on the host), the NexaOps application tests (48) and the Academy tests (38, with the
     shared templates of the labs checkout mounted read-only);
   * 5 browser tests in a real headless Chromium through the gateway: the NexaOps pill shows on every page of the
     first tab only, a later tab shows none, and a solve still shows the toast and banner there; a mouse click
     on Off or On in the pill sets the switch (`GET /__solve/settings`) and the pill goes, also after a reload
     and on the tab's other pages, and after On a solve still shows the toast and banner;
   * the end-to-end tests (65, plus a switch-survives-a-restart check) that sign in to NexaOps, exploit each Linux lab through the real routes,
     wait for the Academy to record completion, replay the payload in secure mode, and check isolation
     (an injected command cannot reach the internet, cloud metadata, outside DNS or the host).

   It ends with `TOTAL: <n> passed, <n> failed, <n> skipped`, names every skipped test, and exits 0 only when
   nothing failed and nothing was skipped (a crashed suite counts as a failure). On Linux it currently ends
   with `TOTAL: 670 passed, 0 failed, 0 skipped`.

### Platform tests: the Windows agent tests

Tests marked with a platform marker are **selected out, not skipped**, on other hosts.
`services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami` (lab 13) is marked `windows`: it sends
`127.0.0.1 & whoami` through the Windows probe and checks that `cmd.exe` ran `whoami` and solved the lab.
`services/agent/tests/test_api_soap_windows.py::test_site_token_expands_in_service_name` (lab 29) is marked
`windows` too: it sends a service name that makes `cmd.exe` expand `%NEXAOPS_SITE_TOKEN%`.
Those need a Windows container, a real `cmd.exe` on a Windows kernel, which a Linux Docker host cannot run.
On Linux the agent tests' `conftest.py` deselects them at collection time. `./nexaops test` then does not count
them and prints one line naming each, with the reason and how to run it:

```text
Not run on this platform: services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami [...]: needs a Windows container ...
Not run on this platform: services/agent/tests/test_api_soap_windows.py::test_site_token_expands_in_service_name [...]: needs a Windows container ...
```

Any other skip, deselection, failure or crashed suite still makes the run not green and exits non-zero.

To run them, use a **Windows Server 2022** host (or Windows 10/11 Pro with Docker Desktop) with Docker
switched to **Windows containers** and Hyper-V isolation available. From the `app` folder, in PowerShell:

```powershell
# On Windows Server 2022 with Docker in Windows-containers mode, from the app folder:
docker build -f services/agent/Dockerfile.windows -t nexaops-osci-lab/agent-windows:1.0 .
docker run --rm --isolation=hyperv nexaops-osci-lab/agent-windows:1.0 `
  python -m pytest -q -rs -p no:cacheprovider C:\nexaops\tests\test_lab_windows.py C:\nexaops\tests\test_api_soap_windows.py
```

Expected: `4 passed` (for each lab, the module contract and the `cmd.exe` test). The image is built from
`services/agent/Dockerfile.windows` and contains the agent, its tests and pytest. The tests run as the
non-administrator `ContainerUser` inside a Hyper-V isolated container. This has not been run on a Windows host
in this build: the development host is Linux.

## Windows labs (optional)

Labs 13 and 29 need a Windows host with Docker in **Windows containers** mode. Windows containers cannot run on a
Linux Docker host, and the range never simulates cmd.exe with a Linux shell. The steps are in
[windows-command-injection.md](windows-command-injection.md#running-the-windows-lab). Without it, the labs are
shown as *Unavailable* and its walkthrough and code comparison remain readable.

## Removing everything

```bash
./nexaops down
```

This stops and deletes all containers, both networks, both volumes (NexaOps data and Academy progress) and
the images built for the range. Nothing is installed outside Docker.
