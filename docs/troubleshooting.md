# Troubleshooting

## Starting the range

### "port is already allocated" / address already in use

Another program (often another lab range) uses 8480 or 8490. Pick other ports in `.env`:

```bash
APP_PORT=8580
DASHBOARD_PORT=8590
```

then `./nexaops up`. Check what is listening with `ss -ltnp | grep -E ':(8480|8490)'`.

### "all predefined address pools have been fully subnetted"

Docker's automatic subnet allocator gives up when a VPN installs routes that cover all of IPv4 (for
example `0.0.0.0/1` and `128.0.0.0/1`). The range pins its subnets to avoid the allocator. If they clash
with networks you already have, choose free ones:

```bash
LABNET_SUBNET=172.30.50.0/24
EDGE_SUBNET=172.30.51.0/24
```

`docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}}{{end}}'`
lists the subnets in use.

### Image build hangs at `apt-get update` or `pip install`

On hosts with a VPN, containers on the default bridge often cannot complete TLS handshakes or large
downloads (MTU problems). The range builds with the host network for that reason (`BUILD_NETWORK`
defaults to `host`). If your environment forbids host networking for builds, set `BUILD_NETWORK=default`
in `.env` and fix the MTU instead, for example with `"mtu": 1380` in `/etc/docker/daemon.json`.

### "invalid network option gateway_mode_ipv4" or workers can reach the host

`com.docker.network.bridge.gateway_mode_ipv4=isolated` needs **Docker Engine 28.0 or newer**. Older
engines either reject the option or ignore it, and a plain internal network still lets containers reach
host services through the bridge gateway (see [security-model.md](security-model.md)). Upgrade Docker
rather than removing the option. After `./nexaops up`, the Academy's **Environment** page must show
*Internet: blocked* and *Host / default route: blocked* for every worker.

### A service stays unhealthy

```bash
./nexaops status
./nexaops logs web          # or academy, scheduler, agent-diag, …
```

* `web` initialises its database on first start. A corrupted volume after an interrupted first start can
  be cleared with `./nexaops down` (removes data) and `./nexaops up`.
* Workers need the `fleet` container. If `fleet` keeps restarting, check that unprivileged processes may
  bind low ports in containers (Docker sets `net.ipv4.ip_unprivileged_port_start=0` by default).

## Using the labs

### The Academy says "Agent offline"

The lab's worker container is not running or not healthy. `./nexaops logs agent-<name>`. Workers restart
automatically. `docker compose up -d agent-<name>` starts one by hand. A restarted worker is a freshly
reset lab.

### I exploited the lab but it is not marked solved

* Is the worker in **Vulnerable** mode? Evidence is not recorded in secure mode. Switch back on the lab page.
* Did you meet the **exact** condition? Several labs require more than "a command ran":
  * Lab 3: the delay must total ≥ 4 s **and** the check response itself must take ≥ 4 s. A
    backgrounded `sleep` does not count.
  * Lab 4: the file must be **downloaded through NexaOps** (`/reports/files/<name>`) and contain `id` output.
  * Lab 8 and Lab 9: execution must happen in a **scheduler** run (use *Run digest now* / *Run now*, then
    wait for the run to finish), not an interactive request. Lab 9 also needs the run to finish
    **Succeeded**.
  * Labs 10 and 11: the command needs its argument (`uname -a`, `id -u`), because a bare `uname`/`id`
    does not prove the whitespace bypass.
* Did you use the designated command by name? Validation watches `whoami`, `id`, `hostname`, `uname` and
  `sleep` through audit wrappers. `/usr/lib/lab-audit/bin/whoami` (calling the real binary directly)
  bypasses the wrapper and is not counted.
* The Academy checks every deployed lab's worker every 3 seconds on its own, with or without a lab page
  open, and records completion when the worker reports it. Check that the lab is in **Vulnerable** mode.

### My payload hangs, then fails

Every command is killed after a timeout (10 s for most operations, 30 s at most). Remember what is appended after your input: with
Lab 3, `127.0.0.1; sleep 5` becomes `sleep 5 443`, which GNU `sleep` treats as 448 seconds. End your
command with `#` to comment out the rest.

### I cannot type a newline / an `&` / a strange file name

Use an intercepting proxy (Burp Suite, OWASP ZAP), `curl`, or the browser's DevTools to edit the request.
Newline = `%0a`, `&` = `%26` in URL-encoded bodies. For multipart file names, edit the `filename="…"`
part of `Content-Disposition`. Each walkthrough shows the exact request.

### Reset did not clear my uploads / rules / jobs

The Academy reset calls the worker reset **and** restores the NexaOps datasets listed in the lab's
manifest (`reset.web_datasets`). If NexaOps was unreachable, the Academy shows *Reset incomplete* with the
reason. Retry, or run `./nexaops reset` to restore every lab and dataset at once.

### Progress looks wrong

Progress lives in the Academy's own database. **Progress → Clear** removes one lab's record. **Clear all
progress** removes everything. Lab environments are not affected.

## Windows lab

*"Unavailable on this host — this lab requires Windows containers."* is expected on Linux. Lab 13 needs a Windows
Docker host. See [windows-command-injection.md](windows-command-injection.md#running-the-windows-lab).
If you deployed the probe but the lab stays unavailable, check that `AGENT_WIN_URL` is set in `.env`, that
you re-ran `./nexaops up`, and that `web` and `academy` can reach that URL.

## Cleaning up

```bash
./nexaops down
```

removes containers, networks, volumes and the range's images. If `down` was interrupted:
`docker compose down -v --remove-orphans --rmi local`, then
`docker network ls | grep nexaops` to check nothing is left.
