"""Simulated NexaOps server fleet.

One container answers for every reachable inventory host (via network aliases
such as ``app-01.nexaops.internal``). It replies to ping through the kernel and
accepts TCP connections on common service ports with plausible banners, so
diagnostics, DNS lookups, availability checks and port audits return real
results inside the isolated lab network.

    python -m nexaops_agent.fleet
"""
from __future__ import annotations

import asyncio
import logging
import os

logging.basicConfig(level=logging.INFO, format="%(asctime)s fleet: %(message)s")
log = logging.getLogger("fleet")

HTTP_BODY = b"<html><head><title>NexaOps</title></head><body>OK</body></html>"

BANNERS: dict[int, bytes | None] = {
    22: b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
    25: b"220 mail-01.nexaops.internal ESMTP Postfix (Debian/GNU)\r\n",
    80: (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\nContent-Length: "
         + str(len(HTTP_BODY)).encode() + b"\r\nConnection: close\r\n\r\n" + HTTP_BODY),
    389: None,
    443: None,
    445: None,
    3389: None,
    5432: None,
    5672: b"AMQP\x00\x00\x09\x01",
    6379: b"-NOAUTH Authentication required.\r\n",
    8080: (b"HTTP/1.1 302 Found\r\nServer: Jetty(10.0.20)\r\nLocation: /login\r\n"
           b"Content-Length: 0\r\nConnection: close\r\n\r\n"),
    9100: (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n"
           b"# HELP node_load1 1m load average.\n# TYPE node_load1 gauge\nnode_load1 0.42\n"),
}


def _handler(port: int):
    banner = BANNERS.get(port)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            if banner:
                writer.write(banner)
                await writer.drain()
            try:
                await asyncio.wait_for(reader.read(1024), timeout=2)
            except asyncio.TimeoutError:
                pass
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    return handle


async def main() -> None:
    ports = [int(p) for p in os.environ.get("FLEET_PORTS", ",".join(map(str, BANNERS))).split(",") if p]
    servers = []
    for port in ports:
        try:
            servers.append(await asyncio.start_server(_handler(port), "0.0.0.0", port))
            log.info("listening on tcp/%d", port)
        except OSError as exc:
            log.warning("cannot listen on tcp/%d: %s", port, exc)
    if not servers:
        raise SystemExit("no ports could be opened")
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
