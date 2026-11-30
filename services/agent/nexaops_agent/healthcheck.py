"""Container health check: the agent API when LAB_MODULE is set, otherwise the fleet's SSH port."""
import os
import socket
import sys
import urllib.request


def main() -> int:
    try:
        if os.environ.get("LAB_MODULE"):
            urllib.request.urlopen("http://127.0.0.1:8700/healthz", timeout=2)
        else:
            socket.create_connection(("127.0.0.1", 22), timeout=2).close()
    except OSError:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
