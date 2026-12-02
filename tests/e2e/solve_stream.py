"""A small reader for /__solve/events used by the solve-notification end-to-end tests."""
from __future__ import annotations

import json
import queue
import threading

import requests


class SolveStream:
    """Reads a /__solve/events stream in a background thread into a queue of (event, data) pairs."""

    def __init__(self, url: str, host_header: str | None = None):
        headers = {"Accept": "text/event-stream"}
        if host_header:
            headers["Host"] = host_header
        self.response = requests.get(url, headers=headers, stream=True, timeout=(10, 30))
        self.events: queue.Queue = queue.Queue()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        name, data = None, []
        try:
            for raw in self.response.iter_lines(decode_unicode=True):
                line = raw or ""
                if line.startswith(":"):
                    self.events.put(("comment", line))
                elif line.startswith("event:"):
                    name = line.split(":", 1)[1].strip()
                elif line.startswith("data:"):
                    data.append(line.split(":", 1)[1].strip())
                elif line == "" and name:
                    self.events.put((name, json.loads("\n".join(data)) if data else None))
                    name, data = None, []
        except Exception:  # the test closed the stream
            pass

    def next(self, timeout: float):
        return self.events.get(timeout=timeout)

    def close(self):
        self.response.close()
