"""A minimal headless-Chromium driver over the DevTools protocol, for the browser tests.

Each Browser is a fresh profile (its own localStorage, cookies and caches), like a learner's new browser. Each
Tab is a separate top-level tab, so it has its own sessionStorage. Only what the tests need is here.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time

import websocket

CHROMIUM = os.environ.get("CHROMIUM", "/usr/bin/chromium")


class Browser:
    def __init__(self, timeout: float = 30):
        self.profile = tempfile.mkdtemp(prefix="nexaops-browser-")
        self.proc = subprocess.Popen(
            [CHROMIUM, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
             "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--mute-audio",
             "--remote-debugging-port=0", f"--user-data-dir={self.profile}", "--window-size=1280,800", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        url, deadline = None, time.time() + timeout
        while time.time() < deadline and url is None:
            line = self.proc.stderr.readline()
            if not line and self.proc.poll() is not None:
                raise RuntimeError("chromium exited before DevTools was ready")
            if "DevTools listening on " in line:
                url = line.split("DevTools listening on ", 1)[1].strip()
        if not url:
            raise RuntimeError("chromium DevTools endpoint not found")
        self.ws = websocket.create_connection(url, timeout=timeout)
        self.next_id = 0
        self.events: list[dict] = []

    # -- protocol -----------------------------------------------------------------------------------
    def call(self, method: str, params: dict | None = None, session: str | None = None, timeout: float = 30):
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        self.ws.send(json.dumps(message))
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.ws.settimeout(max(0.1, deadline - time.time()))
            reply = json.loads(self.ws.recv())
            if reply.get("id") == self.next_id:
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply.get("result", {})
            if "method" in reply:
                self.events.append(reply)
        raise TimeoutError(method)

    def wait_event(self, method: str, session: str, since: int, timeout: float = 30) -> dict:
        deadline = time.time() + timeout
        while True:
            for event in self.events[since:]:
                if event.get("method") == method and event.get("sessionId") == session:
                    return event
            if time.time() > deadline:
                raise TimeoutError(f"{method} not received")
            self.ws.settimeout(max(0.1, deadline - time.time()))
            try:
                message = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                continue
            if "method" in message:
                self.events.append(message)

    def shared_workers(self) -> list[str]:
        """The ids of the browser's running shared workers (notify.js keeps one per origin)."""
        return sorted(t["targetId"] for t in self.call("Target.getTargets")["targetInfos"]
                      if t.get("type") == "shared_worker")

    def new_tab(self) -> "Tab":
        target = self.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        session = self.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.call("Page.enable", session=session)
        return Tab(self, session)

    def close(self):
        try:
            self.ws.close()
        finally:
            self.proc.kill()
            self.proc.wait(10)
            shutil.rmtree(self.profile, ignore_errors=True)


class Tab:
    def __init__(self, browser: Browser, session: str):
        self.browser, self.session = browser, session

    def _load(self, method: str, params: dict | None = None):
        since = len(self.browser.events)
        self.browser.call(method, params, session=self.session)
        self.browser.wait_event("Page.loadEventFired", self.session, since)

    def add_init_script(self, source: str):
        """Run `source` in every page this tab loads from now on, before the page's own scripts."""
        self.browser.call("Page.addScriptToEvaluateOnNewDocument", {"source": source}, session=self.session)

    def goto(self, url: str):
        self._load("Page.navigate", {"url": url})

    def reload(self):
        self._load("Page.reload")

    def eval(self, expression: str):
        result = self.browser.call("Runtime.evaluate", {"expression": expression, "returnByValue": True,
                                                        "awaitPromise": True}, session=self.session)
        if "exceptionDetails" in result:
            raise RuntimeError(result["exceptionDetails"].get("text", "evaluation failed"))
        return result["result"].get("value")

    def submit(self, expression: str):
        """Run an expression that submits a form, and wait for the next page."""
        since = len(self.browser.events)
        self.eval(expression)
        self.browser.wait_event("Page.loadEventFired", self.session, since)

    def click(self, expression: str):
        """Click the element an expression returns with the mouse, at its centre, as a learner does.

        The click lands on whatever is drawn at that point, so a covered or hidden element is not clicked.
        """
        point = self.eval(f"(() => {{ const e = {expression}; if (!e) return null; const r = e.getBoundingClientRect();"
                          f" return r.width && r.height ? {{x: r.left + r.width / 2, y: r.top + r.height / 2}} : null;"
                          f" }})()")
        if not point:
            raise AssertionError(f"nothing visible to click: {expression}")
        for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
            params = {"type": kind, "x": point["x"], "y": point["y"]}
            if kind != "mouseMoved":
                params.update(button="left", clickCount=1)
            self.browser.call("Input.dispatchMouseEvent", params, session=self.session)

    def wait_for(self, expression: str, timeout: float = 15, interval: float = 0.25):
        deadline = time.time() + timeout
        value = None
        while time.time() < deadline:
            value = self.eval(expression)
            if value:
                return value
            time.sleep(interval)
        raise AssertionError(f"timed out waiting for: {expression} (last value {value!r})")
