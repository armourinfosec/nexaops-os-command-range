"""Solve notification (templates/solve-notification.md): the /__solve/ contract and the solve watcher.

* The feed lives in the academy's own SQLite store, so the in-app switch survives `stop`, `up` and every reset,
  `down` (which removes the volume) returns it to On, and both gunicorn workers see the same solves.
* A solve event is recorded by the same check that records completion today (`views._record_if_solved`, fed
  by the agent's status). That check also runs on a server-side timer every 3 s for every deployed lab, so a
  solve reaches /__solve/events with no academy page open. Completion itself is decided by the agents, unchanged.
* `generation` counts the solves of a lab across resets: an agent reset gives the lab a new `last_reset_at`, and
  a solve after it is a new event with a higher generation.
* Replay on connect sends each lab's latest solve of the last 10 minutes, and only while the lab has not been
  reset since (the check records every lab's current `last_reset_at`; the academy's own reset records it at
  once). `solved_at` is stored once, so every replay of a solve carries the same value.
"""
from __future__ import annotations

import fcntl
import json
from contextlib import closing
import os
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask import Blueprint, Response, current_app, jsonify, request

HERE = Path(__file__).resolve().parent / "solve"
REPLAY_SECONDS = 600       # a page opened up to 10 minutes after a solve still hears about it
KEEPALIVE_SECONDS = 15     # a comment line this often keeps proxies from closing the stream
POLL_SECONDS = 1.0         # how often an open stream looks for new solves and setting changes
WATCH_SECONDS = 3.0        # how often the server-side check reads every deployed agent's status
STATIC = {"notify.js": "text/javascript; charset=utf-8", "notify-worker.js": "text/javascript; charset=utf-8",
          "notify.css": "text/css; charset=utf-8"}
STATIC_CACHE = "max-age=3600"   # one fetch an hour, not a revalidation per page load

SCHEMA = """
CREATE TABLE IF NOT EXISTS solve_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS solve_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    lab_id       TEXT NOT NULL,
    title        TEXT NOT NULL,
    generation   INTEGER NOT NULL,
    reset_marker TEXT NOT NULL,
    solved_at    TEXT NOT NULL,
    created      REAL NOT NULL,
    UNIQUE (lab_id, reset_marker)
);
CREATE TABLE IF NOT EXISTS solve_labs (       -- each lab's current reset marker, as its agent last reported it
    lab_id       TEXT PRIMARY KEY,
    reset_marker TEXT NOT NULL,
    updated      REAL NOT NULL
);
"""


def _utc(value: str | None) -> str:
    """ISO-8601 UTC with a Z, from an agent timestamp (or now)."""
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else datetime.now(timezone.utc)
    except ValueError:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SolveFeed:
    """The range-wide in-app switch and the recorded solves."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO solve_settings (key, value) VALUES ('in_app', 'true')")
            db.execute("INSERT OR IGNORE INTO solve_settings (key, value) VALUES ('version', '0')")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        return db

    # -- the switch ------------------------------------------------------------------------------
    @staticmethod
    def _settings_in(db: sqlite3.Connection) -> tuple[bool, int, float]:
        """The switch, its version and when it last changed (0 if never, or before that was kept)."""
        rows = {r["key"]: r["value"] for r in db.execute("SELECT key, value FROM solve_settings")}
        return rows.get("in_app", "true") == "true", int(rows.get("version", "0")), float(rows.get("changed_at", "0"))

    def settings(self) -> tuple[bool, int]:
        with closing(self._connect()) as db:
            in_app, version, _ = self._settings_in(db)
        return in_app, version

    def set_in_app(self, value: bool) -> None:
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE solve_settings SET value = ? WHERE key = 'in_app'", ("true" if value else "false",))
            db.execute("UPDATE solve_settings SET value = CAST(value AS INTEGER) + 1 WHERE key = 'version'")
            db.execute("INSERT INTO solve_settings (key, value) VALUES ('changed_at', ?) "
                       "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (repr(time.time()),))
            db.execute("COMMIT")
        finally:
            db.close()

    # -- solves ----------------------------------------------------------------------------------
    def observe(self, lab_id: str, reset_marker: str) -> None:
        """Remember the lab's current reset marker (written only when it changes)."""
        with closing(self._connect()) as db:
            db.execute(
                "INSERT INTO solve_labs (lab_id, reset_marker, updated) VALUES (?, ?, ?) "
                "ON CONFLICT(lab_id) DO UPDATE SET reset_marker = excluded.reset_marker, updated = excluded.updated "
                "WHERE solve_labs.reset_marker <> excluded.reset_marker", (lab_id, reset_marker, time.time()))

    def record(self, lab_id: str, title: str, reset_marker: str, solved_at: str | None) -> dict | None:
        """Record a solve once per lab and reset; returns the new event, or None if already recorded."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM solve_events WHERE lab_id = ? AND reset_marker = ?",
                          (lab_id, reset_marker)).fetchone():
                db.execute("COMMIT")
                return None
            generation = db.execute("SELECT COALESCE(MAX(generation), 0) + 1 FROM solve_events WHERE lab_id = ?",
                                    (lab_id,)).fetchone()[0]
            cur = db.execute(
                "INSERT INTO solve_events (lab_id, title, generation, reset_marker, solved_at, created) "
                "VALUES (?, ?, ?, ?, ?, ?)", (lab_id, title, generation, reset_marker, _utc(solved_at), time.time()))
            db.execute(
                "INSERT INTO solve_labs (lab_id, reset_marker, updated) VALUES (?, ?, ?) "
                "ON CONFLICT(lab_id) DO UPDATE SET reset_marker = excluded.reset_marker, updated = excluded.updated",
                (lab_id, reset_marker, time.time()))
            db.execute("COMMIT")
            return self.event(cur.lastrowid)
        finally:
            db.close()

    def event(self, event_id: int) -> dict | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM solve_events WHERE id = ?", (event_id,)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def _recent_in(db: sqlite3.Connection, seconds: float) -> tuple[list[dict], int]:
        last = db.execute("SELECT COALESCE(MAX(id), 0) FROM solve_events").fetchone()[0]
        rows = db.execute(
            "SELECT e.* FROM solve_events e "
            "WHERE e.id <= ? AND e.created >= ? "
            "  AND e.id = (SELECT MAX(x.id) FROM solve_events x WHERE x.lab_id = e.lab_id AND x.id <= ?) "
            "  AND NOT EXISTS (SELECT 1 FROM solve_labs l WHERE l.lab_id = e.lab_id "
            "                  AND l.reset_marker <> e.reset_marker) "
            "ORDER BY e.id", (last, time.time() - seconds, last)).fetchall()
        return [dict(r) for r in rows], last

    def recent(self, seconds: float = REPLAY_SECONDS) -> tuple[list[dict], int]:
        """What a new stream replays: each lab's latest solve of the last `seconds`, oldest first, if the lab has
        not been reset since (its current generation); and the newest event id, to continue from."""
        with closing(self._connect()) as db:
            return self._recent_in(db, seconds)

    def after(self, event_id: int) -> list[dict]:
        with closing(self._connect()) as db:
            return [dict(r) for r in db.execute("SELECT * FROM solve_events WHERE id > ? ORDER BY id", (event_id,))]

    # -- what a stream sends ----------------------------------------------------------------------
    # A page judges each solve by the switch as the stream last told it ("dealt with while Off" is never shown
    # later), so a stream must never tell a page about a solve before a switch change that came first. Each read
    # below is one snapshot of the store, and a poll's changes go out in the order they happened.
    def opening(self, seconds: float = REPLAY_SECONDS) -> tuple[bool, int, list[dict], int]:
        """What a new stream starts with, from one snapshot: the switch, its version, the replay and the newest
        event id."""
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            try:
                in_app, version, _ = self._settings_in(db)
                recent, last = self._recent_in(db, seconds)
            finally:
                db.execute("COMMIT")
        return in_app, version, recent, last

    def changes(self, after_id: int, version: int) -> tuple[list[tuple[str, object]], int, int]:
        """What happened since a stream's last poll, from one snapshot and in the order it happened: each new solve
        ("solved", event) and the switch's latest change ("settings", in_app). Returns them, the newest event id
        and the switch version."""
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            try:
                events = [dict(r) for r in
                          db.execute("SELECT * FROM solve_events WHERE id > ? ORDER BY id", (after_id,))]
                in_app, now_version, changed_at = self._settings_in(db)
            finally:
                db.execute("COMMIT")
        timed: list[tuple[float, int, str, object]] = [(e["created"], 1, "solved", e) for e in events]
        if now_version != version:
            timed.append((changed_at, 0, "settings", in_app))
        timed.sort(key=lambda item: (item[0], item[1]))
        last = events[-1]["id"] if events else after_id
        return [(kind, value) for _, _, kind, value in timed], last, now_version


# ---------------------------------------------------------------------------------------------- routes
bp = Blueprint("solve", __name__)


def _feed() -> SolveFeed:
    return current_app.extensions["solve_feed"]


def _host_only(host_header: str) -> str:
    """'192.168.1.7:8480' -> '192.168.1.7', '[::1]:8480' -> '[::1]'."""
    if host_header.startswith("["):
        return host_header[: host_header.index("]") + 1]
    return host_header.rsplit(":", 1)[0] if ":" in host_header else host_header


def public_event(event: dict, host_header: str) -> dict:
    """A solve as the contract sends it: the academy link on the address this request came in on."""
    settings = current_app.extensions["settings"]
    academy_port = urlsplit(settings.public_academy_url).port or 8490
    host = _host_only(host_header or "127.0.0.1")
    return {"lab": event["lab_id"], "title": event["title"], "generation": event["generation"],
            "solved_at": event["solved_at"], "academy_url": f"http://{host}:{academy_port}/labs/{event['lab_id']}"}


def _sse(name: str, data: dict) -> str:
    return f"event: {name}\ndata: {json.dumps(data)}\n\n"


@bp.get("/__solve/notify.js")
@bp.get("/__solve/notify-worker.js")
@bp.get("/__solve/notify.css")
def shared_file():
    name = request.path.rsplit("/", 1)[1]
    response = Response((HERE / name).read_bytes(), mimetype=STATIC[name].split(";")[0])
    response.headers["Content-Type"] = STATIC[name]
    response.headers["Cache-Control"] = STATIC_CACHE
    return response


@bp.get("/__solve/settings")
def get_settings():
    in_app, _ = _feed().settings()
    return jsonify({"in_app": in_app})


@bp.post("/__solve/settings")
def post_settings():
    if (request.mimetype or "").lower() != "application/json":
        return Response("send application/json\n", status=415, mimetype="text/plain")
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("in_app"), bool):
        return Response('{"in_app": true|false}\n', status=400, mimetype="text/plain")
    _feed().set_in_app(body["in_app"])
    return Response(status=204)


@bp.get("/__solve/events")
def events():
    feed = _feed()
    host = request.headers.get("Host", "")
    app = current_app._get_current_object()
    keepalive = app.config.get("SOLVE_KEEPALIVE_SECONDS", KEEPALIVE_SECONDS)
    poll = app.config.get("SOLVE_POLL_SECONDS", POLL_SECONDS)

    def stream():
        with app.app_context():
            in_app, version, recent, last_id = feed.opening()
            yield _sse("settings", {"in_app": in_app})
            for event in recent:
                yield _sse("solved", public_event(event, host))
            quiet_since = time.monotonic()
            while True:
                time.sleep(poll)
                changes, last_id, version = feed.changes(last_id, version)
                for kind, value in changes:   # in the order they happened
                    if kind == "solved":
                        yield _sse("solved", public_event(value, host))
                    else:
                        yield _sse("settings", {"in_app": value})
                sent = bool(changes)
                if sent:
                    quiet_since = time.monotonic()
                elif time.monotonic() - quiet_since >= keepalive:
                    yield ": keepalive\n\n"
                    quiet_since = time.monotonic()

    response = Response(stream(), mimetype="text/event-stream")
    response.headers["Content-Type"] = "text/event-stream; charset=utf-8"
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    return response


@bp.route("/__solve/", defaults={"rest": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
@bp.route("/__solve/<path:rest>", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def not_found(rest: str):
    return Response("not found\n", status=404, mimetype="text/plain")


# ---------------------------------------------------------------------------------------------- watcher
def check_once(app) -> int:
    """Run the academy's existing completion check (agent status -> progress + solve event) for every deployed
    lab, the same check a lab page triggers. Returns how many labs were checked."""
    from . import views  # the check lives with the routes that already use it

    with app.app_context():
        catalog = app.extensions["catalog"]
        factory = app.extensions["agent_factory"]
        labs = [lab for lab in catalog.labs if factory(lab.agent).deployed]

    def check(lab):
        with app.app_context():
            views._record_if_solved(lab, views._agent_status(lab))

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(check, labs))
    return len(labs)


def start_watcher(app, interval: float = WATCH_SECONDS) -> threading.Thread:
    """Run check_once every `interval` seconds in one academy process (a file lock elects it among the
    gunicorn workers; another worker takes over if that one stops)."""
    lock_path = Path(os.environ.get("SOLVE_WATCHER_LOCK", "/tmp/academy-solve-watcher.lock"))

    def loop():
        handle = None
        while True:
            if handle is None:
                candidate = open(lock_path, "a")
                try:
                    fcntl.flock(candidate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    handle = candidate
                except OSError:
                    candidate.close()
            if handle is not None:
                try:
                    check_once(app)
                except Exception:  # never let a transient agent or database error stop the watcher
                    app.logger.exception("solve watcher check failed")
            time.sleep(interval)

    thread = threading.Thread(target=loop, name="solve-watcher", daemon=True)
    thread.start()
    return thread
