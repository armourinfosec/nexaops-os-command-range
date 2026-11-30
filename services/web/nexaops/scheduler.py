"""NexaOps job runner: executes queued and due scheduled jobs.

Run with ``python -m nexaops.scheduler``.
"""
from __future__ import annotations

import json
import logging
import signal
import sys
import time

from .agents import AgentClient, AgentError
from .db import get_db, query, utc_in, utcnow

log = logging.getLogger("nexaops.scheduler")
TICK_SECONDS = 3


def _ms_since(start: float) -> int:
    return int((time.monotonic() - start) * 1000)


def enqueue_due_jobs() -> int:
    now = utcnow()
    due = query("SELECT * FROM scheduled_jobs WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?", (now,))
    db = get_db()
    created = 0
    for job in due:
        db.execute("BEGIN IMMEDIATE")
        try:
            busy = db.execute("SELECT 1 FROM job_runs WHERE job_id = ? AND status IN ('queued','running')",
                              (job["id"],)).fetchone()
            if not busy:
                db.execute("INSERT INTO job_runs (job_id, queued_at, status, triggered_by) VALUES (?,?,?,?)",
                           (job["id"], now, "queued", "schedule"))
                created += 1
            db.execute("UPDATE scheduled_jobs SET next_run_at = ? WHERE id = ?",
                       (utc_in(job["interval_minutes"]), job["id"]))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
    return created


def claim_next_run():
    db = get_db()
    row = db.execute("SELECT id FROM job_runs WHERE status = 'queued' ORDER BY id LIMIT 1").fetchone()
    if row is None:
        return None
    cur = db.execute("UPDATE job_runs SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued'",
                     (utcnow(), row["id"]))
    if cur.rowcount != 1:
        return None
    return query("SELECT r.*, j.name AS job_name, j.job_type FROM job_runs r JOIN scheduled_jobs j ON j.id = r.job_id"
                 " WHERE r.id = ?", (row["id"],), one=True)


def _finish(run, status: str, summary: str, duration_ms: int) -> None:
    db = get_db()
    now = utcnow()
    db.execute("UPDATE job_runs SET status = ?, finished_at = ?, duration_ms = ?, summary = ? WHERE id = ?",
               (status, now, duration_ms, summary[:1000], run["id"]))
    db.execute("UPDATE scheduled_jobs SET last_run_at = ?, last_status = ? WHERE id = ?", (now, status, run["job_id"]))


# ---------------------------------------------------------------- job types

def _run_port_audit(job, run, client: AgentClient, user: str):
    targets = [t.strip() for t in (job["targets"] or "").splitlines() if t.strip()]
    ports = []
    for p in (job["ports"] or "").split(","):
        p = p.strip()
        if p.isdigit():
            ports.append(int(p))
    if not targets or not ports:
        return "failed", "No targets or ports configured", None
    res = client.call("jobs", "audit.run", {"job_id": job["id"], "run_id": run["id"], "targets": targets, "ports": ports},
                      user=user, trigger="scheduler", timeout=150)
    status = res.get("status") if res.get("status") in ("succeeded", "failed") else "failed"
    summary = res.get("summary") or f"{res.get('reachable', 0)} of {res.get('probes', 0)} endpoints reachable"
    return status, summary, res.get("duration_ms")


def _run_log_digest(job, run, client: AgentClient, user: str):
    db = get_db()
    rules = query("SELECT id, name, source, pattern FROM log_digest_rules WHERE enabled = 1 ORDER BY id")
    cur = db.execute("INSERT INTO digest_runs (job_run_id, started_at, status, triggered_by, results_json)"
                     " VALUES (?,?,?,?,?)", (run["id"], utcnow(), "running", run["triggered_by"], "[]"))
    digest_id = cur.lastrowid
    if not rules:
        db.execute("UPDATE digest_runs SET status = 'succeeded', finished_at = ? WHERE id = ?", (utcnow(), digest_id))
        return "succeeded", "No enabled digest rules", 0
    payload = {"digest_id": digest_id,
               "rules": [{"id": r["id"], "name": r["name"], "source": r["source"], "pattern": r["pattern"]} for r in rules]}
    try:
        res = client.call("logproc", "digest.run", payload, user=user, trigger="scheduler", timeout=150)
    except AgentError:
        db.execute("UPDATE digest_runs SET status = 'failed', finished_at = ? WHERE id = ?", (utcnow(), digest_id))
        raise
    results = res.get("results") or []
    errors = sum(1 for r in results if r.get("status") != "ok")
    matches = sum(int(r.get("matches") or 0) for r in results if isinstance(r.get("matches"), int))
    status = "failed" if results and errors == len(results) else "succeeded"
    db.execute("UPDATE digest_runs SET status = ?, finished_at = ?, results_json = ? WHERE id = ?",
               (status, utcnow(), json.dumps(results), digest_id))
    summary = f"{len(results)} rules evaluated, {matches} matching lines"
    if errors:
        summary += f" ({errors} rule{'s' if errors != 1 else ''} could not be evaluated)"
    return status, summary, res.get("duration_ms")


def _run_backup(job, run, client: AgentClient, user: str):
    from .views.backups import run_backup_set

    backup_set = query("SELECT * FROM backup_sets WHERE id = ?", (job["backup_set_id"],), one=True) \
        if job["backup_set_id"] else None
    if backup_set is None:
        return "failed", "Backup set not found", None

    def _call(agent, op, params):
        return client.call(agent, op, params, user=user, trigger="scheduler", timeout=150)

    result = run_backup_set(backup_set, run["triggered_by"] if run["triggered_by"] != "schedule" else "scheduler", _call)
    if result["status"] == "succeeded":
        return "succeeded", f"Archive {result['archive_name']} created ({result['file_count'] or 0} files)", None
    return "failed", (result["message"] or "Backup failed")[:300], None


def _run_availability_poll(job, run, client: AgentClient, user: str):
    db = get_db()
    hosts = query("SELECT * FROM hosts ORDER BY id")
    reachable = 0
    for host in hosts:
        res = client.call("monitor", "availability.check", {"address": host["fqdn"], "port": host["management_port"]},
                          user=user, trigger="scheduler", timeout=30)
        ok = bool(res.get("reachable"))
        latency = res.get("latency_ms") if ok else None
        now = utcnow()
        reachable += 1 if ok else 0
        db.execute("INSERT INTO host_checks (host_id, checked_at, status, latency_ms, source) VALUES (?,?,?,?,?)",
                   (host["id"], now, "up" if ok else ("maintenance" if host["status"] == "maintenance" else "down"),
                    latency, "poller"))
        if host["status"] == "maintenance":
            db.execute("UPDATE hosts SET last_check_at = ? WHERE id = ?", (now, host["id"]))
        else:
            new_status = "up" if ok else "down"
            if ok and host["status"] == "degraded":
                new_status = "degraded"
            db.execute("UPDATE hosts SET status = ?, latency_ms = ?, last_check_at = ? WHERE id = ?",
                       (new_status, latency, now, host["id"]))
    return "succeeded", f"{reachable} of {len(hosts)} hosts reachable", None


RUNNERS = {"port_audit": _run_port_audit, "log_digest": _run_log_digest, "backup": _run_backup,
           "availability_poll": _run_availability_poll}


def execute_run(run, client: AgentClient) -> str:
    job = query("SELECT * FROM scheduled_jobs WHERE id = ?", (run["job_id"],), one=True)
    started = time.monotonic()
    user = run["triggered_by"] if run["triggered_by"] not in ("schedule", "") else "scheduler"
    try:
        runner = RUNNERS.get(job["job_type"]) if job else None
        if runner is None:
            status, summary, agent_ms = "failed", "Unknown job type", None
        else:
            status, summary, agent_ms = runner(job, run, client, user)
    except AgentError as exc:
        status, summary, agent_ms = "failed", exc.message, None
    except Exception as exc:  # never let one job stop the runner
        log.exception("job run %s failed", run["id"])
        status, summary, agent_ms = "failed", f"Internal error: {type(exc).__name__}", None
    duration = agent_ms if isinstance(agent_ms, int) and agent_ms > 0 else _ms_since(started)
    _finish(run, status, summary, duration)
    log.info("run #%s (%s) %s in %d ms: %s", run["id"], run["job_name"], status, duration, summary)
    return status


def recover_interrupted() -> None:
    get_db().execute("UPDATE job_runs SET status = 'failed', finished_at = ?, summary = 'Interrupted: job runner restarted'"
                     " WHERE status = 'running'", (utcnow(),))


def tick(client: AgentClient, max_runs: int = 20) -> int:
    enqueue_due_jobs()
    done = 0
    while done < max_runs:
        run = claim_next_run()
        if run is None:
            break
        execute_run(run, client)
        done += 1
    return done


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stdout)
    from . import create_app

    app = create_app()
    client = app.extensions["agents"]
    stop = {"flag": False}

    def _stop(*_a):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    with app.app_context():
        recover_interrupted()
    log.info("job runner started")
    while not stop["flag"]:
        try:
            with app.app_context():
                tick(client)
        except Exception:
            log.exception("scheduler tick failed")
        for _ in range(TICK_SECONDS * 10):
            if stop["flag"]:
                break
            time.sleep(0.1)
    log.info("job runner stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
