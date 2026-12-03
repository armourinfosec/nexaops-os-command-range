"""Routes of OpsRange Academy."""
from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request,
                   url_for)
from markupsafe import Markup

from . import mdrender
from .catalog import CATEGORIES, CATEGORY_ORDER, DIFFICULTIES, DIFFICULTY_LABELS
from .clients import ServiceError
from .codeview import render_function

bp = Blueprint("academy", __name__)

STATUS_LABELS = {
    "not_started": "Not started",
    "in_progress": "In progress",
    "solved": "Solved",
    "unavailable": "Unavailable",
}
COMPLETION_LABELS = {
    "audit-command": "Designated command executed",
    "returned-value": "Lab-specific value returned",
    "marker-file": "Marker file created",
    "served-file": "Exfiltrated file served",
    "job-state": "Scheduled job completion state",
    "timing": "Observable delay",
}


def _catalog():
    return current_app.extensions["catalog"]


def _store():
    return current_app.extensions["store"]


def _settings():
    return current_app.extensions["settings"]


def _agent(lab):
    return current_app.extensions["agent_factory"](lab.agent)


def _web():
    return current_app.extensions["web_factory"]()


def _lab_or_404(lab_id: str):
    lab = _catalog().get(lab_id)
    if lab is None:
        abort(404)
    return lab


def _available(lab) -> bool:
    return _agent(lab).deployed


def _display_status(lab, progress: dict) -> str:
    if not _available(lab):
        return "unavailable"
    return progress.get("status", "not_started")


@bp.app_template_filter("md")
def _md_filter(text: str) -> Markup:
    return Markup(mdrender.render(text or ""))


@bp.app_template_filter("inline")
def _inline_filter(text: str) -> Markup:
    """Render a single manifest line: `code` spans only, everything else escaped."""
    from markupsafe import escape

    escaped = str(escape(text or ""))
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped))


@bp.app_template_filter("when")
def _when(value: str | None) -> str:
    if not value:
        return "—"
    return value.replace("T", " ").replace("+00:00", " UTC")


# ---------------------------------------------------------------------------
# Top-bar status pills (cached briefly so every page stays fast)
# ---------------------------------------------------------------------------
_PILL_CACHE: dict = {"at": 0.0, "pills": None}
_PILL_LOCK = threading.Lock()
PILL_TTL_SECONDS = 15


def _compute_pills() -> list[dict]:
    catalog = _catalog()
    factory = current_app.extensions["agent_factory"]
    app = current_app._get_current_object()
    deployed = [name for name in catalog.agents() if factory(name).deployed]

    def healthy(name):
        with app.app_context():
            try:
                factory(name).health()
                return True
            except ServiceError:
                return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        online = sum(1 for ok in pool.map(healthy, deployed) if ok)
    try:
        _web().health()
        web_ok = True
    except ServiceError:
        web_ok = False
    workers_state = "ok" if deployed and online == len(deployed) else ("warn" if online else "bad")
    return [
        {"state": "ok" if web_ok else "bad", "text": "NexaOps: " + ("online" if web_ok else "unreachable"),
         "title": "NexaOps business application (the target)"},
        {"state": workers_state, "text": f"Lab workers: {online}/{len(deployed)} online",
         "title": "Isolated worker containers that execute the lab commands"},
    ]


def _env_pills() -> list[dict]:
    with _PILL_LOCK:
        cached = _PILL_CACHE["pills"]
        if cached is not None and time.monotonic() - _PILL_CACHE["at"] < PILL_TTL_SECONDS:
            return cached
    try:
        pills = _compute_pills()
    except Exception:  # the top bar must never break a page
        pills = []
    with _PILL_LOCK:
        _PILL_CACHE.update(at=time.monotonic(), pills=pills)
    return pills


@bp.app_context_processor
def _inject_env_pills():
    return {"env_pills": _env_pills()}


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------
SHELL_LABELS = {"argv": "no shell", "argv-split": "no shell", "cmd.exe": "cmd.exe"}


def shell_label(lab) -> str:
    """Short label of the interpreter a lab's sink reaches (lab-specific badge)."""
    invocation = lab.execution.get("invocation", "")
    if invocation in SHELL_LABELS:
        return SHELL_LABELS[invocation]
    shell = lab.execution.get("shell", "")
    for key, label in (("busybox", "BusyBox ash"), ("bash", "bash"), ("dash", "dash"), ("cmd", "cmd.exe")):
        if key in shell.lower():
            return label
    return shell.split(" ")[0] or "shell"


def first_sentence(text: str) -> str:
    text = " ".join(str(text or "").split())
    match = re.search(r"^(.+?[.!?])(\s|$)", text)
    return match.group(1) if match else text


def _search_blob(lab) -> str:
    parts = [lab.title, lab.summary, lab.application["route"], lab.application["feature"],
             lab.category_title, lab.cwe["primary"], *lab.cwe["related"], *lab.techniques, shell_label(lab),
             f"lab {lab.number:02d}"]
    if lab.is_api:
        parts += [lab.technique_title, lab.api_label, "api", lab.application["entry_point"]]
    return " ".join(str(p) for p in parts).lower()


@bp.get("/")
def catalog():
    catalog = _catalog()
    progress = _store().all_progress()
    category = request.args.get("category", "")
    difficulty = request.args.get("difficulty", "")
    status_filter = request.args.get("status", "")
    query = request.args.get("q", "").strip()
    statuses = {lab.id: _display_status(lab, progress.get(lab.id, {})) for lab in catalog.labs}
    labs = catalog.labs
    if category in CATEGORIES:
        labs = [lab for lab in labs if lab.category == category]
    if difficulty in DIFFICULTIES:
        labs = [lab for lab in labs if lab.difficulty == difficulty]
    if status_filter in ("not_started", "in_progress", "solved"):
        labs = [lab for lab in labs if statuses[lab.id] == status_filter]
    if query:
        labs = [lab for lab in labs if query.lower() in _search_blob(lab)]
    available = [lab for lab in catalog.labs if statuses[lab.id] != "unavailable"]
    solved = sum(1 for lab in catalog.labs if statuses[lab.id] == "solved")
    in_progress = sum(1 for lab in catalog.labs if statuses[lab.id] == "in_progress")

    def tally(members):
        return {"total": len(members), "solved": sum(1 for lab in members if statuses[lab.id] == "solved")}

    category_stats = [(key, CATEGORIES[key][0], tally([lab for lab in catalog.labs if lab.category == key]))
                      for key in CATEGORY_ORDER]
    difficulty_stats = [(d, tally([lab for lab in catalog.labs if lab.difficulty == d])) for d in DIFFICULTIES]
    cards = [{"lab": lab, "status": statuses[lab.id], "summary": first_sentence(lab.summary),
              "shell": shell_label(lab), "search": _search_blob(lab)} for lab in labs]
    percent = round(100 * solved / len(available)) if available else 0
    return render_template(
        "catalog.html", cards=cards, statuses=statuses, status_labels=STATUS_LABELS,
        category_stats=category_stats, difficulty_stats=difficulty_stats, difficulties=DIFFICULTIES,
        difficulty_labels=DIFFICULTY_LABELS,
        active_category=category if category in CATEGORIES else "",
        active_difficulty=difficulty if difficulty in DIFFICULTIES else "",
        active_status=status_filter, query=query, total=len(catalog.labs), available=len(available),
        solved=solved, in_progress=in_progress, percent=percent)


# ---------------------------------------------------------------------------
# Lab page and actions
# ---------------------------------------------------------------------------
def _agent_status(lab) -> dict:
    client = _agent(lab)
    if not client.deployed:
        return {"online": False, "deployed": False, "error": "Requires Windows containers"}
    try:
        status = client.status()
        status["online"] = True
        status["deployed"] = True
        return status
    except ServiceError as exc:
        return {"online": False, "deployed": True, "error": str(exc)}


def _record_if_solved(lab, status: dict) -> bool:
    """The academy's completion check: the agent reports solved -> record it. Run by the lab page, the status
    API and the solve watcher (solve.start_watcher). Each solve also becomes one solve-notification event per
    lab and reset (generation), which /__solve/events announces."""
    feed = current_app.extensions["solve_feed"]
    if status.get("online"):
        # The lab's current generation: a reset since a solve drops that solve from replays.
        feed.observe(lab.id, status.get("last_reset_at") or "initial")
    if status.get("online") and status.get("solved"):
        evidence = status.get("evidence") or []
        newly = _store().mark_solved(lab.id, evidence[-3:])
        feed.record(lab.id, lab.title, status.get("last_reset_at") or "initial", status.get("solved_at"))
        return newly
    return False


DEFAULT_APP_URL = "http://localhost:8480"


def _with_public_app_url(text: str) -> str:
    """Walkthrough commands are written against the default address; show the one NexaOps is published on
    (./nexaops up [address]) so they work from another machine too."""
    public = _settings().public_app_url.rstrip("/")
    return text.replace(DEFAULT_APP_URL, public) if public and public != DEFAULT_APP_URL else text


def _published_host() -> str:
    """Host part of the NexaOps URL the range is published on (127.0.0.1 unless ./nexaops up got an address)."""
    from urllib.parse import urlsplit

    return urlsplit(_settings().public_app_url).hostname or "127.0.0.1"


@bp.get("/labs/<lab_id>")
def lab_detail(lab_id: str):
    lab = _lab_or_404(lab_id)
    store = _store()
    status = _agent_status(lab)
    _record_if_solved(lab, status)
    progress = store.progress(lab.id)
    src = _settings().agent_source_dir
    code = {
        "vulnerable": render_function(src, lab.code["module"], lab.code["vulnerable"]),
        "secure": render_function(src, lab.code["module"], lab.code["secure"]),
    }
    revealed = lab.hints[: progress.get("hints_revealed", 0)]
    labs = _catalog().labs
    index = labs.index(lab)
    admin_lab = lab.application["account"] == "admin"
    accounts = [
        {"username": "dana.whitfield" if admin_lab else "marcus.chen",
         "role": "You — Administrator (needed for /admin pages)" if admin_lab else "You — Operator"},
        {"username": "marcus.chen" if admin_lab else "dana.whitfield",
         "role": "Operator — cannot open /admin pages" if admin_lab else "Administrator — not needed for this lab"},
    ]
    return render_template(
        "lab.html", lab=lab, status=status, progress=progress, code=code, revealed_hints=revealed,
        display_status=_display_status(lab, progress), status_labels=STATUS_LABELS,
        completion_label=COMPLETION_LABELS.get(lab.completion["type"], lab.completion["type"]),
        lab_url=_settings().public_app_url + (lab.application["entry_point"] if lab.is_api else lab.application["route"]),
        activity=store.activity(limit=8, lab_id=lab.id), accounts=accounts, shell=shell_label(lab),
        walkthrough=_with_public_app_url(lab.walkthrough_md),
        prev_lab=labs[index - 1] if index > 0 else None,
        next_lab=labs[index + 1] if index + 1 < len(labs) else None)


@bp.get("/labs/<lab_id>/open")
def lab_open(lab_id: str):
    lab = _lab_or_404(lab_id)
    if not _available(lab):
        flash("This lab needs a Windows container host and is not deployed here.", "warning")
        return redirect(url_for("academy.lab_detail", lab_id=lab.id))
    _store().mark_started(lab.id)
    _store().log(lab.id, "opened", f"Opened {lab.application['route']} in NexaOps")
    # An API lab starts where a developer starts: the Developers page (API key, base URLs, WSDLs, GraphQL).
    return redirect(_settings().public_app_url + ("/developers" if lab.is_api else lab.application["route"]))


@bp.post("/labs/<lab_id>/reset")
def lab_reset(lab_id: str):
    lab = _lab_or_404(lab_id)
    ok, message = _reset_lab(lab)
    flash(message, "success" if ok else "error")
    return redirect(url_for("academy.lab_detail", lab_id=lab.id))


def _reset_lab(lab) -> tuple[bool, str]:
    client = _agent(lab)
    if not client.deployed:
        return False, "This lab is not deployed on this host (requires Windows containers)."
    problems = []
    try:
        state = client.reset()
        if isinstance(state, dict) and state.get("last_reset_at"):
            current_app.extensions["solve_feed"].observe(lab.id, state["last_reset_at"])  # replays drop the old solve now
    except ServiceError as exc:
        problems.append(f"lab worker: {exc}")
    datasets = lab.reset.get("web_datasets") or []
    if datasets:
        try:
            _web().restore(datasets)
        except ServiceError as exc:
            problems.append(f"NexaOps fixtures: {exc}")
    if problems:
        _store().log(lab.id, "reset-failed", "; ".join(problems))
        return False, "Reset incomplete — " + "; ".join(problems)
    _store().mark_reset(lab.id)
    _store().log(lab.id, "reset", "Lab environment restored" + (f" ({', '.join(datasets)})" if datasets else ""))
    return True, "Lab environment reset. Workspace re-seeded, secrets rotated and NexaOps data restored."


@bp.post("/labs/<lab_id>/mode")
def lab_mode(lab_id: str):
    lab = _lab_or_404(lab_id)
    mode = request.form.get("mode", "")
    if mode not in ("vulnerable", "secure"):
        abort(400)
    try:
        _agent(lab).set_mode(mode)
    except ServiceError as exc:
        flash(f"Could not switch implementation: {exc}", "error")
    else:
        _store().log(lab.id, "mode", f"Switched to {mode} implementation")
        if mode == "secure":
            flash("Secure implementation active. Replay your payload — it should now fail while the "
                  "feature keeps working. Completion is not recorded in secure mode.", "info")
        else:
            flash("Vulnerable implementation active.", "info")
    return redirect(url_for("academy.lab_detail", lab_id=lab.id) + "#status")


@bp.post("/labs/<lab_id>/hints")
def lab_hint(lab_id: str):
    lab = _lab_or_404(lab_id)
    _store().reveal_hint(lab.id, len(lab.hints))
    return redirect(url_for("academy.lab_detail", lab_id=lab.id) + "#hints")


@bp.get("/api/labs/<lab_id>/status")
def api_status(lab_id: str):
    lab = _lab_or_404(lab_id)
    status = _agent_status(lab)
    newly_solved = _record_if_solved(lab, status)
    progress = _store().progress(lab.id)
    return jsonify({
        "lab_id": lab.id,
        "agent_online": status.get("online", False),
        "deployed": status.get("deployed", False),
        "error": status.get("error"),
        "mode": status.get("mode"),
        "agent_solved": bool(status.get("solved")),
        "evidence": status.get("evidence") or [],
        "last_reset_at": status.get("last_reset_at"),
        "operations": status.get("operations"),
        "progress_status": progress["status"],
        "solved_at": progress.get("solved_at"),
        "newly_solved": newly_solved,
    })


# ---------------------------------------------------------------------------
# Progress
# ---------------------------------------------------------------------------
@bp.get("/progress")
def progress_page():
    catalog = _catalog()
    progress = _store().all_progress()
    rows = []
    for lab in catalog.labs:
        p = progress.get(lab.id, {"status": "not_started"})
        rows.append({"lab": lab, "p": p, "status": _display_status(lab, p)})
    solved = sum(1 for row in rows if row["status"] == "solved")
    available = sum(1 for row in rows if row["status"] != "unavailable")
    return render_template("progress.html", rows=rows, solved=solved, available=available,
                           total=len(rows), status_labels=STATUS_LABELS, activity=_store().activity(limit=40))


@bp.post("/progress/reset")
def progress_reset():
    lab_id = request.form.get("lab_id") or None
    if lab_id and _catalog().get(lab_id) is None:
        abort(404)
    _store().reset_progress(lab_id)
    flash("Progress cleared." if not lab_id else "Progress for this lab cleared.", "success")
    return redirect(url_for("academy.progress_page"))


@bp.post("/labs/reset-all")
def reset_all():
    labs = [lab for lab in _catalog().labs if _available(lab)]
    failures = []
    for lab in labs:
        ok, message = _reset_lab(lab)
        if not ok:
            failures.append(f"{lab.number}: {message}")
    if failures:
        flash("Some labs could not be reset: " + " | ".join(failures), "error")
    else:
        flash(f"All {len(labs)} lab environments reset.", "success")
    return redirect(url_for("academy.progress_page"))


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------
def _probe(agent_service: str):
    client = current_app.extensions["agent_factory"](agent_service)
    entry = {"agent": agent_service, "deployed": client.deployed, "online": False, "info": None, "error": None}
    if not client.deployed:
        entry["error"] = "Not deployed (requires Windows containers)"
        return entry
    try:
        client.health()
        entry["online"] = True
        entry["info"] = client.info()
    except ServiceError as exc:
        entry["error"] = str(exc)
    return entry


@bp.get("/environment")
def environment():
    catalog = _catalog()
    agents = catalog.agents()
    app = current_app._get_current_object()

    def probe(name):
        with app.app_context():
            return _probe(name)

    with ThreadPoolExecutor(max_workers=8) as pool:
        entries = list(pool.map(probe, agents))
    labs_by_agent = {lab.agent: lab for lab in catalog.labs}
    web = {"online": False, "error": None}
    try:
        _web().health()
        web["online"] = True
    except ServiceError as exc:
        web["error"] = str(exc)
    return render_template("environment.html", entries=entries, labs_by_agent=labs_by_agent, web=web,
                           published_host=_published_host())


# ---------------------------------------------------------------------------
# Documentation (repository docs copied into the image)
# ---------------------------------------------------------------------------
DOC_TITLES = {
    "architecture": "Architecture",
    "installation": "Installation",
    "lab-catalog": "Lab catalog",
    "command-injection-fundamentals": "Command injection fundamentals",
    "linux-shell-behavior": "Linux shell behaviour",
    "windows-command-injection": "Windows command injection",
    "remediation": "Remediation",
    "security-model": "Security model",
    "troubleshooting": "Troubleshooting",
}


@bp.get("/docs")
def docs_index():
    docs_dir = current_app.extensions["docs_dir"]
    available = [(slug, title) for slug, title in DOC_TITLES.items() if (docs_dir / f"{slug}.md").is_file()]
    return render_template("docs.html", docs=available, doc=None)


@bp.get("/docs/<slug>")
def docs_page(slug: str):
    if slug not in DOC_TITLES:
        abort(404)
    path = current_app.extensions["docs_dir"] / f"{slug}.md"
    if not path.is_file():
        abort(404)
    text = path.read_text(encoding="utf-8")
    # Links between docs: "architecture.md" -> /docs/architecture
    text = re.sub(r"\]\((?:\./)?([a-z0-9-]+)\.md(#[^)]*)?\)", lambda m: f"](/docs/{m.group(1)}{m.group(2) or ''})", text)
    docs_dir = current_app.extensions["docs_dir"]
    available = [(s, t) for s, t in DOC_TITLES.items() if (docs_dir / f"{s}.md").is_file()]
    return render_template("docs.html", docs=available, doc={"slug": slug, "title": DOC_TITLES[slug], "text": text})


@bp.get("/healthz")
def healthz():
    return jsonify({"ok": True, "service": "academy", "labs": len(_catalog().labs)})


@bp.app_errorhandler(404)
def not_found(_exc):
    return render_template("error.html", code=404, message="That page does not exist."), 404


@bp.app_errorhandler(400)
def bad_request(exc):
    return render_template("error.html", code=400, message=getattr(exc, "description", "Bad request")), 400
