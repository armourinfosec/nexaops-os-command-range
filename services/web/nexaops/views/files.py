from __future__ import annotations

import base64
import io

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request, send_file,
                   url_for)

from .. import audit, library
from ..auth import role_required
from ..db import execute, query, utcnow
from . import AgentError, call_agent, int_or

bp = Blueprint("files", __name__, url_prefix="/files")

CONVERT_FORMATS = [("zip", "ZIP archive (.zip)"), ("gzip", "Gzip compressed (.gz)")]
OPERATIONS = [("thumbnail", "Thumbnail (128 × 128)"), ("resize", "Resize"), ("grayscale", "Convert to grayscale"),
              ("rotate", "Rotate 90°"), ("metadata", "Read image metadata")]


def _read_upload(field: str = "file"):
    """Return (name, bytes) for an uploaded file or (None, None)."""
    upload = request.files.get(field)
    if upload is None or not upload.filename:
        return None, None
    data = upload.read(current_app.config["MAX_UPLOAD_BYTES"] + 1)
    if len(data) > current_app.config["MAX_UPLOAD_BYTES"]:
        raise ValueError("Files larger than 2 MB cannot be uploaded.")
    return library.client_filename(upload.filename), data


@bp.get("")
@role_required("Operator")
def index():
    folder = request.args.get("folder", "Operations")
    if folder not in library.FOLDERS:
        folder = "Operations"
    counts = {r["folder"]: (r["n"], r["bytes"]) for r in
              query("SELECT folder, COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM documents GROUP BY folder")}
    docs = library.in_folder(folder)
    total = query("SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM documents", one=True)
    return render_template("files/library.html", folder=folder, folders=library.FOLDERS, counts=counts, docs=docs,
                           total=total, is_image=library.is_image)


@bp.post("/upload")
@role_required("Operator")
def upload():
    folder = request.form.get("folder", "Operations")
    if folder not in library.FOLDERS:
        folder = "Operations"
    try:
        name, data = _read_upload()
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("files.index", folder=folder))
    if name is None:
        flash("Choose a file to upload.", "error")
        return redirect(url_for("files.index", folder=folder))
    library.save(folder, name, data, g.user["username"], request.form.get("description", "").strip()[:200])
    audit.record("document.upload", f"{folder}/{name}", f"{len(data)} bytes")
    flash(f"Uploaded “{name}” to {folder}.", "success")
    return redirect(url_for("files.index", folder=folder))


@bp.get("/<int:doc_id>/download")
@role_required("Operator")
def download(doc_id: int):
    doc = library.get(doc_id)
    if doc is None:
        abort(404)
    inline = request.args.get("inline") == "1" and library.is_image(doc)
    if not inline:
        audit.record("document.download", f"{doc['folder']}/{doc['name']}")
    return send_file(io.BytesIO(library.read(doc)), mimetype=doc["content_type"], as_attachment=not inline,
                     download_name=doc["name"])


@bp.post("/<int:doc_id>/delete")
@role_required("Operator")
def delete(doc_id: int):
    doc = library.get(doc_id)
    if doc is None:
        abort(404)
    library.delete(doc)
    audit.record("document.delete", f"{doc['folder']}/{doc['name']}")
    flash(f"Deleted “{doc['name']}”.", "success")
    return redirect(url_for("files.index", folder=doc["folder"]))


# ---------------------------------------------------------------- conversion

@bp.route("/convert", methods=["GET", "POST"])
@role_required("Operator")
def convert():
    docs = query("SELECT * FROM documents ORDER BY folder, name COLLATE NOCASE")
    form = {"document_id": request.values.get("document_id", ""), "target_format": request.form.get("target_format", "zip"),
            "compression_level": request.form.get("compression_level", "6"), "save_as": request.form.get("save_as", ""),
            "folder": request.form.get("folder", "Operations")}
    result = None
    error = None
    log = None
    if request.method == "POST":
        try:
            up_name, up_data = _read_upload()
        except ValueError as exc:
            up_name, up_data, error = None, None, str(exc)
        source = None
        if error is None:
            if up_name is not None:
                folder = form["folder"] if form["folder"] in library.FOLDERS else "Operations"
                doc_id = library.save(folder, up_name, up_data, g.user["username"], "Uploaded for conversion")
                audit.record("document.upload", f"{folder}/{up_name}", f"{len(up_data)} bytes")
                source = library.get(doc_id)
            else:
                source = library.get(int_or(form["document_id"], 0))
            if source is None:
                error = "Select a document or upload a file to convert."
        level = int_or(form["compression_level"], None, 0, 9)
        if error is None and form["target_format"] not in dict(CONVERT_FORMATS):
            error = "Select an output format."
        elif error is None and level is None:
            error = "Compression level must be between 0 and 9."
        if error is None:
            params = {"filename": source["name"], "content_b64": base64.b64encode(library.read(source)).decode(),
                      "target_format": form["target_format"], "compression_level": level, "save_as": form["save_as"]}
            try:
                res = call_agent("convert", "convert.run", params, timeout=60)
            except AgentError as exc:
                error = exc.message
                res = None
            if res is not None:
                log = res.get("log") or ""
                status = "completed" if res.get("output_b64") else "failed"
                out_id = None
                if res.get("output_b64"):
                    data = base64.b64decode(res["output_b64"])
                    out_name = library.client_filename(res.get("output_filename") or source["name"] + ".out")
                    out_id = library.save(source["folder"], out_name, data, g.user["username"],
                                          f"Converted from {source['name']}")
                    result = {"document": library.get(out_id), "size": len(data), "source": source}
                    audit.record("document.convert", f"{source['folder']}/{source['name']}",
                                 f"{form['target_format']} → {out_name}")
                else:
                    error = "The conversion did not produce an output file."
                execute("INSERT INTO conversions (document_id, source_name, target_format, compression_level, save_as,"
                        " output_document_id, status, message, username, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (source["id"], source["name"], form["target_format"], level, form["save_as"][:255], out_id,
                         status, (log or "")[:4000], g.user["username"], utcnow()))
    history = query("SELECT * FROM conversions ORDER BY id DESC LIMIT 8")
    return render_template("files/convert.html", docs=docs, form=form, formats=CONVERT_FORMATS, result=result,
                           error=error, log=log, history=history, folders=library.FOLDERS)


# ---------------------------------------------------------------- image processing

@bp.route("/process", methods=["GET", "POST"])
@role_required("Operator")
def process():
    images = [d for d in query("SELECT * FROM documents ORDER BY folder, name COLLATE NOCASE") if library.is_image(d)]
    form = {"document_id": request.values.get("document_id", ""), "operation": request.form.get("operation", "thumbnail"),
            "width": request.form.get("width", "640"), "height": request.form.get("height", "480")}
    result = None
    error = None
    if request.method == "POST":
        try:
            up_name, up_data = _read_upload()
        except ValueError as exc:
            up_name, up_data, error = None, None, str(exc)
        source = None
        if error is None:
            if up_name is not None:
                doc_id = library.save("Media", up_name, up_data, g.user["username"], "Uploaded for processing")
                audit.record("document.upload", f"Media/{up_name}", f"{len(up_data)} bytes")
                source = library.get(doc_id)
            else:
                source = library.get(int_or(form["document_id"], 0))
            if source is None:
                error = "Select an image or upload one to process."
        width = int_or(form["width"], None, 16, 4096)
        height = int_or(form["height"], None, 16, 4096)
        if error is None and form["operation"] not in dict(OPERATIONS):
            error = "Select an operation."
        elif error is None and (width is None or height is None):
            error = "Width and height must be between 16 and 4096 pixels."
        if error is None:
            params = {"filename": source["name"], "content_b64": base64.b64encode(library.read(source)).decode(),
                      "operation": form["operation"], "width": width, "height": height}
            try:
                res = call_agent("media", "media.process", params, timeout=60)
            except AgentError as exc:
                error = exc.message
                res = None
            if res is not None:
                out_doc = None
                if res.get("output_b64"):
                    data = base64.b64decode(res["output_b64"])
                    out_name = library.client_filename(res.get("output_filename") or "processed.png")
                    out_id = library.save("Media", out_name, data, g.user["username"],
                                          f"{dict(OPERATIONS)[form['operation']]} of {source['name']}")
                    out_doc = library.get(out_id)
                ok = out_doc is not None or (form["operation"] == "metadata" and res.get("exit_code") in (0, None))
                result = {"source": source, "document": out_doc, "details": res.get("details") or "",
                          "exit_code": res.get("exit_code"), "ok": ok}
                execute("INSERT INTO processing_jobs (document_id, source_name, operation, width, height,"
                        " output_document_id, status, message, username, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (source["id"], source["name"], form["operation"], width, height,
                         out_doc["id"] if out_doc else None, "completed" if ok else "failed",
                         (res.get("details") or "")[:4000], g.user["username"], utcnow()))
                audit.record("media.process", f"{source['folder']}/{source['name']}", form["operation"])
    history = query("SELECT * FROM processing_jobs ORDER BY id DESC LIMIT 8")
    return render_template("files/process.html", images=images, form=form, operations=OPERATIONS, result=result,
                           error=error, history=history)
