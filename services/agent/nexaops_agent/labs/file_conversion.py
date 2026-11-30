"""File conversion (convert-worker-01, Debian, Info-ZIP / gzip).

NexaOps "File conversion" packs a library document into a compressed format
(ZIP archive or gzip) with a chosen compression level and output file name.
The developers removed the shell from this feature ("no shell, no injection"),
but still build the command as one string.
"""
from __future__ import annotations

import gzip
import re
import shutil
import uuid
import zipfile

from ..core import b64, b64decode_param, int_param, str_param
from ..errors import UserError

LAB_ID = "argument-file-conversion"

OPERATIONS = {"convert.run": ("vulnerable_convert", "secure_convert")}

FORMATS = ("zip", "gzip")
SAVE_AS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.zip")


def _inputs(params):
    filename = str_param(params, "filename").strip()
    if not filename or "\x00" in filename or len(filename) > 200:
        raise UserError("Select a document to convert.")
    fmt = str_param(params, "target_format") or "zip"
    if fmt not in FORMATS:
        raise UserError("Unsupported target format.")
    level = int_param(params, "compression_level", 6, 0, 9, "Compression level must be between 0 and 9.")
    data = b64decode_param(params, "content_b64")
    return filename, fmt, level, data


def _source_name(filename):
    # Keep the library name readable inside the archive; spaces would break the
    # command line below, so they become underscores.
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    return re.sub(r"\s+", "_", base) or "document"


def _workdir(ctx):
    work = ctx.path("convert", "work", uuid.uuid4().hex[:12])
    work.mkdir(parents=True)
    return work


def _finish(path, name, log, exit_code):
    if path is None or not path.is_file():
        return {"output_filename": None, "output_b64": None, "size": 0,
                "log": log or "Conversion failed.", "exit_code": exit_code or 1}
    data = path.read_bytes()
    return {"output_filename": name, "output_b64": b64(data), "size": len(data),
            "log": log, "exit_code": exit_code}


def vulnerable_convert(params, ctx):
    filename, fmt, level, data = _inputs(params)
    src = _source_name(filename)
    work = _workdir(ctx)
    try:
        (work / src).write_bytes(data)
        if fmt == "gzip":
            gz_level = str(max(level, 1))
            res = ctx.run(["gzip", "-k", f"-{gz_level}", "--", src], cwd=work, timeout=15, merge_stderr=True)
            return _finish(work / f"{src}.gz", f"{src}.gz", res.output, res.returncode)

        save_as = str_param(params, "save_as").strip() or src.rsplit(".", 1)[0] + ".zip"
        if "/" in save_as:
            raise UserError("Output file name cannot contain folders.")
        if not save_as.lower().endswith(".zip"):
            save_as += ".zip"
        cmd = f"zip -q -{level} {save_as} {src}"
        # SINK: no shell is involved, but str.split() turns every space in
        # `save_as` into an argument boundary - extra words become extra
        # arguments (and options) for zip.
        res = ctx.run(cmd.split(), cwd=work, timeout=15, merge_stderr=True)
        output = work / save_as
        return _finish(output if output.parent == work else None, save_as, res.output, res.returncode)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def secure_convert(params, ctx):
    filename, fmt, level, data = _inputs(params)
    src = _source_name(filename)
    work = _workdir(ctx)
    try:
        if fmt == "gzip":
            target = work / f"{src}.gz"
            # Native library: no external program at all.
            with gzip.open(target, "wb", compresslevel=max(level, 1)) as fh:
                fh.write(data)
            return _finish(target, f"{src}.gz", "", 0)

        save_as = str_param(params, "save_as").strip() or src.rsplit(".", 1)[0] + ".zip"
        if not save_as.lower().endswith(".zip"):
            save_as += ".zip"
        # Allowlist for the output name: one plain file name, no spaces, no
        # leading '-', no folders.
        if not SAVE_AS_RE.fullmatch(save_as):
            raise UserError("Use letters, digits, dots, dashes and underscores for the output file name.")
        target = work / save_as
        # Native zipfile module instead of the zip command line.
        method = zipfile.ZIP_STORED if level == 0 else zipfile.ZIP_DEFLATED
        with zipfile.ZipFile(target, "w", compression=method,
                             compresslevel=None if level == 0 else level) as archive:
            archive.writestr(src, data)
        return _finish(target, save_as, f"  adding: {src} (level {level})", 0)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def seed(ws):
    (ws / "convert" / "work").mkdir(parents=True, exist_ok=True)
    return {}


def evaluate(record, ev):
    if record["operation"] == "convert.run" and any(e.command == "id" for e in ev.audit):
        return "id executed through an option injected into the zip command line"
    return None
