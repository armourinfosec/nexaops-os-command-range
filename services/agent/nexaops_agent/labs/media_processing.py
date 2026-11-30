"""Image processing (media-worker-01, Debian, ImageMagick, /bin/sh = dash).

NexaOps "File processing" creates thumbnails, resized and grey-scale copies of
images from the document library and shows image metadata. The original file
name from the library is kept for the uploaded copy.
"""
from __future__ import annotations

import io
import uuid

from ..core import b64, b64decode_param, int_param, str_param
from ..errors import UserError

LAB_ID = "file-image-filename"

OPERATIONS = {"media.process": ("vulnerable_process", "secure_process")}

OPERATIONS_ARGS = {
    "thumbnail": ("-thumbnail 128x128", "thumb"),
    "grayscale": ("-colorspace Gray", "gray"),
    "rotate": ("-rotate 90", "rot90"),
}
ALL_OPS = ("thumbnail", "resize", "grayscale", "rotate", "metadata")
MARKER = "nexaops-proof"


def _filename(params):
    name = str_param(params, "filename").strip()
    if not name or name in (".", "..") or "/" in name or "\x00" in name or len(name) > 200:
        raise UserError("The file name is not valid.")
    return name


def _operation(params):
    op = str_param(params, "operation") or "thumbnail"
    if op not in ALL_OPS:
        raise UserError("Unsupported processing operation.")
    return op


def _size(params):
    width = int_param(params, "width", 800, 16, 4096, "Width must be between 16 and 4096 pixels.")
    height = int_param(params, "height", 600, 16, 4096, "Height must be between 16 and 4096 pixels.")
    return width, height


def vulnerable_process(params, ctx):
    filename = _filename(params)
    data = b64decode_param(params, "content_b64")
    op = _operation(params)
    media = ctx.path("media")
    (media / "uploads" / filename).write_bytes(data)  # stored under its original name
    stem = filename.rsplit(".", 1)[0] or "image"

    if op == "metadata":
        # SINK: the original file name is pasted into the shell command line.
        command = f'cd {media} && identify -verbose "uploads/{filename}" | head -n 60'
        res = ctx.shell(command, timeout=20, merge_stderr=True)
        return {"output_filename": None, "output_b64": None,
                "details": res.output, "exit_code": res.returncode}

    if op == "resize":
        width, height = _size(params)
        args, suffix = f"-resize {width}x{height}", f"{width}x{height}"
    else:
        args, suffix = OPERATIONS_ARGS[op]
    out_name = f"{stem}_{suffix}.png"
    # SINK: double quotes keep spaces together but still allow $(...) and `...`
    # command substitution inside the file name.
    command = f'cd {media} && convert "uploads/{filename}" {args} "output/{out_name}"'
    res = ctx.shell(command, timeout=20, merge_stderr=True)
    out = media / "output" / out_name
    if res.returncode != 0 or not out.is_file():
        return {"output_filename": None, "output_b64": None,
                "details": res.output or "Processing failed.", "exit_code": res.returncode}
    return {"output_filename": out_name, "output_b64": b64(out.read_bytes()),
            "details": f"{op} completed ({out.stat().st_size} bytes)", "exit_code": 0}


def secure_process(params, ctx):
    from PIL import Image, ImageOps, UnidentifiedImageError

    filename = _filename(params)
    data = b64decode_param(params, "content_b64")
    op = _operation(params)
    Image.MAX_IMAGE_PIXELS = 40_000_000
    # Native library instead of a command line: the file name is never part of
    # any command, and files on disk get server-generated names.
    try:
        image = Image.open(io.BytesIO(data))
        image.load()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        raise UserError("The file is not a supported image.") from None
    stem = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in filename.rsplit(".", 1)[0])[:60] or "image"

    if op == "metadata":
        details = "\n".join([
            f"Image: {filename}",
            f"  Format: {image.format}",
            f"  Geometry: {image.width}x{image.height}",
            f"  Mode: {image.mode}",
            *[f"  {key}: {value}" for key, value in list(image.info.items())[:20]
              if isinstance(value, (str, int, float, tuple))],
        ])
        return {"output_filename": None, "output_b64": None, "details": details, "exit_code": 0}

    if op == "thumbnail":
        image.thumbnail((128, 128))
        suffix = "thumb"
    elif op == "resize":
        width, height = _size(params)
        image.thumbnail((width, height))
        suffix = f"{width}x{height}"
    elif op == "grayscale":
        image = ImageOps.grayscale(image)
        suffix = "gray"
    else:
        image = image.rotate(-90, expand=True)
        suffix = "rot90"
    stored = ctx.path("media", "output", f"{uuid.uuid4().hex}.png")
    image.save(stored, format="PNG")
    return {"output_filename": f"{stem}_{suffix}.png", "output_b64": b64(stored.read_bytes()),
            "details": f"{op} completed ({stored.stat().st_size} bytes)", "exit_code": 0}


def seed(ws):
    for folder in ("uploads", "output"):
        (ws / "media" / folder).mkdir(parents=True, exist_ok=True)
    return {}


def evaluate(record, ev):
    if record["operation"] == "media.process" and (ev.ws / "media" / MARKER).exists():
        return f"Marker file {MARKER} was created in the media worker's workspace"
    return None
