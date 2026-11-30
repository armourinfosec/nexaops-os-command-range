"""Document library storage."""
from __future__ import annotations

import hashlib
import mimetypes
import os

from flask import current_app

from .db import execute, query, utcnow
from .seeding import new_stored_name

FOLDERS = ["Operations", "Network", "Security", "Finance-IT", "Media"]
IMAGE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/tiff")


def client_filename(raw: str | None) -> str:
    """The name the user's browser sent, without any directory part."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    return name or "upload.bin"


def guess_type(name: str) -> str:
    return mimetypes.guess_type(name)[0] or "application/octet-stream"


def path_for(stored_name: str) -> str:
    return os.path.join(current_app.config["LIBRARY_DIR"], stored_name)


def save(folder: str, name: str, data: bytes, username: str, description: str = "",
         content_type: str | None = None) -> int:
    stored = new_stored_name()
    with open(path_for(stored), "wb") as fh:
        fh.write(data)
    return execute(
        "INSERT INTO documents (folder, name, stored_name, size, content_type, checksum, description, uploaded_by, uploaded_at)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (folder, name, stored, len(data), content_type or guess_type(name),
         hashlib.sha256(data).hexdigest(), description, username, utcnow()))


def get(doc_id: int):
    return query("SELECT * FROM documents WHERE id = ?", (doc_id,), one=True)


def read(doc) -> bytes:
    try:
        with open(path_for(doc["stored_name"]), "rb") as fh:
            return fh.read()
    except OSError:
        return b""


def delete(doc) -> None:
    try:
        os.remove(path_for(doc["stored_name"]))
    except OSError:
        pass
    execute("DELETE FROM documents WHERE id = ?", (doc["id"],))


def in_folder(folder: str):
    return query("SELECT * FROM documents WHERE folder = ? ORDER BY name COLLATE NOCASE", (folder,))


def is_image(doc) -> bool:
    return doc["content_type"] in IMAGE_TYPES or doc["name"].lower().endswith(
        (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"))
