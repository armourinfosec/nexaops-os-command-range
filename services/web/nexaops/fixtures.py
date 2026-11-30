"""Restore selected datasets to their reference (seed) state."""
from __future__ import annotations

import os
import sqlite3
import tempfile

from . import seeding
from .db import build_reference, connect

DATASETS = {
    "library": ["documents", "conversions", "processing_jobs"],
    "reports": ["reports"],
    "backups": ["backup_sets", "backup_runs"],
    "digest_rules": ["log_digest_rules", "digest_runs"],
    "jobs": ["scheduled_jobs", "job_runs"],
    "maintenance": ["maintenance_runs"],
    "diagnostics_history": ["diagnostic_runs", "dns_queries"],
    "users": ["users"],
}


def restore(database_path: str, library_dir: str, datasets: list[str], account_password: str) -> list[str]:
    unknown = [d for d in datasets if d not in DATASETS]
    if unknown:
        raise ValueError("unknown dataset(s): " + ", ".join(unknown))
    if not datasets:
        return []

    fd, ref_path = tempfile.mkstemp(prefix=".reference-", suffix=".db", dir=os.path.dirname(database_path))
    os.close(fd)
    try:
        ref = sqlite3.connect(ref_path)
        ref.row_factory = sqlite3.Row
        try:
            build_reference(ref)
            if "users" in datasets:
                ref.execute("BEGIN")
                seeding.set_passwords(ref, account_password)
                ref.execute("COMMIT")
        finally:
            ref.close()

        conn = connect(database_path)
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("ATTACH DATABASE ? AS ref", (ref_path,))
            conn.execute("BEGIN IMMEDIATE")
            try:
                for name in datasets:
                    for table in DATASETS[name]:
                        conn.execute(f"DELETE FROM main.{table}")
                        conn.execute(f"INSERT INTO main.{table} SELECT * FROM ref.{table}")
                if "library" in datasets:
                    seeding.write_library(conn, library_dir, purge=True)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("DETACH DATABASE ref")
            conn.execute("PRAGMA foreign_keys = ON")
        finally:
            conn.close()
    finally:
        for suffix in ("", "-journal", "-wal", "-shm"):
            try:
                os.remove(ref_path + suffix)
            except FileNotFoundError:
                pass
    return list(datasets)
