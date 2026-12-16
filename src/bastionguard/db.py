from __future__ import annotations

import pkgutil
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path("bastionguard.db")
SCHEMA_PATH = Path(__file__).resolve().parent.parent.parent / "sql" / "schema.sql"


def _load_schema_sql() -> str:
    data = pkgutil.get_data("bastionguard", "schema.sql")
    if data is not None:
        return data.decode("utf-8")
    return SCHEMA_PATH.read_text(encoding="utf-8")


def get_connection(db_path: str | Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> Path:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    schema_sql = _load_schema_sql()
    conn = get_connection(path)
    try:
        conn.executescript(schema_sql)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "prev_hash" not in cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
        if "row_hash" not in cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN row_hash TEXT NOT NULL DEFAULT ''")
        conn.commit()
    finally:
        conn.close()
    return path
