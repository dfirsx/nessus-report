"""SQLite storage untuk koneksi, upload, finding, dan cache rulebook."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from .config import DATABASE_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    base_url TEXT NOT NULL,
    username TEXT NOT NULL,
    password_enc TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_ok_at TEXT,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL DEFAULT '',
    size INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    targets TEXT NOT NULL DEFAULT '',
    host_count INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    matched_count INTEGER NOT NULL DEFAULT 0,
    policy TEXT NOT NULL DEFAULT '',
    scanned_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id INTEGER NOT NULL,
    plugin_id TEXT NOT NULL DEFAULT '',
    plugin_name TEXT NOT NULL DEFAULT '',
    plugin_family TEXT NOT NULL DEFAULT '',
    severity INTEGER NOT NULL DEFAULT 0,
    host_count INTEGER NOT NULL DEFAULT 0,
    matched INTEGER NOT NULL DEFAULT 0,
    finding_name_en TEXT NOT NULL DEFAULT '',
    hosts_json TEXT NOT NULL DEFAULT '[]',
    ports_json TEXT NOT NULL DEFAULT '[]',
    synopsis TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    solution TEXT NOT NULL DEFAULT '',
    risk_factor TEXT NOT NULL DEFAULT '',
    cvss TEXT NOT NULL DEFAULT '',
    cve TEXT NOT NULL DEFAULT '',
    see_also TEXT NOT NULL DEFAULT '',
    output TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_upload ON findings(upload_id);
CREATE TABLE IF NOT EXISTS rulebook_findings (
    finding_name_en TEXT PRIMARY KEY,
    finding_name_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    cvss_v4_score REAL NOT NULL DEFAULT 0,
    cvss_v4_vector TEXT NOT NULL DEFAULT '',
    description_id TEXT NOT NULL DEFAULT '',
    impact_id TEXT NOT NULL DEFAULT '',
    recommendation_id TEXT NOT NULL DEFAULT '',
    owasp_category TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rulebook_rules (
    plugin_name TEXT PRIMARY KEY,
    finding_name_en TEXT NOT NULL,
    software_name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'upload',
    server_id INTEGER,
    findings_json TEXT NOT NULL DEFAULT '[]',
    item_ids TEXT NOT NULL DEFAULT '[]',
    item_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    html TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_login_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'infra',
    match_type TEXT NOT NULL DEFAULT 'contains',
    priority INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS finding_overrides (
    finding_key TEXT PRIMARY KEY,
    category TEXT NOT NULL DEFAULT 'infra',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS plugin_categories (
    plugin_id TEXT PRIMARY KEY,
    category TEXT NOT NULL DEFAULT 'infra',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def init_db() -> None:
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        # Migrasi ringan untuk database yang dibuat sebelum kolom server_id ada.
        columns = {r[1] for r in conn.execute("PRAGMA table_info(reports)").fetchall()}
        if "server_id" not in columns:
            conn.execute("ALTER TABLE reports ADD COLUMN server_id INTEGER")
        if "findings_json" not in columns:
            conn.execute("ALTER TABLE reports ADD COLUMN findings_json TEXT NOT NULL DEFAULT '[]'")
        conn.commit()
    finally:
        conn.close()


def row_to_dict(row) -> dict:
    return dict(row) if row is not None else {}


def rows_to_dicts(rows) -> list[dict]:
    return [dict(r) for r in rows]
