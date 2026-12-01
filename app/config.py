"""Konfigurasi Nessus Report — dibaca dari .env / environment."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
STATIC_DIR = ROOT / "static"


def _load_dotenv() -> None:
    path = ROOT / ".env"
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

SECRET_KEY = os.environ.get("SECRET_KEY", "<REDACTED>")
# Basic auth untuk akses publik. Kosongkan dua-duanya untuk mematikan (tidak disarankan).
PUBLIC_USER = os.environ.get("PUBLIC_USER", "")
PUBLIC_PASSWORD = os.environ.get("PUBLIC_PASSWORD", "<REDACTED>")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "1340"))
DATABASE_PATH = Path(os.environ.get("DATABASE_PATH", str(DATA_DIR / "reports.db")))
RULEBOOK_PATH = Path(os.environ.get("RULEBOOK_PATH", str(DATA_DIR / "list_findings_vapt_v4.xlsx")))
MAX_UPLOAD_BYTES = 80 * 1024 * 1024
# Akun awal (dipakai hanya saat pertama kali database dibuat).
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "<REDACTED>")
OPERATOR_USER = os.environ.get("OPERATOR_USER", "operator")
OPERATOR_PASSWORD = os.environ.get("OPERATOR_PASSWORD", "<REDACTED>")
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "12"))

DATA_DIR.mkdir(parents=True, exist_ok=True)
