"""Autentikasi berbasis session untuk Nessus Report v2.

Password disimpan sebagai hash PBKDF2-SHA256 (garam acak per pengguna).
Token session disimpan di SQLite dan dikirim lewat cookie HttpOnly.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from .config import (ADMIN_PASSWORD, ADMIN_USER, OPERATOR_PASSWORD,
                     OPERATOR_USER, SESSION_HOURS)
from .db import connect

COOKIE_NAME = "nessus_session"
ITERATIONS = 200_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", (password or "").encode(), salt, ITERATIONS)
    return f"pbkdf2${ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt_hex, digest_hex = (stored or "").split("$", 3)
        if algo != "pbkdf2":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", (password or "").encode(), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _now() -> datetime:
    return datetime.now(timezone.utc)


def seed_users() -> None:
    """Buat akun awal bila belum ada (aman dijalankan tiap startup)."""
    conn = connect()
    try:
        for username, password, role in (
            (ADMIN_USER, ADMIN_PASSWORD, "admin"),
            (OPERATOR_USER, OPERATOR_PASSWORD, "operator"),
        ):
            exists = conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
                    (username, hash_password(password), role))
        conn.commit()
    finally:
        conn.close()


def authenticate(username: str, password: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    finally:
        conn.close()
    if not row or not verify_password(password, row["password_hash"]):
        return None
    result = {"id": row["id"], "username": row["username"], "role": row["role"]}
    conn = connect()
    try:
        conn.execute("UPDATE users SET last_login_at=? WHERE id=?",
                     (_now().strftime("%Y-%m-%d %H:%M:%S"), row["id"]))
        conn.commit()
    finally:
        conn.close()
    return result


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires = (_now() + timedelta(hours=SESSION_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    conn = connect()
    try:
        conn.execute("INSERT INTO sessions (token,user_id,expires_at) VALUES (?,?,?)",
                     (token, user_id, expires))
        conn.commit()
    finally:
        conn.close()
    return token


def user_from_token(token: str | None) -> dict | None:
    if not token:
        return None
    conn = connect()
    try:
        row = conn.execute(
            """SELECT u.id, u.username, u.role, s.expires_at
               FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?""",
            (token,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    try:
        expires = datetime.strptime(row["expires_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None
    if expires < _now():
        delete_session(token)
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def delete_session(token: str | None) -> None:
    if not token:
        return
    conn = connect()
    try:
        conn.execute("DELETE FROM sessions WHERE token=?", (token,))
        conn.commit()
    finally:
        conn.close()


def list_users() -> list[dict]:
    conn = connect()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT id,username,role,created_at,last_login_at FROM users ORDER BY id").fetchall()]
    finally:
        conn.close()


def add_user(username: str, password: str, role: str) -> dict:
    username = (username or "").strip()
    if not username or not password:
        raise ValueError("Username dan password wajib diisi.")
    if role not in ("admin", "operator"):
        raise ValueError("Role tidak valid.")
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
            (username, hash_password(password), role))
        conn.commit()
        return {"id": cur.lastrowid, "username": username, "role": role}
    finally:
        conn.close()


def set_user_password(user_id: int, password: str) -> None:
    if not password:
        raise ValueError("Password tidak boleh kosong.")
    conn = connect()
    try:
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (hash_password(password), user_id))
        conn.commit()
    finally:
        conn.close()


def set_user_role(user_id: int, role: str) -> None:
    if role not in ("admin", "operator"):
        raise ValueError("Role tidak valid.")
    conn = connect()
    try:
        conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        conn.commit()
    finally:
        conn.close()


def delete_user(user_id: int) -> None:
    conn = connect()
    try:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
    finally:
        conn.close()
