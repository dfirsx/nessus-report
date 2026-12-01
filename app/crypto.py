"""Enkripsi kredensial Nessus (Fernet, kunci dari SECRET_KEY)."""
from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet

from .config import SECRET_KEY

_FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(SECRET_KEY.encode()).digest()))


def encrypt_key(plain: str) -> str:
    return _FERNET.encrypt((plain or "").encode()).decode()


def decrypt_key(enc: str) -> str:
    return _FERNET.decrypt((enc or "").encode()).decode()
