"""User accounts, secure password hashing, persistent lockout, and expiring sessions.

Roles:
  - admin:    manage users, inspect all investigations, decide approvals
  - approver: approve, reject, request changes, revoke, mark ready, close approvals
  - reviewer: inspect investigations and request changes on approvals (cannot approve)
  - user:     run and view own investigations and use Copilot (cannot approve)

Hashing:
  Uses Argon2id if `argon2-cffi` is installed, otherwise stdlib `hashlib.scrypt`
  (N=16384, r=8, p=1, 16-byte random salt). Each user row records which algorithm
  was used so verification always matches the stored hash.

CLI bootstrap:
  python backend/auth.py <username> <admin|approver|reviewer|user>
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sys
import time
from contextlib import closing
from typing import Any

import database

try:
    from argon2 import PasswordHasher  # type: ignore
    from argon2.exceptions import VerifyMismatchError, InvalidHashError  # type: ignore

    _ARGON2 = PasswordHasher()
    HAS_ARGON2 = True
except ImportError:
    _ARGON2 = None
    HAS_ARGON2 = False

VALID_ROLES = ("admin", "approver", "reviewer", "user")
LOCKOUT_WINDOW_SECONDS = 900  # 15 minutes
LOCKOUT_MAX_ATTEMPTS = 5
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,79}$")


def db():
    return database.connect()


def scrypt_hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)


def _hash_password(password: str) -> tuple[bytes, bytes, str]:
    if HAS_ARGON2 and _ARGON2 is not None:
        encoded = _ARGON2.hash(password).encode("utf-8")
        return b"", encoded, "argon2id"
    salt = secrets.token_bytes(16)
    return salt, scrypt_hash(password, salt), "scrypt"


def _verify_password(password: str, salt: bytes, stored_pw: bytes, algo: str) -> bool:
    if algo == "argon2id":
        if not HAS_ARGON2 or _ARGON2 is None:
            return False
        try:
            return bool(_ARGON2.verify(stored_pw.decode("utf-8"), password))
        except (VerifyMismatchError, InvalidHashError, UnicodeDecodeError):
            return False
    # Constant-time scrypt comparison
    candidate = scrypt_hash(password, salt if salt else b"0" * 16)
    return hmac.compare_digest(candidate, stored_pw if stored_pw else b"")


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate_username(name: str) -> str:
    cleaned = (name or "").strip()
    if not USERNAME_RE.match(cleaned):
        raise ValueError("Username must be 2-80 chars (letters, digits, ., _, @, -)")
    return cleaned


def validate_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("password needs 12+ characters")
    if len(password) > 200:
        raise ValueError("password must be 200 characters or fewer")


def hash_algo_name() -> str:
    return "argon2id" if HAS_ARGON2 else "scrypt"


def add_user(name: str, password: str, role: str = "user") -> dict[str, str]:
    cleaned = validate_username(name)
    validate_password(password)
    if role not in VALID_ROLES:
        raise ValueError(f"role must be one of: {', '.join(VALID_ROLES)}")
    salt, pw_hash, algo = _hash_password(password)
    with closing(db()) as c, c:
        c.execute(
            "INSERT INTO users (name, role, salt, pw, algo, created_at, disabled) VALUES (?,?,?,?,?,?,0)",
            (cleaned, role, salt, pw_hash, algo, time.time()),
        )
    return {"name": cleaned, "role": role, "algo": algo}


def has_users() -> bool:
    with closing(db()) as c:
        return c.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def list_users() -> list[dict[str, Any]]:
    with closing(db()) as c:
        rows = c.execute(
            "SELECT name, role, algo, created_at, disabled FROM users ORDER BY created_at ASC, name ASC"
        ).fetchall()
    return [
        {"name": r[0], "role": r[1], "algo": r[2], "created_at": r[3], "disabled": bool(r[4])}
        for r in rows
    ]


def _recent_failures(c, key: str, now: float) -> int:
    cutoff = now - LOCKOUT_WINDOW_SECONDS
    c.execute("DELETE FROM login_attempts WHERE ts < ?", (cutoff,))
    row = c.execute("SELECT COUNT(*) FROM login_attempts WHERE key = ? AND ts >= ?", (key, cutoff)).fetchone()
    return int(row[0]) if row else 0


def _purge_expired_sessions(c, now: float) -> None:
    c.execute("DELETE FROM sessions WHERE expires <= ?", (now,))


def login_with_meta(name: str, password: str, client_key: str = "") -> dict[str, Any] | None:
    """Authenticate user; return session dict {token, csrf, name, role, expires} or None."""
    now = time.time()
    user_key = f"user:{(name or '').strip().lower()}"
    ip_key = f"ip:{client_key}" if client_key else ""
    with closing(db()) as c, c:
        _purge_expired_sessions(c, now)
        if _recent_failures(c, user_key, now) >= LOCKOUT_MAX_ATTEMPTS:
            return None
        if ip_key and _recent_failures(c, ip_key, now) >= LOCKOUT_MAX_ATTEMPTS * 3:
            return None
        row = c.execute(
            "SELECT name, role, salt, pw, algo, disabled FROM users WHERE name = ?",
            ((name or "").strip(),),
        ).fetchone()
        if row and row[5]:
            # Disabled account — still burn scrypt time to avoid enumeration
            _verify_password(password or "", b"0" * 16, b"", "scrypt")
            c.execute("INSERT INTO login_attempts (key, ts) VALUES (?, ?)", (user_key, now))
            return None
        ok = False
        if row:
            ok = _verify_password(password or "", row[2], row[3], row[4] or "scrypt")
        else:
            # Constant-work dummy hash verification for non-existent usernames
            _verify_password(password or "", b"0" * 16, b"", "scrypt")
        if not ok:
            c.execute("INSERT INTO login_attempts (key, ts) VALUES (?, ?)", (user_key, now))
            if ip_key:
                c.execute("INSERT INTO login_attempts (key, ts) VALUES (?, ?)", (ip_key, now))
            return None
        # Clear failures for this username upon successful login
        c.execute("DELETE FROM login_attempts WHERE key = ?", (user_key,))
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        ttl = float(os.environ.get("NEXUS_SESSION_TTL", 3600))
        expires = now + ttl
        c.execute(
            "INSERT INTO sessions (token, name, expires, created_at, csrf) VALUES (?,?,?,?,?)",
            (digest(token), row[0], expires, now, csrf),
        )
        return {"token": token, "csrf": csrf, "name": row[0], "role": row[1], "expires": expires}


def login(name: str, password: str) -> str | None:
    """Backward-compatible login returning only the raw session token (or None)."""
    res = login_with_meta(name, password)
    return res["token"] if res else None


def user(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    now = time.time()
    with closing(db()) as c:
        row = c.execute(
            """
            SELECT u.name, u.role, s.csrf, s.expires
            FROM sessions s
            JOIN users u ON u.name = s.name
            WHERE s.token = ? AND s.expires > ? AND u.disabled = 0
            """,
            (digest(token), now),
        ).fetchone()
    if not row:
        return None
    return {"name": row[0], "role": row[1], "csrf": row[2], "expires": row[3]}


def logout(token: str | None) -> None:
    if not token:
        return
    with closing(db()) as c, c:
        c.execute("DELETE FROM sessions WHERE token = ?", (digest(token),))


def revoke_user_sessions(name: str) -> None:
    with closing(db()) as c, c:
        c.execute("DELETE FROM sessions WHERE name = ?", (name,))


def set_user_disabled(name: str, disabled: bool) -> bool:
    with closing(db()) as c, c:
        cur = c.execute("UPDATE users SET disabled = ? WHERE name = ?", (1 if disabled else 0, name))
        if disabled:
            c.execute("DELETE FROM sessions WHERE name = ?", (name,))
        return cur.rowcount > 0


def set_user_role(name: str, role: str) -> bool:
    if role not in VALID_ROLES:
        raise ValueError(f"role must be one of: {', '.join(VALID_ROLES)}")
    with closing(db()) as c, c:
        cur = c.execute("UPDATE users SET role = ? WHERE name = ?", (role, name))
        return cur.rowcount > 0


def can_approve(role: str) -> bool:
    return role in ("approver", "admin")


def can_request_changes(role: str) -> bool:
    return role in ("reviewer", "approver", "admin")


def can_view_all(role: str) -> bool:
    return role in ("admin", "approver", "reviewer")


if __name__ == "__main__":
    import getpass

    if len(sys.argv) < 3:
        print("Usage: python backend/auth.py <username> <admin|approver|reviewer|user>")
        sys.exit(1)
    username, role_arg = sys.argv[1], sys.argv[2]
    pw = getpass.getpass("Password (12+ chars): ")
    info = add_user(username, pw, role_arg)
    print(f"Account created: {info['name']} ({info['role']}, hash={info['algo']})")
