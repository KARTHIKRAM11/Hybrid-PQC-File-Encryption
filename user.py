import sqlite3
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime
from user_store import DB_PATH, init_db


# ── internal helper ───────────────────────────────────────────────────────────
def _hash_password(password: str, salt: str) -> str:
    """
    Derive a password hash using PBKDF2-HMAC-SHA256.
    260,000 iterations meets OWASP 2024 recommendation.
    Returns hex string.
    """
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations=260000
    )
    return key.hex()


# ── public API ────────────────────────────────────────────────────────────────
def register_user(username: str, password: str) -> dict:
    """
    Register a new user.
    Returns {"status": "ok", "user_id": ..., "username": ...}
         or {"status": "error", "message": ...}
    """
    init_db()

    if not username or not password:
        return {"status": "error", "message": "Username and password are required."}

    if len(password) < 6:
        return {"status": "error", "message": "Password must be at least 6 characters."}

    user_id    = str(uuid.uuid4())
    salt       = secrets.token_hex(32)          # 256-bit random salt
    pw_hash    = _hash_password(password, salt)
    created_at = datetime.utcnow().isoformat()

    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "INSERT INTO users (user_id, username, password_hash, salt, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (user_id, username, pw_hash, salt, created_at)
        )
        conn.commit()
        print(f"[User] Registered: {username} ({user_id})")
        return {"status": "ok", "user_id": user_id, "username": username}

    except sqlite3.IntegrityError:
        return {"status": "error", "message": f"Username '{username}' is already taken."}
    finally:
        conn.close()


def login_user(username: str, password: str) -> dict:
    """
    Verify credentials.
    Returns {"status": "ok", "user_id": ..., "username": ...}
         or {"status": "error", "message": ...}
    """
    init_db()

    conn = sqlite3.connect(DB_PATH)
    row  = conn.execute(
        "SELECT user_id, password_hash, salt FROM users WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if not row:
        return {"status": "error", "message": "User not found."}

    user_id, stored_hash, salt = row
    computed_hash = _hash_password(password, salt)

    # hmac.compare_digest prevents timing attacks
    if hmac.compare_digest(computed_hash, stored_hash):
        print(f"[User] Login success: {username}")
        return {"status": "ok", "user_id": user_id, "username": username}

    return {"status": "error", "message": "Incorrect password."}


def get_user(user_id: str) -> dict | None:
    """
    Fetch a user's profile by user_id.
    Returns dict or None if not found.
    """
    init_db()
    conn = sqlite3.connect(DB_PATH)
    row  = conn.execute(
        "SELECT user_id, username, created_at FROM users WHERE user_id = ?",
        (user_id,)
    ).fetchone()
    conn.close()

    if not row:
        return None
    return {"user_id": row[0], "username": row[1], "created_at": row[2]}


def list_users() -> list:
    """Return all registered users (admin utility)."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT user_id, username, created_at FROM users"
    ).fetchall()
    conn.close()
    return [{"user_id": r[0], "username": r[1], "created_at": r[2]} for r in rows]
