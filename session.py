import secrets
from datetime import datetime, timedelta

# In-memory session store: { token -> { user_id, username, expires_at } }
_sessions: dict = {}

SESSION_DURATION_MINUTES = 60


def create_session(user_id: str, username: str) -> str:
    """
    Create a session token for a logged-in user.
    Returns the session token string.
    """
    token      = secrets.token_hex(32)           # 256-bit random token
    expires_at = datetime.utcnow() + timedelta(minutes=SESSION_DURATION_MINUTES)

    _sessions[token] = {
        "user_id":    user_id,
        "username":   username,
        "expires_at": expires_at
    }
    print(f"[Session] Created for {username} — expires in {SESSION_DURATION_MINUTES} min")
    return token


def get_session(token: str) -> dict | None:
    """
    Validate a session token.
    Returns { user_id, username } if valid, None if expired or not found.
    """
    session = _sessions.get(token)

    if not session:
        return None

    if datetime.utcnow() > session["expires_at"]:
        del _sessions[token]
        print("[Session] Expired — please log in again.")
        return None

    return {"user_id": session["user_id"], "username": session["username"]}


def destroy_session(token: str) -> None:
    """Log out — remove the session token."""
    if token in _sessions:
        username = _sessions[token]["username"]
        del _sessions[token]
        print(f"[Session] Logged out: {username}")
