"""
Feature 2: Session & Cookie Handling

"""

import secrets
import time
from http.cookies import SimpleCookie

COOKIE_NAME = "campushub.sid"
SESSION_TIMEOUT = 900  # 15 minutes (refreshed on activity)

# In-memory session store: { session_id: {"user": {...}, "expires_at": timestamp} }
SESSIONS = {}


def parse_cookie(cookie_header):
    """Read campushub.sid from the browser's Cookie header."""
    if not cookie_header:
        return None
    jar = SimpleCookie()
    try:
        jar.load(cookie_header)
    except Exception:
        return None
    return jar[COOKIE_NAME].value if COOKIE_NAME in jar else None


def create_session(user, old_sid=None):
    """Create a new random session ID and store only minimal user info."""
    if old_sid:
        SESSIONS.pop(old_sid, None)  # Prevent session fixation

    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = {
        "user": {
            "sub": user["sub"],
            "email": user["email"],
            "name": user["name"],
        },
        "expires_at": time.time() + SESSION_TIMEOUT,
        "csrf_token": None,  # Ready for Partner Feature 4 (CSRF)
    }
    print(f"Created session for {user['email']} (expires in {SESSION_TIMEOUT}s)")
    return sid


def get_and_refresh_session(cookie_header):
    """
    Validate the session cookie and refresh its 15-minute timer on activity.
    Returns (sid, session_dict) or (None, None) if missing/expired.
    """
    sid = parse_cookie(cookie_header)
    if not sid or sid not in SESSIONS:
        return None, None

    session = SESSIONS[sid]
    if time.time() > session["expires_at"]:
        # Session timed out -> delete from memory
        SESSIONS.pop(sid, None)
        print(f"[Feature 2] Session expired for {session['user']['email']}")
        return None, None

    # Sliding expiration: extend by 15 minutes on active request
    session["expires_at"] = time.time() + SESSION_TIMEOUT
    return sid, session


def delete_session(sid):
    """Delete a session from memory (called by Feature 5: Logout)."""
    return SESSIONS.pop(sid, None)


def make_session_cookie(sid):
    """Build the hardened Set-Cookie header."""
    return (
        f"{COOKIE_NAME}={sid}; HttpOnly; Secure; SameSite=Lax; "
        f"Path=/; Max-Age={SESSION_TIMEOUT}"
    )


def make_expired_cookie():
    """Build an expired Set-Cookie header to clear the browser cookie."""
    return (
        f"{COOKIE_NAME}=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; "
        "Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/"
    )
