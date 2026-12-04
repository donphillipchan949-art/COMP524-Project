"""
Feature 2: Session & Cookie Handling
====================================
Stores active sessions in server memory and issues a hardened cookie:
    Set-Cookie: campushub.sid=<token>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800
"""

import secrets
import time
from http.cookies import SimpleCookie

COOKIE_NAME = "campushub.sid"
SESSION_TIMEOUT = 1800  # 30 minutes (refreshed on activity)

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


def create_session(user, old_sid=None): #Create a new random session ID and store only minimal user info.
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
    print(f"[Feature 2] Created session for {user['email']} (expires in {SESSION_TIMEOUT}s)")
    return sid


def get_and_refresh_session(cookie_header):
  
    sid = parse_cookie(cookie_header)
    if not sid or sid not in SESSIONS:
        return None, None

    session = SESSIONS[sid]
    if time.time() > session["expires_at"]:
        # Session timed out -> delete from memory
        SESSIONS.pop(sid, None)
        print(f"[Feature 2] Session expired for {session['user']['email']}")
        return None, None

    # Sliding expiration: extend by 30 minutes on active request
    session["expires_at"] = time.time() + SESSION_TIMEOUT
    return sid, session


def delete_session(sid):
    
    return SESSIONS.pop(sid, None)


def make_session_cookie(sid):
    
    return (
        f"{COOKIE_NAME}={sid}; HttpOnly; Secure; SameSite=Lax; "
        f"Path=/; Max-Age={SESSION_TIMEOUT}"
    )


def make_expired_cookie():
    
    return (
        f"{COOKIE_NAME}=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; "
        "Max-Age=0; HttpOnly; Secure; SameSite=Lax; Path=/"
    )
