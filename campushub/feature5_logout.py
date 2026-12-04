"""
Feature 5: Logout and Session Destruction
=========================================
When the user logs out:
  1. Deletes the session from server memory.
  2. Sends an expired campushub.sid cookie (Max-Age=0) to the browser.
  3. Subsequent requests to /me or /api/notes return 401 Unauthorized.
"""

import json
from urllib.parse import urlparse

import feature2_session_manager as sessions


def handle_logout(cookie_header, headers, session=None, verify_csrf=None):
    # origin check
    origin = headers.get("origin")
    host = headers.get("host", "")
    if origin and urlparse(origin).netloc != host:
        return 403, {"Content-Type": "application/json"}, b'{"error": "Cross-origin logout rejected"}'

    # Automatically enforce Partner Feature 4 (CSRF) once plugged into main.py
    if verify_csrf is not None and not verify_csrf(session, headers):
        return 403, {"Content-Type": "application/json"}, b'{"error": "Invalid CSRF token"}'

    # 1. Remove session from server-side memory
    sid = sessions.parse_cookie(cookie_header)
    removed = sessions.delete_session(sid)
    if removed:
        print(f"[Feature 5] Logged out {removed['user']['email']} (session deleted from memory)")

    # 2. Send expired cookie back to the browser
    resp_headers = {
        "Content-Type": "application/json",
        "Set-Cookie": sessions.make_expired_cookie(),
    }
    body = json.dumps({"message": "Logged out. Session destroyed."}).encode()
    return 200, resp_headers, body
