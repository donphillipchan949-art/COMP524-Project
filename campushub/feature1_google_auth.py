"""
Feature 1: Login with Google (Offline OAuth 2.0 / OIDC Prototype)
=================================================================
Simulates Google OAuth 2.0 Authorization Code Flow locally with no internet:
  1. /auth/google/login       -> creates state + nonce, redirects to simulated Google login
  2. /mock-google/login       -> student picks Alice or Bob, receives a temporary auth code
  3. /auth/google/callback    -> validates state, exchanges code for a signed ID token,
                                 verifies the ID token, and creates a secure session (Feature 2)
"""

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from urllib.parse import urlencode

import feature2_session_manager as sessions

CLIENT_ID = "campushub-demo-client"
ISSUER = "https://accounts.google.com"
SIGNING_KEY = secrets.token_bytes(32)  # Runtime key for signing simulated Google ID tokens

# Short-lived in-memory stores for the OAuth handshake
PENDING_STATES = {}  # state -> {"nonce": ..., "expires_at": ...}
AUTH_CODES = {}      # code  -> {"account": ..., "nonce": ..., "expires_at": ...}

# Simulated university Google accounts (matches the assignment example)
DEMO_USERS = {
    "alice": {"sub": "google-101", "email": "alice@university.edu", "name": "Alice"},
    "bob":   {"sub": "google-202", "email": "bob@university.edu",   "name": "Bob"},
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _create_id_token(user, nonce):
    """Simulate Google signing an OIDC ID Token (JWT)."""
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": user["sub"],
        "email": user["email"],
        "name": user["name"],
        "email_verified": True,
        "nonce": nonce,
        "exp": int(time.time()) + 300,
    }).encode())
    sig = _b64(hmac.new(SIGNING_KEY, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def _verify_id_token(token, expected_nonce):
    
    header, payload, sig = token.split(".")
    expected_sig = _b64(
        hmac.new(SIGNING_KEY, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Invalid token signature")

    padded = payload + "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))

    if claims["iss"] != ISSUER or claims["aud"] != CLIENT_ID:
        raise ValueError("Invalid issuer or audience")
    if claims["exp"] < time.time():
        raise ValueError("Token expired")
    if not hmac.compare_digest(claims["nonce"], expected_nonce):
        raise ValueError("Nonce mismatch")
    return claims


def start_google_login():
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    PENDING_STATES[state] = {"nonce": nonce, "expires_at": time.time() + 300}

    params = urlencode({"client_id": CLIENT_ID, "state": state, "nonce": nonce})
    print("[Feature 1] Redirecting user to simulated Google OAuth login...")
    return 302, {"Location": f"/mock-google/login?{params}"}, b""


def show_mock_google_page(query):
    """Step 2a: Display offline Google account picker (Alice or Bob)."""
    state = html.escape(query.get("state", ""))
    nonce = html.escape(query.get("nonce", ""))
    page = f"""<!doctype html><html><body style="font-family:sans-serif;max-width:420px;margin:60px auto;">
      <h2>Sign in with Google (Offline Demo)</h2>
      <p>Choose a student account to authorize <b>CampusHub</b>:</p>
      <form method="POST" action="/mock-google/approve" style="margin-bottom:10px;">
        <input type="hidden" name="state" value="{state}">
        <input type="hidden" name="nonce" value="{nonce}">
        <input type="hidden" name="account" value="alice">
        <button type="submit" style="width:100%;padding:12px;">Alice (alice@university.edu)</button>
      </form>
      <form method="POST" action="/mock-google/approve">
        <input type="hidden" name="state" value="{state}">
        <input type="hidden" name="nonce" value="{nonce}">
        <input type="hidden" name="account" value="bob">
        <button type="submit" style="width:100%;padding:12px;">Bob (bob@university.edu)</button>
      </form>
    </body></html>"""
    return 200, {"Content-Type": "text/html; charset=utf-8"}, page.encode()


def approve_mock_google(form):
    
    account = DEMO_USERS.get(form.get("account", ""))
    state = form.get("state", "")
    nonce = form.get("nonce", "")
    if not account or not state:
        return 400, {"Content-Type": "application/json"}, b'{"error": "Invalid login selection"}'

    code = f"temp-auth-code-{secrets.token_urlsafe(16)}"
    AUTH_CODES[code] = {"account": account, "nonce": nonce, "expires_at": time.time() + 120}

    params = urlencode({"code": code, "state": state})
    print(f"[Feature 1] Simulated Google issued temp code for {account['name']}")
    return 302, {"Location": f"/auth/google/callback?{params}"}, b""


def handle_google_callback(query, cookie_header):
    
    code = query.get("code", "")
    state = query.get("state", "")

    # 1. Verify one-time state (prevents OAuth login CSRF)
    pending = PENDING_STATES.pop(state, None)
    if not pending or time.time() > pending["expires_at"]:
        return 400, {"Content-Type": "application/json"}, b'{"error": "Invalid or expired state"}'

    # 2. Exchange temporary authorization code for an OIDC ID token
    code_data = AUTH_CODES.pop(code, None)
    if not code_data or time.time() > code_data["expires_at"]:
        return 401, {"Content-Type": "application/json"}, b'{"error": "Invalid or expired code"}'

    id_token = _create_id_token(code_data["account"], code_data["nonce"])

    # 3. Validate the ID token
    try:
        claims = _verify_id_token(id_token, expected_nonce=pending["nonce"])
    except ValueError as err:
        return 401, {"Content-Type": "application/json"}, json.dumps({"error": str(err)}).encode()

    # 4. Create secure session & attach hardened cookie
    old_sid = sessions.parse_cookie(cookie_header)
    sid = sessions.create_session(claims, old_sid=old_sid)
    headers = {
        "Location": "/",
        "Set-Cookie": sessions.make_session_cookie(sid),
    }
    print(f"[Feature 1] Login verified for {claims['email']} -> redirecting to /")
    return 302, headers, b""
