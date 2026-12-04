"""
Run with:
    python main.py
Open in browser:
    http://localhost:5000

5-Feature Structure:
  - Feature 1 (done):     feature1_google_auth.py      (Offline Google OAuth 2.0 / OIDC)
  - Feature 2 (done):     feature2_session_manager.py  (Hardened Cookies & 30-min Sliding Timeout)
  - Feature 3 (need to do): feature3_notes.py            (Notes CRUD — drop into this folder)
  - Feature 4 (need to do): feature4_csrf.py             (CSRF Tokens — drop into this folder)
  - Feature 5 (done):     feature5_logout.py           (Logout & Session Destruction)
"""

import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

# Features 1, 2, and 5 (Implemented)
import feature1_google_auth as google_auth
import feature2_session_manager as sessions
import feature5_logout as logout_feature


try:
    import feature3_notes  
except ImportError:
    feature3_notes = None

try:
    import feature4_csrf   
except ImportError:
    feature4_csrf = None


def render_home_page(user):
   
    if user:
        name = html.escape(user["name"])
        email = html.escape(user["email"])
        sub = html.escape(user["sub"])
        body = f"""
          <h2>Signed in as {name} ({email})</h2>
          <p>Google User ID: <code>{sub}</code></p>
          <button onclick="callApi('/me')">Test GET /me</button>
          <button onclick="callApi('/api/notes')">Test GET /api/notes</button>
          <button onclick="doLogout()">Logout</button>
        """
    else:
        body = """
          <h2>Not Logged In</h2>
          <a href="/auth/google/login"><button>Login with Google</button></a>
          <button onclick="callApi('/me')">Verify /me returns 401</button>
          <button onclick="callApi('/api/notes')">Verify /api/notes returns 401</button>
        """

    page = f"""<!doctype html><html><body style="font-family:sans-serif;max-width:640px;margin:48px auto;line-height:1.6;">
      <h1>CampusHub</h1>
      {body}
      <p style="margin-top:20px;"><code>document.cookie</code> in JavaScript: <b id="c"></b> (empty because cookie is <code>HttpOnly</code>)</p>
      <pre id="out" style="background:#111;color:#eee;padding:12px;border-radius:6px;">Click a button above to see the HTTP response.</pre>
      <script>
        document.getElementById("c").textContent = JSON.stringify(document.cookie);
        async function callApi(path) {{
          const r = await fetch(path);
          document.getElementById("out").textContent = "HTTP " + r.status + "\\n" + await r.text();
        }}
        async function doLogout() {{
          const headers = {{}};
          try {{
            const c = await fetch("/csrf");
            if (c.ok) {{ const d = await c.json(); if (d.csrfToken) headers["x-csrf-token"] = d.csrfToken; }}
          }} catch (_) {{}}
          await fetch("/auth/logout", {{ method: "POST", headers }});
          location.reload();
        }}
      </script>
    </body></html>"""
    return 200, {"Content-Type": "text/html; charset=utf-8"}, page.encode()


class CampusHubHandler(BaseHTTPRequestHandler):
    def _route(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        headers = {k.lower(): v for k, v in self.headers.items()}
        cookie_header = headers.get("cookie", "")

        length = int(headers.get("content-length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b""
        form = {k: v[0] for k, v in parse_qs(raw_body.decode("utf-8", errors="ignore")).items()}

        # Feature 2: Load & refresh sliding 30-min session on every request
        sid, session = sessions.get_and_refresh_session(cookie_header)
        user = session["user"] if session else None

        # Optional CSRF verifier from Partner Feature 4
        verify_csrf = getattr(feature4_csrf, "verify_csrf", None) if feature4_csrf else None

        # ---- Route to the 5 feature modules ----
        if self.command == "GET" and path == "/":
            status, resp_headers, body = render_home_page(user)

        # Feature 1: Login with Google (offline simulated OAuth 2.0)
        elif self.command == "GET" and path == "/auth/google/login":
            status, resp_headers, body = google_auth.start_google_login()
        elif self.command == "GET" and path == "/mock-google/login":
            status, resp_headers, body = google_auth.show_mock_google_page(query)
        elif self.command == "POST" and path == "/mock-google/approve":
            status, resp_headers, body = google_auth.approve_mock_google(form)
        elif self.command == "GET" and path == "/auth/google/callback":
            status, resp_headers, body = google_auth.handle_google_callback(query, cookie_header)

        # Feature 5: Logout & Session Destruction
        elif self.command == "POST" and path in ("/auth/logout", "/logout"):
            status, resp_headers, body = logout_feature.handle_logout(
                cookie_header, headers, session=session, verify_csrf=verify_csrf
            )

        # Feature 2: Protected /me endpoint (returns 401 after logout or expiry)
        elif self.command == "GET" and path == "/me":
            if not user:
                status, resp_headers, body = 401, {"Content-Type": "application/json"}, b'{"error": "Unauthorized"}'
            else:
                status = 200
                resp_headers = {"Content-Type": "application/json"}
                body = json.dumps({"authenticated": True, "user": user}).encode()

        # Feature 4 (Partner Slot): GET /csrf
        elif self.command == "GET" and path == "/csrf":
            if not session:
                status, resp_headers, body = 401, {"Content-Type": "application/json"}, b'{"error": "Unauthorized"}'
            elif feature4_csrf and hasattr(feature4_csrf, "handle_get_csrf"):
                status, resp_headers, body = feature4_csrf.handle_get_csrf(session)
            else:
                status, resp_headers, body = 501, {"Content-Type": "application/json"}, b'{"message": "Partner feature4_csrf.py not added yet"}'

        # Feature 3 (Partner Slot): /api/notes
        elif path == "/api/notes" or path.startswith("/api/notes/"):
            if not user:
                status, resp_headers, body = 401, {"Content-Type": "application/json"}, b'{"error": "Unauthorized"}'
            elif feature3_notes and hasattr(feature3_notes, "handle_notes"):
                status, resp_headers, body = feature3_notes.handle_notes(
                    self.command, path, raw_body, user, session, headers, verify_csrf
                )
            else:
                msg = json.dumps({"message": "Authenticated! Add partner feature3_notes.py", "owner_id": user["sub"]})
                status, resp_headers, body = 501, {"Content-Type": "application/json"}, msg.encode()

        else:
            status, resp_headers, body = 404, {"Content-Type": "application/json"}, b'{"error": "Not Found"}'

        # Feature 2: Refresh cookie Max-Age on active requests (unless login/logout already set it)
        if "Set-Cookie" not in resp_headers and sid:
            resp_headers["Set-Cookie"] = sessions.make_session_cookie(sid)

        # Standard security headers
        resp_headers["X-Frame-Options"] = "DENY"
        resp_headers["X-Content-Type-Options"] = "nosniff"
        resp_headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        resp_headers["Cache-Control"] = "no-store"

        self.send_response(status)
        for k, v in resp_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):    self._route()
    def do_POST(self):   self._route()
    def do_PUT(self):    self._route()
    def do_DELETE(self): self._route()


if __name__ == "__main__":
    print("CampusHub running at http://localhost:5000  (Press Ctrl+C to stop)")
    HTTPServer(("localhost", 5000), CampusHubHandler).serve_forever()
