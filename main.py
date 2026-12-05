"""
Run with:
    python main.py
Open in browser:
    http://localhost:5000
"""

import html
import json
import sys
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

# still need 3 and 4
import feature1_google_auth as google_auth
import feature2_session_manager as sessions
import feature5_logout as logout_feature

# Live Terminal Mirror (captures print() & HTTP logs for the bottom webpage box)
TERMINAL_LINES = deque(maxlen=120)


class _TerminalTee:

    def __init__(self, original):
        self._original = original
        self._buf = ""

    def write(self, text):
        self._original.write(text)
        self._buf += text
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.strip():
                TERMINAL_LINES.append(line)
        return len(text)

    def flush(self):
        self._original.flush()


if not isinstance(sys.stdout, _TerminalTee):
    sys.stdout = _TerminalTee(sys.stdout)
if not isinstance(sys.stderr, _TerminalTee):
    sys.stderr = _TerminalTee(sys.stderr)


try:
    import feature3_notes  # Partner: Notes CRUD (/api/notes)
except ImportError:
    feature3_notes = None

try:
    import feature4_csrf   # Partner: CSRF protection (GET /csrf & verify_csrf)
except ImportError:
    feature4_csrf = None


def render_home_page(user):
    """Demo UI"""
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
          <button onclick="callApi('/me')">Verify /me </button>
          <button onclick="callApi('/api/notes')">Verify /api/notes </button>
        """

    page = f"""<!doctype html><html><body style="font-family:sans-serif;max-width:760px;margin:32px auto;padding:0 16px;line-height:1.6;">
      <h1>CampusHub Security Prototype</h1>
      {body}

      <pre id="out" style="background:#1e293b;color:#f8fafc;padding:12px;border-radius:6px;overflow-x:auto;">HTTP response.</pre>

      <div style="margin-top:24px;border:1px solid #334155;border-radius:8px;overflow:hidden;background:#0f172a;color:#e2e8f0;">
        <div style="display:flex;justify-content:space-between;align-items:center;padding:8px 12px;background:#1e293b;border-bottom:1px solid #334155;font-size:13px;">
          <b>Server Terminal Output (Live)</b>
          <button onclick="clearTerminal()" style="background:#334155;color:#f8fafc;border:none;border-radius:4px;padding:4px 10px;cursor:pointer;font-size:12px;">Clear</button>
        </div>
        <pre id="term" style="margin:0;padding:12px;height:210px;overflow-y:auto;font-family:monospace;font-size:12px;line-height:1.5;white-space:pre-wrap;"></pre>
      </div>

      <script>
        async function refreshTerminal() {{
          try {{
            const r = await fetch("/demo/logs");
            if (!r.ok) return;
            const data = await r.json();
            const el = document.getElementById("term");
            const nextText = data.lines.join("\\n") || "(Waiting for server output...)";
            if (el.textContent !== nextText) {{
              el.textContent = nextText;
              el.scrollTop = el.scrollHeight;
            }}
          }} catch (_) {{}}
        }}

        async function clearTerminal() {{
          await fetch("/demo/logs/clear", {{ method: "POST" }});
          refreshTerminal();
        }}

        async function callApi(path) {{
          const r = await fetch(path);
          document.getElementById("out").textContent = "HTTP " + r.status + "\\n" + await r.text();
          refreshTerminal();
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

        refreshTerminal();
        setInterval(refreshTerminal, 1000);
      </script>
    </body></html>"""
    return 200, {"Content-Type": "text/html; charset=utf-8"}, page.encode()


class CampusHubHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        if self.path.startswith("/demo/logs"):
            return
        super().log_message(format, *args)

    def _route(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        headers = {k.lower(): v for k, v in self.headers.items()}
        cookie_header = headers.get("cookie", "")

        if self.command == "GET" and path == "/demo/logs":
            self._send(200, {"Content-Type": "application/json"}, json.dumps({"lines": list(TERMINAL_LINES)}).encode())
            return
        if self.command == "POST" and path == "/demo/logs/clear":
            TERMINAL_LINES.clear()
            self._send(200, {"Content-Type": "application/json"}, b'{"cleared": true}')
            return

        length = int(headers.get("content-length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b""
        form = {k: v[0] for k, v in parse_qs(raw_body.decode("utf-8", errors="ignore")).items()}

        sid, session = sessions.get_and_refresh_session(cookie_header)
        user = session["user"] if session else None

        verify_csrf = getattr(feature4_csrf, "verify_csrf", None) if feature4_csrf else None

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

        # Logout & Session Destruction
        elif self.command == "POST" and path in ("/auth/logout", "/logout"):
            status, resp_headers, body = logout_feature.handle_logout(
                cookie_header, headers, session=session, verify_csrf=verify_csrf
            )

        elif self.command == "GET" and path == "/me":
            if not user:
                status, resp_headers, body = 401, {"Content-Type": "application/json"}, b'{"error": "Unauthorized"}'
            else:
                status = 200
                resp_headers = {"Content-Type": "application/json"}
                body = json.dumps({"authenticated": True, "user": user}).encode()

        # Feature 4 CSRF still need: GET /csrf
        elif self.command == "GET" and path == "/csrf":
            if not session:
                status, resp_headers, body = 401, {"Content-Type": "application/json"}, b'{"error": "Unauthorized"}'
            elif feature4_csrf and hasattr(feature4_csrf, "handle_get_csrf"):
                status, resp_headers, body = feature4_csrf.handle_get_csrf(session)
            else:
                status, resp_headers, body = 501, {"Content-Type": "application/json"}, b'{"message": "Partner feature4_csrf.py not added yet"}'

        # Feature 3 Notes still need: /api/notes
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

        if "Set-Cookie" not in resp_headers and sid:
            resp_headers["Set-Cookie"] = sessions.make_session_cookie(sid)

        self._send(status, resp_headers, body)

    def _send(self, status, resp_headers, body):
        # Security headers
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
