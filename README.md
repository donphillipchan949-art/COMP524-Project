# CampusHub — Simple Offline Python Prototype



## Run for Your Class Presentation

```bash
python main.py
```

Open `http://localhost:5000` in your browser:
1. Click **Verify `/me` returns 401** and **Verify `/api/notes` returns 401**.
2. Click **Login with Google** and pick **Alice** (or **Bob**) on the offline Google OAuth screen.
3. Show your terminal logs and browser DevTools (`Application -> Cookies -> campushub.sid` with `HttpOnly`, `Secure`, `SameSite=Lax`, `Max-Age=900`) and point out `document.cookie` is empty.
4. Click **Test GET `/me`** to show the authenticated user and refreshed session.
5. Click **Logout**, then click **Verify `/me` returns 401** and **Verify `/api/notes` returns 401** to show the session is destroyed.

## Files

- `main.py` — Built-in HTTP server, security headers, routing, and partner slots.
- `feature1_google_auth.py` — **Feature 1**: Offline Google OAuth 2.0 flow + signed ID token verification.
- `feature2_session_manager.py` — **Feature 2**: In-memory sessions, hardened `campushub.sid` cookie, and 15-minute sliding refresh.
- `feature5_logout.py` — **Feature 5**: Deletes session from memory and expires cookie (`Max-Age=0`).

## Dropping In Your Partner's Files (Features 3 & 4)

Place `feature3_notes.py` and `feature4_csrf.py` in the same folder as `main.py`:
- **`feature3_notes.py`**: define `handle_notes(method, path, raw_body, user, session, headers, verify_csrf)` returning `(status, headers_dict, body_bytes)`. Use `user["sub"]` as the note's owner ID.
- **`feature4_csrf.py`**: define `handle_get_csrf(session)` returning `(200, {"Content-Type": "application/json"}, b'{"csrfToken": "..."}')` and `verify_csrf(session, headers) -> bool` checking `headers.get("x-csrf-token")`.
