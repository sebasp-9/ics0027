# Secure Password Manager

## 1 Introduction

This project is a web-based password manager built for ICS0027 Web Application Security at Tallinn University of Technology [1]. A registered user can create, view, reveal, edit, and delete saved website logins through a browser over HTTPS. The main goal is to protect stored credentials both in transit and at rest, while defending against common web vulnerabilities such as broken access control, cryptographic failures, SQL injection, cross-site scripting (XSS), cross-site request forgery (CSRF), clickjacking, and unsafe error handling [1], [2].

The application is implemented with Python, Flask, SQLite (`sqlite3`), Argon2id (`argon2-cffi`), and AES-256-GCM (`cryptography`), without client-side JavaScript or external browser libraries [3], [4], [5]. Keeping the feature set focused on single-user login storage makes every route, SQL query, encryption call, and HTTP header straightforward to inspect and test. Folders, sharing, browser extensions, password history, and master-password recovery are outside the scope of this project.

The application, automated security test suite, and local Docker HTTPS setup are complete and working. All 14 automated unit tests pass using the real hashing and encryption libraries, and live Docker HTTPS, container persistence, and manual Brave browser checks were recorded on 14 November 2026 [3]. This report describes the architecture and implementation, maps the main threats to OWASP Top 10:2025, summarizes the security tests and results, discusses remaining limitations, and outlines the main lessons learned.

## 2 Implementation

The application is organized into `app.py` (routes, server-side sessions, parameterized SQLite queries, input validation, security headers, generic error handling, and JSON audit logging), `crypto.py` (Argon2id password hashing, key derivation, and AES-256-GCM encryption), five Jinja2 HTML templates, and one CSS file [3].

### 2.1 Architecture, trust boundaries, and storage

The browser sends regular HTML form requests to a single Flask process over HTTPS. All security checks (authentication, session checks, CSRF verification, input validation, item ownership checks, and encryption or decryption) happen on the server. Figure 1 shows the components and the two main trust boundaries.

```mermaid
flowchart TD
    B["Browser (Untrusted): HTML forms and vault_session cookie"]
    A["Flask application (Trusted): validation, auth, ownership, Argon2id & AES-256-GCM"]
    S["Server memory: session ID to user_id, vault key, CSRF token"]
    D[("SQLite database (Assumed stealable): users, hashes, salts, nonces, ciphertexts")]
    B -->|"Trust boundary 1: HTTPS (TLS)"| A
    A <--> S
    A -->|"Trust boundary 2: Parameterized SQL & AES-256-GCM BLOBs"| D
```

Figure 1. Application components, encryption location, and trust boundaries.

**Trust boundary 1 (Browser to Flask).** Everything coming from the browser is treated as untrusted, because anyone using browser developer tools or a proxy like Burp Suite can change URLs, cookies, hidden fields, and HTML attributes such as `required` or `maxlength`. Because of this, Flask always takes the user's identity from the server-side session and repeats all validation and permission checks on the server.

**Trust boundary 2 (Flask to SQLite).** The SQLite database file (`vault.db`) is treated as storage that could be stolen or copied. SQLite uses two tables with `PRAGMA foreign_keys = ON` enabled on every connection: `users` (`id`, unique `email`, `password_hash`, `kdf_salt`) and `items` (`id`, `user_id` referencing `users.id`, `nonce`, `encrypted_data`). For each saved entry, `title`, `username`, and `password` are turned into JSON and encrypted into `encrypted_data` before being saved. Account emails, password hashes, salts, nonces, encrypted blobs, and item counts are readable in the database file, while plaintext saved logins and encryption keys are never written to disk.

### 2.2 Authentication and cryptographic design

Master passwords and saved logins have different jobs, so they use different cryptographic methods [6], [7]. Master passwords only need to be checked during login, so `app.py` hashes them with Argon2id via `PasswordHasher` from `argon2-cffi` [4], [8]. Saved logins need to be readable again by their owner, so `crypto.py` encrypts them with AES-256-GCM via `AESGCM` from the Python `cryptography` library [5], [9].

When a user registers, the server stores both the Argon2id login hash (which includes its own random salt) and a separate 16-byte random salt (`kdf_salt = os.urandom(16)`). Using two different salts ensures that the stored `password_hash` cannot be used as the vault encryption key if the database leaks. On login, if the submitted email does not exist, `app.py` still runs Argon2id verification against a startup `dummy_hash` and returns the same error message (`Incorrect email or master password.`), so failed logins look and behave consistently [6].

After a valid login, `derive_key()` derives a 32-byte (256-bit) vault key from the master password and `kdf_salt` using raw Argon2id (`time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`) [4], [8]. Every time an item is created or edited, `encrypt_item()` generates a fresh 12-byte random nonce (`os.urandom(12)`) so nonces are never reused under the same key [9]. The owner's integer `user_id` is passed as AES-GCM associated data (`str(user_id).encode()`), tying each ciphertext to its owner. `AESGCM.encrypt()` adds a 16-byte authentication tag; during decryption, if the nonce, ciphertext, tag, or `user_id` has been changed, `AESGCM.decrypt()` raises `InvalidTag`. `read_item()` catches that error, logs `decrypt: failed`, and returns HTTP 400 with no plaintext [5].

The derived 32-byte key stays only in server memory while the user is logged in and is never saved to SQLite or sent to the browser. Because there is no recovery key, a forgotten master password means the saved entries cannot be recovered.

### 2.3 Sessions, access control, and request protection

The browser cookie (`vault_session`) holds only a random 32-byte URL-safe session ID from `secrets.token_urlsafe(32)`. The matching `user_id`, derived vault key, CSRF token, creation time, and last-seen time stay in server memory (`sessions` in `app.py`). Following OWASP session guidelines [10], every response sets `Secure`, `HttpOnly`, and `SameSite=Strict` on the cookie, and `load_session()` rejects plain HTTP requests (`not request.is_secure`) with HTTP 400. Logging in calls `new_session()`, which deletes the old session and issues a new session ID and CSRF token to prevent session fixation. Logging out replaces the session with an unauthenticated one, blocking replay of the old cookie. On every request, `load_session()` removes any session that has been idle for 15 minutes or active for 8 hours.

Every HTML `POST` form (registration, login, logout, creating, revealing, editing, and deleting items) includes a hidden `csrf` token tied to the server-side session [10]. Before any `POST` route runs, `load_session()` compares the submitted token with the stored one using `hmac.compare_digest` and rejects missing or wrong tokens with HTTP 400 while logging `csrf: denied`.

Being logged in does not grant access to every item. Every route that reads, reveals, edits, or deletes an entry calls `owned_item(item_id)`, which runs `SELECT * FROM items WHERE id = ? AND user_id = ?`. If no row matches both IDs, the server logs `item_access: denied` and returns HTTP 404 (`Not Found`) instead of 403, so it does not confirm whether that item ID belongs to another user. `UPDATE` and `DELETE` queries also include `WHERE id = ? AND user_id = ?`.

All SQL queries in `app.py` use parameterized `?` placeholders so user input stays separate from SQL syntax [11], [12]. Only the account `email` reaches SQLite as user text; IDs are bound integers, and vault fields are encrypted binary blobs. Server-side checks validate email format and length (3 to 254 characters), master-password length (12 to 128 characters), item field lengths (1 to 200 characters), and a 32 KiB maximum request size (`MAX_CONTENT_LENGTH`).

To protect against XSS and clickjacking, Jinja2 HTML-escapes rendered variables (`{{ ... }}`) automatically, and every response sets `Content-Security-Policy: default-src 'self'; script-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` [12]. Because the site does not need JavaScript (revealing a password uses a regular `POST` form), `script-src 'none'` blocks script execution as a second layer, while `frame-ancestors 'none'` prevents other sites from framing the pages. Responses also include `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` so browsers and proxies do not cache sensitive pages.

### 2.4 Error handling, logging, and local setup

The global error handler `safe_error()` catches unexpected server errors, logs `server_error: failed`, and returns a generic HTTP 500 message (`Something went wrong. Please try again later.`) without stack traces, SQL errors, or file paths. Expected HTTP errors (400, 404, 413) keep their status codes, and Flask debug mode is disabled (`debug=False`).

Structured audit logs are written as JSON lines through the `vault.audit` logger with five fixed fields: `time` (UTC ISO-8601), `event`, `outcome`, `user_id`, and `source` (`request.remote_addr`). Logged events cover login successes and failures, logouts, item create/view/reveal/edit/delete actions, denied item access, CSRF denials, decryption failures, and unexpected server errors. Form values, passwords, emails, session IDs, derived keys, CSRF tokens, and exception messages are never passed to `audit()`.

For easy setup, `Dockerfile` builds a Python 3.12 image running as a non-root user (`app`, UID 10001), and `compose.yaml` exposes port 5000 only on `127.0.0.1` while saving `/app/instance` in the `vault-data` volume. Flask uses Werkzeug's temporary self-signed certificate (`ssl_context='adhoc'`) for local HTTPS and runs single-threaded (`threaded=False`) so the in-memory `sessions` dictionary is not changed by multiple threads at once. Direct local Python setup is also documented in `README.md` [3].

## 3 Security Analysis

The security check combines a threat model mapped to OWASP Top 10:2025, code review, repeatable automated tests, and live Docker HTTPS and browser checks. Each test result shows how the app handled a specific input rather than claiming that every possible attack is impossible.

### 3.1 Threat model (OWASP Top 10:2025)

The threat model looks at three realistic attacker types across the trust boundaries in Figure 1: (a) a remote user who can register an account, inspect HTML, and send custom HTTPS requests with tools like Burp Suite; (b) a malicious website trying to trigger CSRF or clickjacking against a logged-in user; and (c) an attacker who gets a copy of the SQLite file (`vault.db`) or edits stored rows. Full takeover of the running server host is treated as a known limitation and discussed in Section 3.4.

Table 1 maps these threats to the OWASP Top 10:2025 categories covered in the course [2], together with the controls in place and how they were checked.

Table 1. Threat model mapped to OWASP Top 10:2025.

| OWASP Top 10:2025 | Threat to this application | Implemented control | Verification / status |
|---|---|---|---|
| A01:2025 Broken Access Control | Cross-user vault access (IDOR), unauthenticated access, or forged cross-site POST requests (CSRF) | `@login_required`; `owned_item()` queries `WHERE id = ? AND user_id = ?` returning `404`; per-session CSRF token via `hmac.compare_digest` + `SameSite=Strict` | Verified by automated tests, live HTTPS script, and Brave manual tests |
| A02:2025 Security Misconfiguration | Exposed Flask debugger, plain HTTP, cached secrets, MIME sniffing, root container, committed DB/secrets | `debug=False`; `request.is_secure` check; `Cache-Control: no-store`, `nosniff`, `no-referrer`; non-root Docker UID 10001 on `127.0.0.1`; `.gitignore` excludes DB | Verified by source inspection, unit tests, and Docker build |
| A03:2025 Software Supply Chain Failures | Vulnerable third-party dependencies or compromised client-side CDN scripts | Minimal surface: 3 pinned packages (`Flask`, `argon2-cffi`, `cryptography`) in `requirements.txt`; zero client-side JavaScript or external CDNs | Verified by `requirements.txt` and HTML templates |
| A04:2025 Cryptographic Failures | Offline database theft exposing logins, nonce reuse, hash-as-key reuse, network eavesdropping | Argon2id login hash + separate 16-byte `kdf_salt` key derivation; AES-256-GCM with fresh 12-byte random nonce and `user_id` AAD; HTTPS + `Secure` cookie | Verified by tampering test, live HTTPS check, and code review |
| A05:2025 Injection | SQL injection on login or vault fields; stored XSS / HTML injection in entry titles, usernames, or passwords | Parameterized `?` SQLite queries; encrypted BLOB storage for vault fields; Jinja2 HTML auto-escaping + `Content-Security-Policy: script-src 'none'` | Verified by SQLi/XSS unit tests, live HTTPS script, and Brave test |
| A06:2025 Insecure Design | Client-side control bypass (`maxlength` / `required`), oversized requests, clickjacking (UI redress), default plaintext display | Server-side length and email validation; `MAX_CONTENT_LENGTH = 32 KiB`; `frame-ancestors 'none'`; passwords hidden until POST reveal; keys in server memory only | Verified by validation and size tests, plus header checks |
| A07:2025 Authentication Failures | Session fixation, replay after logout or expiry, cookie theft via XSS, online master-password guessing | `new_session()` rotates session ID on login and clears on logout; 15 min idle / 8 h total expiry; `HttpOnly`, `Secure`, `SameSite=Strict`; `dummy_hash` check | Session and cookie controls verified; throttling & MFA in Section 3.4 |
| A08:2025 Software or Data Integrity Failures | Database ciphertext or metadata tampering to corrupt or forge saved entries | AES-256-GCM 16-byte authentication tag with `user_id` AAD rejects modified ciphertext, nonce, or owner (`InvalidTag` returns HTTP `400`) | Verified by bit-flip test; within-user row replay noted in Section 3.4 |
| A09:2025 Security Logging & Alerting Failures | Missing security audit trail or accidental logging of passwords, vault fields, keys, or tokens | Structured JSON `vault.audit` logs with fixed 5-field schema (`time`, `event`, `outcome`, `user_id`, `source`) across auth, access, CSRF, decrypt, and errors | Verified by `LoggingTests`; external log retention noted in Section 3.4 |
| A10:2025 Mishandling of Exceptional Conditions | Stack trace, file path, or SQL error disclosure on unexpected failure or damaged ciphertext | Global `safe_error()` returns generic HTTP `500` and logs `server_error: failed`; `read_item()` catches `InvalidTag` and returns safe HTTP `400` | Verified by simulated DB error (`OperationalError`) and tampering tests |

### 3.2 Automated test method and results

Automated testing uses Python's `unittest` framework across `tests/test_security.py`, `tests/test_sessions.py`, and `tests/test_logging.py` [3]. Each test creates a fresh temporary SQLite database and registers two sample accounts (`alice@example.test` and `bob@example.test`), running the real Argon2id and AES-256-GCM code with no mocks. All 14 automated tests pass (raw output is saved in `docs/security-test-results.txt`). Table 2 lists the attack vectors tested, the defences, and the results.

Table 2. Automated and manual security test cases, mitigations, and observed results.

| Threat | Attack attempted | Mitigation | Observed result |
|---|---|---|---|
| SQL injection | Submit `' OR 1=1 --`, `alice@example.test' --`, and `'; DROP TABLE users; --` as login email with valid master password | Parameterized SQLite queries (`?` placeholders) in `app.py` | Login denied (`200`); `users` table count unchanged |
| Vault-data round-trip | Save, edit, reveal, and delete `Robert'); DROP TABLE items; --` and `' OR 1=1 --` in vault fields | Vault fields serialized as JSON and encrypted with AES-256-GCM before SQL storage | Stored and shown as literal text; edit and delete succeed |
| Stored XSS | Store `<script>alert("demo")</script>` in `title`, `username`, and `password` | Jinja2 auto-escaping and `Content-Security-Policy` (`script-src 'none'`) | Escaped as `&lt;script&gt;` across list, view, edit, and reveal; CSP present; no popup in Brave |
| Cross-user access (IDOR) | Bob requests Alice's view/edit (`GET`) and reveal/edit/delete (`POST`) routes | `owned_item()` enforces `WHERE id = ? AND user_id = ?` and aborts with `404` | All cross-user requests return `404`; Alice's entry is unchanged |
| CSRF | Send `POST` requests with missing, foreign (Bob's), or DevTools-altered token across all 7 `POST` routes | Per-session token verified via `hmac.compare_digest` in `load_session()`, plus `SameSite=Strict` | Rejected with `400`; no account or item changes occur |
| Input validation | Submit empty or 201-character title; send a 40 KB request body | Server length checks (`1..200` chars) and `MAX_CONTENT_LENGTH = 32 * 1024` | Invalid item rejected with form error; oversized body returns `413` |
| Ciphertext tampering | Flip one bit of `encrypted_data` in SQLite and request `/reveal` | AES-256-GCM tag verification in `decrypt_item()` with `user_id` AAD | Returns `400` without plaintext or traceback; logs `decrypt: failed` |
| Session security | Check ID rotation on login, replay logged-out cookie, exceed 15 min idle / 8 h total expiry, inspect flags, request `http://` | `new_session()` and `load_session()` manage rotation/expiry; `protect_response()` sets cookie flags | Old/expired sessions redirect (`302`) to `/login`; flags present; plain HTTP returns `400` |
| Errors and logging | Trigger actions and denials with secret markers; simulate `OperationalError` with `'SECRET database path'` | `safe_error()` returns generic `500`; `audit()` emits fixed JSON keys only | Generic `500` returned; secret markers, passwords, emails, tokens, and exception text absent from logs |

### 3.3 Live Docker, HTTPS, and browser evidence

On 14 November 2026, the Docker container was built and started (`docker compose up --build`) and tested against `https://127.0.0.1:5000` with `tests/verify_https.py`, a standalone HTTPS test script using two separate cookie jars (`docs/TEST_RESULTS.md`) [3]. Registration, login, creating/revealing/editing/deleting items, SQL-injection login denial (HTTP 200 with generic error), forged CSRF token rejection (HTTP 400), and cross-user read/reveal/edit/delete denial (HTTP 404) all passed. Stopping and recreating the container without `--volumes` kept the SQLite database intact and allowed the saved entry to be decrypted after logging in again.

Manual testing in Brave on the same date confirmed that saving `<script>alert("demo")</script>` as an entry title displayed literal text on both the vault list and item view pages without running any script. Opening that entry's view and `/edit` URLs from a second account in a private window returned `Not Found` (404). Changing the hidden `csrf` field to `wrong` in browser developer tools before submitting the add-entry form returned HTTP 400 and created no entry. After deleting the entry and logging out, opening its URL showed `Not Found` and opening `/items` redirected to `/login`, while the JSON audit logs contained no secrets.

### 3.4 Remaining limitations and possible improvements

Because this is a local course project, several limitations remain before it could be used in production:

1. **Login throttling, MFA, and duplicate registration checks:** The login route has no rate limiting or lockout, and optional multi-factor authentication (TOTP) is not implemented (MFA is optional in the project instructions [1]). Also, the registration page tells the user if an email is already registered. In production, login throttling, optional TOTP MFA, and a more careful registration flow should be added.
2. **Server-side encryption trust model and same-user replay:** AES-256-GCM protects stored entries if `vault.db` is stolen, but the running server holds active vault keys in memory and handles plaintext during requests, so an attacker who takes over the live server could read active sessions. In addition, because associated data currently includes only `user_id` and not `item_id`, an attacker who can modify the SQLite file could swap one of a user's encrypted entries with another valid ciphertext from the same user. Including `item_id` (or a unique record ID) in the associated data would prevent this.
3. **Single-process sessions, local TLS, and log storage:** Sessions are stored in Python process memory, clear on restart, and are created on anonymous `GET` requests (which would need a cap or rate limit on a public server). Removing a session drops the Python reference without guaranteeing that memory bytes are immediately overwritten. Local HTTPS uses a temporary self-signed certificate rather than a trusted certificate behind a reverse proxy with HSTS, and JSON audit logs go only to standard output instead of a separate persistent log store.

## 4 Conclusion

This project produced a working local web-based password manager that covers the ICS0027 security requirements: Argon2id master-password hashing and separate-salt key derivation, AES-256-GCM server-side vault encryption, server-side sessions with fixation and expiry checks, session-bound CSRF tokens, per-user item ownership checks, parameterized SQLite queries, HTML escaping with `script-src 'none'` and `frame-ancestors 'none'` CSP, generic error handling, and fixed-field JSON audit logging. All 14 automated tests pass, backed up by recorded Docker HTTPS, persistence, and manual browser checks.

The main lesson from building and testing the app is that different security controls protect different boundaries. TLS protects traffic on the network but does not stop SQL injection; parameterized queries protect SQL syntax but do not stop cross-user IDOR; logging in does not replace ownership checks; CSRF tokens protect form submissions while `frame-ancestors 'none'` blocks clickjacking; and database encryption protects a stolen database file without making a compromised server safe.

Keeping the design small and avoiding JavaScript made the code easier to review and let `script-src 'none'` work cleanly. One practical issue during testing on Windows was that temporary SQLite files could not be deleted after tests because Python's `sqlite3` context manager commits or rolls back transactions without closing the file handle; wrapping test connections in `contextlib.closing()` fixed this cleanly [11]. Writing a separate HTTPS check (`tests/verify_https.py`) was also useful for testing real TLS and Docker volume persistence outside Flask's test client. For a real deployment, the next priorities would be login rate limiting, binding `item_id` into AES-GCM associated data, a reverse proxy with a trusted TLS certificate and HSTS, and persistent external audit logs.

## References

[1] A. Ghasempour, *ICS0027 Web Application Security Project Instructions*, autumn 2026/2027, Tallinn University of Technology.

[2] OWASP Foundation, *OWASP Top 10:2025: The Ten Most Critical Web Application Security Risks*, 2025. https://owasp.org/Top10/

[3] S. Parra Pinto, *Secure Password Manager*, ICS0027 repository. https://github.com/sebasp-9/ics0027 (Code: `app.py`, `crypto.py`; verification: `tests/`, `docs/`).

[4] `argon2-cffi` Project, *API Reference*, version 25.1.0. https://argon2-cffi.readthedocs.io/en/stable/api.html

[5] Python Cryptographic Authority, *Authenticated encryption (AESGCM)*, `cryptography` 48.0.1 documentation. https://cryptography.io/en/latest/hazmat/primitives/aead/

[6] OWASP Foundation, *Password Storage Cheat Sheet* and *Authentication Cheat Sheet*, OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

[7] OWASP Foundation, *Cryptographic Storage Cheat Sheet*, OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html

[8] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, RFC 9106, IETF, Sept. 2021. https://datatracker.ietf.org/doc/html/rfc9106

[9] M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST Special Publication 800-38D, Nov. 2007. https://csrc.nist.gov/publications/detail/sp/800-38d/final

[10] OWASP Foundation, *Session Management Cheat Sheet* and *Cross-Site Request Forgery Prevention Cheat Sheet*, OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

[11] Python Software Foundation, *sqlite3: DB-API 2.0 interface for SQLite databases*, Python 3.12 documentation. https://docs.python.org/3.12/library/sqlite3.html

[12] OWASP Foundation, *SQL Injection Prevention Cheat Sheet* and *Cross Site Scripting Prevention Cheat Sheet*, OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
