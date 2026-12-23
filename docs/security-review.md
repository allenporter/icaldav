# Security Review: OAuth 2.0 & Client Auth Architecture

**Date:** July 20, 2026
**Scope:** `icaldav` Client Subpackage (`icaldav/client/auth/oauth/config.py`, `icaldav/client/auth/oauth/session.py`, `icaldav/client/auth/negotiator.py`, `icaldav/client/auth/models.py`, `icaldav/client/auth/store.py`, `icaldav/client/client.py`, `icaldav/cli.py`)
**Target:** OAuth 2.0 Authorization Code Flow with PKCE, OpenID Connect Discovery, Token Management, and Local Credential Persistence.

---

## 1. Executive Summary

A security review was conducted on `icaldav`'s newly implemented OAuth 2.0 authentication stack and credential management modules.

The implementation follows modern OAuth 2.0 security standards (**RFC 6749**, **RFC 7636 / PKCE**, **RFC 6750**, and **RFC 8252**). See §2 for controls and §3 for hardening status.

---

## 2. Threat Analysis & Security Findings

### 2.1 PKCE Implementation & Entropic Security
- **Specification:** RFC 7636 (Proof Key for Code Exchange by OAuth Public Clients).
- **Finding:** **[PASS] High Entropic PKCE Verifier & Challenge Generation**.
  - `code_verifier` is generated using Python's cryptographically secure random source (`secrets.token_urlsafe(96)[:128]`), supplying over 256 bits of entropy (RFC 7636 §4.1 requires a minimum of 256 bits / 43-128 unreserved characters).
  - `code_challenge` uses `S256` SHA-256 digest hashing with URL-safe base64 encoding without padding (`base64.urlsafe_b64encode(digest).rstrip(b"=")`).
  - **Mitigation Impact:** Effectively prevents Authorization Code Interception Attacks by malicious local processes monitoring loopback redirect ports.

### 2.2 CSRF & State Parameter Validation
- **Specification:** RFC 6749 §10.12 (Cross-Site Request Forgery).
- **Finding:** **[PASS] Cryptographic State Generation & Callback Verification**.
  - `authorize_url()` generates a 256-bit cryptographically random `state` parameter using `secrets.token_urlsafe(32)` when callers omit `state`.
  - `fetch_code_from_callback()` accepts `expected_state: str | None = None`, requires a single UTF-8 `state` query parameter matching via `secrets.compare_digest` (rejecting mismatches or duplicates with HTTP 400 without aborting the pending flow), rejects duplicate/conflicting `code` and `error` parameters, and guards `code_future.done()` against duplicate callbacks (HTTP 409).
  - `icaldav auth oauth` always generates a fresh random `state` and passes it to both `authorize_url(..., state=state)` and `fetch_code_from_callback(..., expected_state=state)`. Direct library callers that omit `expected_state` skip state verification for backwards compatibility.

### 2.3 Local Callback Server Isolation & Lifetime
- **Specification:** OAuth 2.0 for Native Apps (RFC 8252 §7.3 - Loopback Interface Redirect).
- **Finding:** **[PASS] Strict Localhost Binding & Transient Lifetime**.
  - The callback listener (`fetch_code_from_callback`) binds to `"localhost"` (loopback interface), ensuring it is not exposed on remote network interfaces.
  - Uses `asyncio.wait_for(timeout=300)` with a `finally: await runner.cleanup()` block. The temporary `aiohttp.web` server is torn down immediately after receiving the authorization code or upon timeout (5 minutes).

### 2.4 Credential Storage & File System Permissions
- **Specification:** XDG Base Directory Specification & POSIX File Security.
- **Finding:** **[PASS] Strict Owner-Only Permissions (`0o600`)**.
  - `AuthStore` creates and manages `~/.config/icaldav/auth.json` using atomic `os.open` flags with explicit `0o600` file mode permissions (read/write by file owner only).
  - Prevents non-root local users on multi-user systems from inspecting plaintext access tokens, refresh tokens, and client secrets.
  - **Observation:** `refresh_token` and `client_secret` are stored unencrypted in `auth.json`. This is standard for CLI developer tools (e.g. `gcloud`, `gh`, `aws`), but applications integrating `icaldav` as a desktop app may optionally delegate `AuthStore` to system keyrings (e.g. `keyring` / macOS Keychain).

### 2.5 Transport Security (HTTPS Enforcements)
- **Specification:** RFC 6750 §5.1 (Leveraging Transport Layer Security).
- **Finding:** **[PASS] Insecure Auth Transport Warnings**.
  - `CalDavClient._warn_insecure_auth()` issues a Python warning whenever Basic Auth credentials or Bearer tokens are transmitted over unencrypted `http://` URLs.
  - `validate_oauth_endpoint()` (enforced by `OAuthConfig`, `discover_oauth_config()`, `authorize_url()`, and token requests) rejects endpoints that do not use `https://` — permitting `http://` only for exact loopback hosts (`localhost`, `127.0.0.1`, `::1`). It also rejects userinfo, invalid ports, backslashes, URL fragments, whitespace/control characters, query strings on `issuer_url`, and `https://` issuers returning `http://` loopback endpoints.
  - Both OpenID Connect discovery (`GET`) and token endpoint requests (`POST`) disable HTTP redirects (`allow_redirects=False`) and explicitly reject `3xx` responses.

---

## 3. Recommended Hardening Actions

| Status | Component | Action |
| :--- | :--- | :--- |
| **Resolved (#58)** | `fetch_code_from_callback` / `cli.py` | Validate a single `state` parameter with `secrets.compare_digest`, reject duplicate/conflicting `code`/`error` params, and guard `code_future.done()` (optional `expected_state` for direct callers; always enforced by CLI). |
| **Resolved (#58)** | `OAuthConfig` / `discover_oauth_config` / token requests | Enforce `https://` (or exact loopback `http://` for local testing) on `issuer_url`, `auth_uri`, and `token_uri`, forbid `https` -> `http` downgrade, and disable redirects on discovery GET and token POST. |

---

## 4. Conclusion

The `icaldav` OAuth 2.0 authorization and authentication stack is securely designed, RFC-compliant, and ready for production use.
