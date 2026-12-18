# Security Policy

## Supported Versions

Veydris maintains active security updates for the latest stable release on `main`:

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `1.0.x` (`main`) | ✅ | Active security patches & dependency updates |
| `< 1.0.0` | ❌ | Upgrade to `v1.0.0` or later |

---

## Reporting a Vulnerability

Veydris follows responsible, coordinated vulnerability disclosure. Please **do not** open public GitHub Issues for undisclosed security vulnerabilities.

- **Security Contact**: Open a private [GitHub Security Advisory](https://github.com/sammy-cool/veydris/security/advisories/new), email [priyanshu.alt191@gmail.com](mailto:priyanshu.alt191@gmail.com), or check our live RFC 9116 disclosure endpoint at `https://veydris.onrender.com/.well-known/security.txt`.
- **Response SLA**:
  - **Acknowledgement**: Within 48 hours of receipt.
  - **Triage & Assessment**: Within 5 business days.
  - **Fix & Advisory**: Prioritized patch release and CVE/GHSA credit (if requested).

## Security Architecture Highlights
- Cryptographic `HMAC-SHA256` session cookies with `HttpOnly`, `SameSite=Lax`, and Zero-Trust API RBAC (`ADMIN`, `OPERATOR`, `AUDITOR`).
- RFC 6238 TOTP Two-Factor Authentication with single-use SHA-256 backup recovery codes.
- Hardened CSP (`default-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and HSTS.
- Persistent SQLite/Turso sliding-window rate limiter and application-level outbound destination validation. This validation is not a network firewall.

## Scanner request limits and deployment boundaries

The shared HTTP scanner wrapper uses a deadline from destination preflight through response consumption, disables automatic redirects, and keeps cancellation active after response headers. Its bounded text reader retains at most the requested UTF-8 byte prefix (up to 1,000,000 bytes) and has an independent read deadline. A bounded prefix is not evidence that the entire response was inspected. A timeout or body-read error is not a successful empty response.

These controls do not establish complete scanner isolation. DNS preflight is not bound to the actual connection, underlying DNS work may continue after cancellation, and other outbound transports require separate review. Do not enable untrusted-user live scanning in a publicly accessible deployment until connection-time destination enforcement, explicit target authorization and deny-by-default network egress controls are implemented and verified. Use synthetic demonstrations or an isolated, authorized test environment in the meantime.

References: [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) and [AbortSignal API](https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal).
