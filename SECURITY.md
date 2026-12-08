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
- Persistent SQLite/Turso sliding-window rate limiter & private/loopback SSRF firewall.
