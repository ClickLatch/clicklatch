# Security Policy — ClickLatch by Zelfinberg
## Threat Model (v0.1)
ClickLatch defends against prompt-injected or misbehaving browser agents attempting to perform unauthorized DOM interactions, form submissions, popups, or navigations outside a frozen, user-approved task policy.
### In-Scope Protections
- Unauthorized `click`, `fill`, `select`, `keypress`, `submit`, and `navigate` actions via the protected Playwright facade.
- Policy tampering, expiration, and runtime permission expansion.
- Cross-origin navigations, hidden iframes, unauthorized `window.open()` popups, and unapproved `POST`/exfiltration requests via private CDP `Fetch` interception.
- Stale-target element replacement between authorization and execution.
- Tampering, deletion, or reordering of JSONL audit events.
### Out-of-Scope in v0.1
- Agents granted raw, unmediated CDP access to the browser process.
- OS-level synthetic mouse/keyboard injection.
- Compromised Chromium renderer/browser binaries or compromised host OS processes rewriting the entire audit log.
## Reporting a Vulnerability
Please report security vulnerabilities privately via GitHub Security Advisories (https://github.com/ClickLatch/clicklatch/security/advisories/new) with reproduction steps and affected commit/version. We acknowledge reports within 48 hours and coordinate responsible disclosure.
