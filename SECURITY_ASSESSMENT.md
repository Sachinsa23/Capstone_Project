# NetPulse security assessment

**Author: Sachin Saini**

## Assessment and controls

This assessment covers the FastAPI/React application, not the separate Django
project. The checked-in starting point already had local session login; the
confirmed authorization gap was that all existing users had write access and
there was no viewer role. The Hands-on 9 work replaces that session mechanism
with bearer JWTs and role checks.

| Area | Finding and current control |
| --- | --- |
| Authentication | Previous session login existed. Login now verifies Argon2 hashes, including a dummy verification for unknown users, and returns a generic 401 on failure. HS256 JWTs require subject, issued-at, and expiration claims and expire after 30 minutes. |
| Authorization | Previously no viewer role. Protected routes look up the active user and current role on every request; device creation and status updates require admin. The simulated probe is read-only. |
| Validation | Pydantic validates request shapes, device types, statuses, IPv4 addresses and nonblank device names. Login validation errors do not echo credentials. |
| SQL queries | Existing SQLAlchemy queries use bound parameters; existing inventory and alert rows are retained. |
| XSS | React renders device data as text without unsafe HTML rendering. Continue reviewing new rendering paths. |
| Errors and logging | Unexpected HTTP errors are generic; structured logs avoid request bodies and have top-level sensitive-field redaction. Avoid logging secrets or nested sensitive data. |
| Secrets | `.env`, the generated signing key and SQLite databases are ignored. A local random signing key is generated if none is configured. Production secret management requires separate review. |
| CORS and headers | CORS is restricted to localhost and 127.0.0.1 on ports 5173 and 5174 with required methods and headers. Responses include `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`. |

Password hashing verifies a password against a one-way hash; JWT signing
authenticates token integrity, not password storage or encryption.

## Permission matrix

| Operation | Unauthenticated | Viewer | Admin |
| --- | --- | --- | --- |
| Health, login, API docs | Allowed | Allowed | Allowed |
| Profile, devices, alerts, analytics, simulated probe | 401 | Allowed | Allowed |
| Register device, change status | 401 | 403 | Allowed |

## Verification

- Baseline: 41 backend tests passed and the frontend build succeeded.
- After changes: 48 backend tests passed; the frontend build succeeded. The
  existing Starlette/httpx deprecation warning remains.
- The local database retained 15 devices, 4 alerts and its existing admin
  account after the user-table migration.
- On a disposable database copy, demo seeding created two users on the first
  run and skipped both on the second. Both role dashboards were exercised in
  the browser; logout and reload returned to login. Live HTTP checks on the
  disposable copy returned 401 without authentication, 403 for a viewer write,
  201 for admin registration and 200 for admin status update. The login and
  viewer dashboard were checked at a mobile viewport.
- The live database demo accounts are pending: the project-root `.env` was not
  present during verification. Set both demo passwords locally and run the
  seed command in the [README](README.md).
- Screenshots: [login](submission-evidence/25-hands-on-9-login.png),
  [admin](submission-evidence/26-hands-on-9-admin.png), and
  [viewer](submission-evidence/27-hands-on-9-viewer.png).

## Remaining limitations

Local HTTP is unencrypted. There is no MFA, refresh token, server-side token
revocation, password reset or production rate limiting. Logout removes the
in-memory token but cannot invalidate a copied token before expiration.
Production deployment needs HTTPS, managed secrets, restricted origins,
monitoring and a separate security review.
