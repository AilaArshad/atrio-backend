# Auth API Contract v1

Base: `/api/auth`. JSON. Errors: `{ "error": { "message": string, "code": string } }`
(rate-limit errors add `retryAfterSeconds`, see login lockout below).

## POST /api/auth/register (RA-01, S1-11/S1-12)

Request: `{ name, email, password, confirmPassword, termsAccepted: true }`

Rules: valid email (stored lowercase, unique — one store per merchant email);
password ≥ 10 chars, confirm must match, common passwords rejected;
terms acceptance required and recorded with timestamp + version.
Password stored only as bcrypt hash; never returned.

- `201 { user: { id, name, email, role, emailVerified: false, authProvider: "local", termsAcceptedAt, termsVersion } }`
- `400 VALIDATION_ERROR`, `409 EMAIL_EXISTS`

Email verification is required before publishing/AI quota (D-09). Registration
triggers a verification email; registration still succeeds if sending fails.

## POST /api/auth/login (RA-04, S1-23/S1-24)

Request: `{ email, password }`

- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }`
  Access token is a short-lived JWT (default 15m) carrying the session id,
  family id and the user's `tokenVersion`. The refresh token is opaque
  (default 7d) and bound to a server-side session record; only its SHA-256
  hash is stored. A password reset increments `tokenVersion`, revokes all
  sessions, and invalidates tokens issued before the reset.
- `401 INVALID_CREDENTIALS` — generic "Invalid email or password" for both
  unknown email and wrong password. Google-only accounts (no password)
  cannot password-login and get the same generic error.

### Login rate limiting and progressive lockout (RA-08, S1-39/S1-40)

Failed logins are counted per account + IP address. Configuration (env, with
defaults shown in `.env.example`): `LOGIN_MAX_FAILED_ATTEMPTS=5` and
`LOGIN_LOCKOUT_DURATIONS_SECONDS=60,300,900,3600` — a configurable list of
lockout durations in seconds, one per successive lockout (1m, then 5m, then
15m, then 60m; the last value repeats for further lockouts).

- Failures below the maximum: `401 INVALID_CREDENTIALS` as above. This
  includes unknown emails and Google-only accounts (no password), which get
  the same generic refusal and count as failures identically.
- The failure that reaches the maximum starts the lockout and returns
  `429 ACCOUNT_LOCKED`. While locked, every login for that account+IP —
  including one with the correct password — is refused with the same
  `429 ACCOUNT_LOCKED` and the generic message "Too many failed login
  attempts. Please try again later." The password is not checked and no
  session is created during lockout, so the response never reveals whether
  it was correct; unknown emails accumulate failures and lock out
  identically, so it does not reveal whether the account exists either.
- `429` responses carry retry-after both ways: a `Retry-After: <seconds>`
  header and `retryAfterSeconds` in the error body:
  `{ "error": { "message": string, "code": "ACCOUNT_LOCKED", "retryAfterSeconds": number } }`.
- When a lockout expires, the failure counter restarts but the lockout level
  is kept, so the next lockout uses the next (longer) duration. A successful
  login (which creates the server-side session as above) resets both the
  counter and the level. Failures for a different account, or the same
  account from a different IP, are counted separately and are not locked out
  by another pair's failures.
- Limitation: attempt state is kept in memory, per-process — it resets on
  restart and is not shared between instances. The store is injectable
  behind the `loginAttempt` service interface so a Redis/DB store can
  replace it later.

## POST /api/auth/refresh (RA-07, S1-34/S1-37)

Request: `{ refreshToken }`

Rotating refresh: each refresh token is single-use. A successful refresh
invalidates the presented token and issues a new refresh token in the same
session family, plus a new access token.

- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }` — clients
  must replace their stored refresh token with the returned one.
- `401 INVALID_REFRESH_TOKEN` — generic refusal for unknown, expired,
  revoked, or reused tokens. Presenting an already-rotated token is treated
  as token theft: the entire session family is revoked and the user must
  log in again. Refresh tokens issued before a password reset are refused.

## POST /api/auth/logout (RA-07, S1-34/S1-37)

Auth: `Authorization: Bearer <accessToken>` required. Optional body:
`{ refreshToken }` (also revokes that token's family when it belongs to the
caller).

Revokes the caller's current session family; any refresh token from that
family is refused afterwards. Logout is idempotent — an already-revoked or
unknown session still returns success. The access token itself remains
valid until its short expiry, but it can no longer be refreshed.

- `200 { message: "Logged out successfully" }`
- `401 UNAUTHORIZED` — no bearer token
- `401 INVALID_TOKEN` — invalid/expired token, or issued before a password
  reset

## GET /api/auth/verify-email?token=<token> (RA-01, S1-13)

Single-use, expiring (24h default) verification link. Only the token hash is
stored server-side.

- `200 { email, emailVerified: true }`
- `400 INVALID_VERIFICATION_TOKEN` — unknown, expired, or already-used token
  (same generic message for all three).

## POST /api/auth/resend-verification (RA-01, S1-13)

Request: `{ email }`. Issuing a new link invalidates the previous one.

- Always `200 { message }` with the same generic message, whether or not an
  unverified account exists for that email (no account-existence leak).

## GET /api/auth/google (RA-03, S1-19)

Starts Google sign-in/registration. Query: `?termsAccepted=true|false`
(optional; pass `true` when the merchant has accepted the terms — required
before a NEW account can be created in the callback). The flag is carried to
the callback in the signed OAuth `state` parameter.

- `302` redirect to the Google authorization URL
  (`https://accounts.google.com/o/oauth2/v2/auth`) with
  `response_type=code`, scopes `openid email profile`, and
  `client_id`/`redirect_uri` from env `GOOGLE_CLIENT_ID` /
  `GOOGLE_REDIRECT_URI` (`GOOGLE_CLIENT_SECRET` is used server-side in the
  callback only; env names only in `.env.example`).
- `500 GOOGLE_NOT_CONFIGURED` — Google env vars missing.

## GET /api/auth/google/callback (RA-03, S1-19/S1-20)

Google redirects here with `?code=<code>&state=<state>`. The server exchanges
the code for tokens at Google's token endpoint and fetches the profile
(`sub`, `email`, `email_verified`, `name`) from Google's userinfo endpoint.
Terms acceptance is read from the signed `state` issued by
`GET /api/auth/google`; `?termsAccepted=true` on the callback is also
accepted as an override.

Linking rules (D-09):

- Google email must be verified by Google (`email_verified: true`).
- Same verified email as an existing VERIFIED account: the Google identity
  (`googleId`) is linked to that account (`authProvider: "local+google"`)
  and the merchant is signed in.
- Same email as an existing UNVERIFIED account: refused, never silently
  merged — the merchant must verify that account first.
- New verified Google email: a merchant account is created
  (`authProvider: "google"`, `emailVerified: true`, terms acceptance
  recorded with timestamp + version) ONLY if terms were accepted.

- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }` — same
  shape as login, for new, linked, and returning Google accounts. Like
  login, a successful Google sign-in creates a server-side session; the
  refresh token is opaque, session-bound, and rotates via
  `POST /api/auth/refresh`.
  `user.authProvider` is `"local"`, `"google"`, or `"local+google"`.
- `400 VALIDATION_ERROR` — missing `code`.
- `400 INVALID_OAUTH_STATE` — state with an invalid signature.
- `400 TERMS_REQUIRED` — new account but terms not accepted.
- `403 GOOGLE_EMAIL_UNVERIFIED` — Google has not verified the email.
- `409 ACCOUNT_EMAIL_UNVERIFIED` — unverified local account with this email;
  no merge/link performed.
- `409 GOOGLE_ACCOUNT_CONFLICT` — account already linked to a different
  Google account.
- `500 GOOGLE_NOT_CONFIGURED`, `502 GOOGLE_AUTH_FAILED` — Google token/
  profile request failed.

## POST /api/auth/forgot-password (RA-06, S1-31)

Request: `{ email }`

- Always `200 { message }` with the same generic message, whether or not an
  account exists for that email (no account-existence leak).
- If the account exists and has a password, a single-use reset token
  (valid 1 hour; only its SHA-256 hash is stored) is created and a reset
  email is attempted. Requesting a new link invalidates the previous one.
- Google-only accounts (no password) are excluded silently: generic
  response, no token, no email.
- Email sending is via Brevo and is currently paused under a provider
  compliance review; a failed or skipped send never changes the response.

## POST /api/auth/reset-password (RA-06, S1-32)

Request: `{ token, newPassword, confirmPassword }`

New password follows the registration rules: ≥ 10 chars, confirm must
match, common passwords rejected (`400 VALIDATION_ERROR`; the token is not
consumed by a rejected password).

- `200 { message }` — password updated, token cleared (single-use), and all
  existing sessions signed out: the user's `tokenVersion` is incremented
  and every server-side session is revoked, so access/refresh tokens
  issued before the reset are rejected. The old password no longer works.
- `400 INVALID_RESET_TOKEN` — unknown, expired, or already-used token
  (same generic message for all three).

## GET /api/auth/me

Requires `Authorization: Bearer <accessToken>`. The token's
`tokenVersion` must match the user record, so tokens issued before a
password reset are refused.

- `200 { user }`
- `401 UNAUTHORIZED` — no bearer token
- `401 INVALID_TOKEN` — invalid/expired token, or issued before a password
  reset

## POST /api/admin/auth/support-login (S1-49/S1-50/S1-51)

Support sign-in. Request: `{ email, password, totpCode }`.

- `platform_support` accounts ONLY. Merchant and `super_admin` credentials
  are refused with the same generic `401 INVALID_CREDENTIALS`
  ("Invalid email or password") as a wrong password or unknown email, and
  count as lockout failures identically (same progressive lockout as login).
- TOTP two-factor authentication is MANDATORY (D-09; RFC 6238, 6 digits,
  30s step, ±1 step drift). The per-user secret is stored AES-256-GCM
  encrypted under env `TOTP_ENCRYPTION_KEY` (name only in `.env.example`)
  and is never returned. Missing/wrong/malformed codes:
  `401 INVALID_TOTP`, counted as lockout failures, no session issued.
- Password correct but TOTP not yet enrolled: `403` with
  `{ enrolmentRequired: true, twoFactorEnrolmentRequired: true, user: { id, email, role }, error: { code: "TOTP_ENROLMENT_REQUIRED", ... } }`
  — a limited state with NO access/refresh tokens until enrolment completes.
- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }` — same
  session shape as merchant login (server-side session, rotating refresh).
- There is NO Google sign-in for support/admin: no `/api/admin/auth/google`
  endpoint exists, Google callback refuses non-merchant accounts
  (`403 GOOGLE_NOT_ALLOWED`), and `POST /api/auth/login` refuses
  `super_admin` / `platform_support` accounts with the generic
  `401 INVALID_CREDENTIALS`, so 2FA cannot be bypassed via merchant login.

### Admin role restrictions (S1-50/S1-51)

Auth: `Authorization: Bearer <accessToken>`; the stored user role is checked
by the `requireRole` middleware (`403 FORBIDDEN`, `401` when unauthenticated).

| Route                                                   | platform_support | super_admin | merchant |
| ------------------------------------------------------- | ---------------- | ----------- | -------- |
| `GET /api/admin/status` (deployment/audit status stubs) | 200              | 200         | 403      |
| `POST /api/admin/stores/:id/suspend`                    | 403              | 501 stub    | 403      |
| `PUT /api/admin/plans/:id`                              | 403              | 501 stub    | 403      |

Support is read-only for status and cannot suspend stores, change plans, or
edit merchant data. Suspend/plan handlers are guard-only stubs returning
`501 NOT_IMPLEMENTED` for `super_admin`; the real operations land with the
AD epic, behind these same guards.
