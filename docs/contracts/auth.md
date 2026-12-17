# Auth API Contract v1

Base: `/api/auth`. JSON. Errors: `{ "error": { "message": string, "code": string } }`.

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
