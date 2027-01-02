# Auth API Contract v1

Base: `/api/auth`. JSON. Errors: `{ "error": { "message": string, "code": string } }`
(rate-limit errors add `retryAfterSeconds`, see login lockout below).

## POST /api/auth/register (RA-01, S1-11/S1-12)

Request: `{ name, email, password, confirmPassword, termsAccepted: true }`

Rules: valid email (stored lowercase, unique — one store per merchant email);
password ≥ 10 chars, confirm must match, common passwords rejected;
Rules (register, reset-password, accept-invite): name at most 100 characters;
password 10 to 72 bytes; passwords found in known breaches are refused (Have I
Been Pwned range API, only a 5-character hash prefix is sent; if it cannot be
reached the local common-password list still applies). A simultaneous duplicate
registration returns `409 EMAIL_EXISTS`.
terms acceptance required and recorded with timestamp + version.
Password stored only as bcrypt hash; never returned.

- `201 { user: { id, name, email, role, emailVerified: false, authProvider: "local", termsAcceptedAt, termsVersion } }`
- `400 VALIDATION_ERROR`, `409 EMAIL_EXISTS`
- `429 RATE_LIMITED` — repeated registration attempts for the same
  email+IP (duplicate-email probing) hit the progressive lockout (S1-41,
  see "Rate limiting on every credential endpoint" below). Validation
  errors are not counted.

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

### Login rate limiting and progressive lockout (RA-08, S1-39/S1-40, extended by S1-41)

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

#### Rate limiting on every credential endpoint (S1-41)

The same tracker, threshold and progressive schedule guard every backend
email/password/token endpoint, keyed by a purpose-namespaced identifier so
endpoints throttle independently — throttling one never locks another (in
particular, forgot-password spam cannot lock the victim out of login):

| Endpoint                                        | Throttle key                     | While throttled                                                               |
| ----------------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------- |
| `POST /api/auth/login`                          | email+IP                         | `429 ACCOUNT_LOCKED`                                                          |
| `POST /api/admin/auth/login`                    | email+IP                         | `429 ACCOUNT_LOCKED` (wrong TOTP/recovery codes count too)                    |
| `POST /api/admin/auth/support-login`            | email+IP                         | `429 ACCOUNT_LOCKED` (missing/wrong TOTP counts too)                          |
| `POST /api/auth/register`                       | `register:<email>`+IP            | `429 RATE_LIMITED` (duplicate-email attempts count; validation errors do not) |
| `POST /api/auth/forgot-password`                | `forgot-password:<email>`+IP     | generic `200` unchanged; internally no token/email is issued                  |
| `POST /api/auth/resend-verification`            | `resend-verification:<email>`+IP | generic `200` unchanged; internally no token/email is issued                  |
| `GET /api/auth/verify-email`                    | token attempts per IP            | `429 RATE_LIMITED`                                                            |
| `POST /api/auth/reset-password`                 | token attempts per IP            | `429 RATE_LIMITED` (password-rule rejections do not count)                    |
| `POST /api/auth/support/accept-invite`          | token attempts per IP            | `429 RATE_LIMITED` (password-rule rejections do not count)                    |
| `POST .../2fa/verify` (admin + support aliases) | `totp-enrolment:<email>`+IP      | `429 RATE_LIMITED`                                                            |

Choice for forgot-password / resend-verification: the generic `200` is
preserved exactly, throttling is internal only. Returning `429` there would
not leak account existence by itself (unknown emails count identically),
but it would give abusers a clear signal and break the established
"always the same response" contract; suppressing token/email issuance
achieves the anti-spam/anti-enumeration goal, and the last issued link
stays valid because a throttled request does not overwrite it. Every
request counts identically — known, unknown, Google-only and
already-verified alike.

For the token/code endpoints the threshold failure itself returns the
generic `429 RATE_LIMITED` ("Too many attempts. Please try again later.",
with `Retry-After` header + `retryAfterSeconds`, same shape as
`ACCOUNT_LOCKED`); while locked the presented token/code is not checked,
so the response never reveals whether it was valid. A success clears that
endpoint's counter and lockout level. Per-IP token throttling can
temporarily affect other users behind the same NAT/proxy IP; the lockout
is short (first step 60s) and clears on success.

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

## GET /api/auth/sessions (RA-07, S1-35)

Auth: `Authorization: Bearer <accessToken>` required.

Lists the caller's own active sessions only (not revoked, not expired),
most recently used first. There is one entry per session family (device /
sign-in): refresh rotation replaces the session record inside the family,
so `id` and `createdAt` refer to the family's current record and change
after a refresh. `userAgent` and `ip` are captured at login and refreshed
on each token refresh (`null` when unknown). The refresh token hash is
never returned.

- `200 { sessions: [{ id, createdAt, lastUsedAt, expiresAt, userAgent, ip, current }] }`
  — `current: true` marks the session family the presented access token
  was issued for (exactly one entry, unless that session was already
  revoked or expired).
- `401 UNAUTHORIZED` — no bearer token
- `401 INVALID_TOKEN` — invalid/expired token, or issued before a password
  reset

## DELETE /api/auth/sessions/:id (RA-07, S1-36)

Auth: `Authorization: Bearer <accessToken>` required. `:id` is a session
`id` from `GET /api/auth/sessions`.

Revokes that session's whole family: its current refresh token (and any
other token from the family) is refused afterwards, while the caller's
other sessions keep working. Revoking the current session is equivalent
to logout. Only the caller's own sessions can be revoked.

- `200 { message: "Session revoked successfully" }`
- `401 UNAUTHORIZED` / `401 INVALID_TOKEN` — as above
- `404 SESSION_NOT_FOUND` — generic "Session not found" for an unknown id
  AND for another user's session id, so session existence is never leaked
  across accounts.

## GET /api/auth/verify-email?token=<token> (RA-01, S1-13)

Single-use, expiring (24h default) verification link. Only the token hash is
stored server-side.

- `200 { email, emailVerified: true }`
- `400 INVALID_VERIFICATION_TOKEN` — unknown, expired, or already-used token
  (same generic message for all three).
- `429 RATE_LIMITED` — repeated invalid-token attempts from one IP hit the
  progressive lockout (S1-41, see above); while locked even a valid token
  is refused with the same generic `429`.

On success a welcome email is sent (see "Welcome email" below). A failed
welcome send never changes this response.

The verification email links directly to this backend endpoint
(`{BACKEND_URL}/api/auth/verify-email?token=...`; `BACKEND_URL` falls back
to the `GOOGLE_REDIRECT_URI` origin, then `FRONTEND_URL`). Browser clicks
(`Accept: text/html`) redirect to `{FRONTEND_URL}/login?verified=1` on
success and `?verified=0` on failure; API clients keep the JSON above.

## POST /api/auth/resend-verification (RA-01, S1-13)

Request: `{ email }`. Issuing a new link invalidates the previous one.

- Always `200 { message }` with the same generic message, whether or not an
  unverified account exists for that email (no account-existence leak).
  Repeated requests are internally throttled per email+IP (S1-41): while
  throttled no new link is issued/emailed and the response is unchanged, so
  the last emailed link stays valid.

## GET /api/auth/google (RA-03 registration S1-19, RA-05 login S1-27)

Starts Google sign-in. Query:

- `?mode=login` — Google **login** (RA-05). Only an already-linked Google
  identity, or a Google verified email matching an existing **verified**
  account, can sign in (see callback). Login never creates an account.
- No `mode`, or `?mode=register` — Google **registration** (RA-03, the
  original behaviour, unchanged). `?termsAccepted=true|false` (optional;
  pass `true` when the merchant has accepted the terms — required before a
  NEW account can be created in the callback; ignored in login mode).
- Any other `mode` value: `400 VALIDATION_ERROR`.

The mode and the terms flag are carried to the callback in the signed
OAuth `state` parameter, so the callback cannot be switched between
login and registration by editing its query string.

- `302` redirect to the Google authorization URL
  (`https://accounts.google.com/o/oauth2/v2/auth`) with
  `response_type=code`, scopes `openid email profile`, and
  `client_id`/`redirect_uri` from env `GOOGLE_CLIENT_ID` /
  `GOOGLE_REDIRECT_URI` (`GOOGLE_CLIENT_SECRET` is used server-side in the
  callback only; env names only in `.env.example`).
- `500 GOOGLE_NOT_CONFIGURED` — Google env vars missing.

## GET /api/auth/google/callback (RA-03 S1-19/S1-20, RA-05 S1-27..S1-29)

Google redirects here with `?code=<code>&state=<state>`. The server exchanges
the code for tokens at Google's token endpoint and fetches the profile
(`sub`, `email`, `email_verified`, `name`) from Google's userinfo endpoint.
Mode and terms acceptance are read from the signed `state` issued by
`GET /api/auth/google` (a callback with no state is treated as registration,
as before modes existed). Terms and mode are read only from the signed state;
query parameters on the callback cannot override them.

A **new** registration creates the account and redirects (302) to
`<FRONTEND_URL>/login?registered=google` with no exchange code (RA-03: the
merchant is taken to the login page). Sign-in of an existing or newly linked
account redirects with the one-time code described below.

Linking rules (D-09), both modes:

- Google email must be verified by Google (`email_verified: true`).
- Already-linked `googleId`: that merchant is signed in (via the exchange
  code below).
- Same verified email as an existing VERIFIED account: the Google identity
  (`googleId`) is linked to that account (`authProvider: "local+google"`)
  and the merchant is signed in (via the exchange code below).
- Same email as an existing UNVERIFIED account: never silently merged.
- `super_admin` / `platform_support` accounts are always refused here
  (`403 ADMIN_LOGIN_REQUIRED`) — admin sign-in is the mandatory-TOTP admin
  login only; there is no Google path to an admin session.

Registration mode only:

- New verified Google email: a merchant account is created
  (`authProvider: "google"`, `emailVerified: true`, terms acceptance
  recorded with timestamp + version) ONLY if terms were accepted.

Login mode only (RA-05):

- No account is ever created, even if terms were accepted.
- An unlinked Google identity — no account with that email, or only an
  unverified account (which is left untouched: no link, no merge) — is
  refused with `GOOGLE_NOT_LINKED` (carried in the failure redirect below;
  the frontend shows the register-first message). The distinct code lets
  clients distinguish "register/link first" from a permissions refusal
  such as `ADMIN_LOGIN_REQUIRED`.

The callback is a browser navigation and **always answers with a `302`
redirect to the frontend — never JSON and never tokens**. Access/refresh
tokens must not appear in URLs (browser history, server/proxy logs,
referrers), so success hands off a one-time exchange code instead:

- Success: `302 {FRONTEND_URL}/auth/google/callback?code=<exchange-code>`
  (`Cache-Control: no-store`). The code is 32 random bytes (base64url),
  valid **5 minutes**, **single-use**, and only its SHA-256 hash is stored
  server-side. No session or token exists until the code is exchanged, so
  an abandoned redirect leaves nothing behind. The frontend callback page
  must immediately `POST` the code to `/api/auth/google/exchange` (below),
  exactly once (guard against double-invocation, e.g. React StrictMode
  remounts — a second exchange is refused), then remove the code from the
  address bar/history (e.g. `history.replaceState`) and navigate on.
- Failure: `302 {FRONTEND_URL}/auth/google/callback?error=<code>` where
  `<code>` is one of the stable error codes below; the frontend maps it to
  a user-facing message (the backend message is not carried in the URL).
  This includes Google-side refusal: when Google redirects back with
  `?error=...` (e.g. consent denied) the callback answers
  `?error=GOOGLE_AUTH_FAILED` and never reflects Google's value.
- There is deliberately **no JSON/API-client variant** of the callback
  (no `Accept`-based switch): non-browser clients follow the same redirect
  and exchange the code like the frontend does. `FRONTEND_URL` is the
  existing env var (default `http://localhost:5173`); a trailing slash is
  tolerated.

Error codes carried in `?error=`:

- `VALIDATION_ERROR` — missing Google `code` (or unknown `mode` at
  initiation, which still answers JSON `400` before any redirect).
- `INVALID_OAUTH_STATE` — state with an invalid signature.
- `TERMS_REQUIRED` — registration mode, new account, terms not accepted.
- `GOOGLE_EMAIL_UNVERIFIED` — Google has not verified the email.
- `ADMIN_LOGIN_REQUIRED` — admin/support account (either mode).
- `GOOGLE_NOT_LINKED` — login mode, unlinked Google identity (no
  account, or only an unverified one); no account created, no link made.
  Frontend message: register first, then sign in with Google.
- `ACCOUNT_EMAIL_UNVERIFIED` — registration mode, unverified local
  account with this email; no merge/link performed.
- `GOOGLE_ACCOUNT_CONFLICT` — account already linked to a different
  Google account.
- `GOOGLE_NOT_CONFIGURED`, `GOOGLE_AUTH_FAILED` — Google env vars missing,
  Google token/profile request failed, or Google refused at consent.

## POST /api/auth/google/exchange (RA-03 secure redirect)

Request: `{ code }` — the one-time exchange code from the callback
redirect above.

- The code is claimed atomically: exactly one exchange can succeed, even
  under concurrent calls. Replay, expiry (5 minutes), an unknown code and
  a missing/empty code are indistinguishable:
  `400 INVALID_GOOGLE_EXCHANGE_CODE` (message tells the merchant to sign
  in with Google again). Repeated failed exchanges are throttled per IP
  like other token endpoints (`429` when locked, S1-41).
- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }`
  (`Cache-Control: no-store`) — exactly the shape the callback used to
  return as JSON, and the same as password login, for new, linked, and
  returning Google accounts in either mode. The server-side session is
  created at exchange time (its device/IP metadata comes from this
  request); the refresh token is opaque, session-bound, and rotates via
  `POST /api/auth/refresh`. `user.authProvider` is `"local"`, `"google"`,
  or `"local+google"`.
- The account is re-read at exchange time: if it no longer exists the
  code is refused as `INVALID_GOOGLE_EXCHANGE_CODE`; if it has become an
  admin/support account, `403 ADMIN_LOGIN_REQUIRED` (no Google path to an
  admin session, at callback or exchange).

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
- Repeated requests are internally throttled per email+IP (S1-41): while
  throttled no token is created and no email is sent, the generic `200` is
  unchanged, and the last issued reset link stays valid. Throttling here
  never locks the account's login.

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
- `429 RATE_LIMITED` — repeated invalid-token attempts from one IP hit the
  progressive lockout (S1-41, see above); password-rule rejections
  (`400 VALIDATION_ERROR`) are not counted and never consume the token.

## GET /api/auth/me

Requires `Authorization: Bearer <accessToken>`. The token's
`tokenVersion` must match the user record, so tokens issued before a
password reset are refused.

- `200 { user }`
- `401 UNAUTHORIZED` — no bearer token
- `401 INVALID_TOKEN` — invalid/expired token, or issued before a password
  reset

## Verified-email gate + welcome email (D-09, S1-14..S1-17)

A merchant must verify their email address before publishing a store or
consuming AI quota. The reusable backend guard is
`requireVerifiedEmail` (`src/middleware/requireVerifiedEmail.js`), mounted
after `requireAuth` (so it reads the live `emailVerified` flag from the
user record, not a token claim) and, on merchant-only routes, after
`requireRole('merchant')`. The real publish/AI-quota endpoints arrive in
later sprints and must mount this guard; Sprint 1 exposes one minimal
guarded placeholder route so the behaviour is demonstrable and testable
now:

### GET /api/merchant/publish-readiness

Auth: `Authorization: Bearer <accessToken>` required. No request body;
changes no state. The frontend can call it before showing publish/AI
actions.

- `200 { publishReady: true, emailVerified: boolean, role }` — verified
  merchant. `super_admin` / `platform_support` accounts are unaffected by
  the gate and also get `200` (their `emailVerified` is reported as-is);
  the gate exists to prove a merchant owns their mailbox, while
  admin/support accounts come from bootstrap/invite flows with mandatory
  2FA.
- `403 EMAIL_NOT_VERIFIED` — unverified merchant. Message: "Please verify
  your email address before publishing or using AI features. Check your
  inbox for the verification link, or request a new one." The frontend
  should show the resend-verification prompt
  (`POST /api/auth/resend-verification`).
- `401 UNAUTHORIZED` / `401 INVALID_TOKEN` — missing/invalid access token,
  as on other authenticated routes.

### Welcome email

Template: `sendWelcomeEmail` in `src/services/mail.service.js` (subject
"Welcome to Atrio — your email is verified"; says the merchant can now
publish and use AI features, links to `FRONTEND_URL`). It reuses the
existing mail env names (`BREVO_API_KEY`, `BREVO_SENDER_EMAIL` /
`EMAIL_FROM`, `FRONTEND_URL`) — no new `.env` variables.

Trigger choice: sent **after email verification succeeds**
(`GET /api/auth/verify-email`), not at local registration. At registration
the address is unproven. New accounts created already-verified via Google
registration receive the same welcome email once at creation; Google
login/link of an existing account never sends it. A failed welcome send
(one retry) never fails verification or Google registration.
email fires at most once per account through this path. Accounts created
already-verified via Google sign-in do not receive it in this change.

Failure handling: if the send fails, it is retried once, then logged and
given up. A failed or skipped (mail not configured) welcome email never
fails or rolls back verification — verification is recorded first and
`GET /api/auth/verify-email` still returns
`200 { email, emailVerified: true }`.

## Admin auth: roles, mandatory TOTP 2FA (S1-53–S1-56)

Roles are `merchant` (default, self-registered), `super_admin` and
`platform_support`. Admin/support accounts are never self-registered: the
first `super_admin` is created once by `scripts/bootstrap-super-admin.js`
from `SUPER_ADMIN_EMAIL` / `SUPER_ADMIN_PASSWORD` (optional
`SUPER_ADMIN_NAME`) environment variables — there are no default
credentials, the script refuses to run if any `super_admin` already exists,
and the registration password rules apply. TOTP two-factor authentication
(RFC 6238, SHA1, 6 digits, 30-second step, ±1 step drift) is mandatory for
`super_admin` and `platform_support` accounts.

Admin routes sit behind `requireAuth` + `requireRole('super_admin',
'platform_support')` + a `twoFactorVerified` token claim:

- `401 UNAUTHORIZED` / `401 INVALID_TOKEN` — missing/invalid access token.
- `403 FORBIDDEN` — authenticated account whose role is not allowed (e.g. a
  merchant token on an admin route).
- `403 TWO_FACTOR_REQUIRED` — admin-role token whose session did not pass
  2FA. Only admin login / 2FA enrolment mint `twoFactorVerified` sessions;
  refreshing such a session preserves the claim, and merchant login and
  Google sign-in refuse admin accounts with `403 ADMIN_LOGIN_REQUIRED`, so
  there is no non-2FA path to an admin session.

The TOTP secret is stored only encrypted with AES-256-GCM under the
`TOTP_ENCRYPTION_KEY` environment variable (32 bytes as 64 hex chars or
base64; required in production — outside production a development-only key
is derived with a warning, and secrets enrolled under it cannot be
decrypted once a real key is set, so set the key before enrolling a real
admin). `TOTP_ISSUER` optionally overrides the authenticator issuer name
(default `Atrio`). Recovery codes are shown once and stored only as SHA-256
hashes; each is single-use. User objects include `twoFactorEnabled`.

### POST /api/admin/auth/login (S1-56)

Request: `{ email, password, totpCode?, recoveryCode? }`

Failed attempts count toward the same progressive lockout as merchant login
(`429 ACCOUNT_LOCKED` with `Retry-After`, see above).

- `401 INVALID_CREDENTIALS` — generic error for unknown email / wrong
  password (no account-existence leak).
- `403 FORBIDDEN` — correct password for a merchant account.
- `200 { enrolmentRequired: true, twoFactorEnrolmentRequired: true,
enrolmentToken, tokenType: "Bearer", user }` — password correct but 2FA
  not enrolled yet. No access/refresh token is issued. The enrolment token
  is a 10-minute, single-purpose token accepted **only** by the two 2FA
  enrolment endpoints below; every other route rejects it with `401`.
- `403 TWO_FACTOR_REQUIRED` — 2FA enrolled but neither `totpCode` nor
  `recoveryCode` supplied.
- `401 INVALID_TOTP` — wrong/expired `totpCode`, or unknown/already-used
  `recoveryCode` (counts toward lockout).
- `200 { user, accessToken, refreshToken, tokenType: "Bearer",
twoFactorVerified: true }` — same session shape as merchant login
  (rotating refresh token bound to a server-side session). A presented
  `recoveryCode` is consumed before the session is issued.

### POST /api/admin/auth/2fa/enrol

Requires `Authorization: Bearer <enrolmentToken>`. Generates a fresh TOTP
secret, stores it encrypted as the pending secret (restarting enrolment
invalidates the previous pending secret), and returns it once:

- `200 { secret, otpauthUri, issuer, account }` — `otpauthUri` is an
  `otpauth://totp/...` URI for authenticator apps (QR encoding is a
  frontend concern).
- `401 UNAUTHORIZED` / `401 INVALID_TOKEN` — missing/invalid enrolment
  token (access tokens are not accepted here).
- `403 FORBIDDEN` — enrolment token for a non-admin account.
- `409 TOTP_ALREADY_ENABLED` — 2FA already enabled; re-enrolment is not
  available through this endpoint.

(`POST /api/admin/auth/2fa/enroll` is accepted as an alias.)

### POST /api/admin/auth/2fa/verify

Requires `Authorization: Bearer <enrolmentToken>`.
Request: `{ totpCode }`

- `200 { user, accessToken, refreshToken, tokenType: "Bearer",
twoFactorEnabled: true, twoFactorVerified: true, recoveryCodes }` — 2FA
  is now mandatory for this account, `recoveryCodes` (8 codes) are returned
  once and stored hashed, and a full session is issued (the password was
  already proved to obtain the enrolment token). Store the recovery codes
  somewhere safe; they cannot be shown again.
- `400 TOTP_ENROLMENT_NOT_STARTED` — enrol was not called first.
- `401 INVALID_TOTP` — wrong code; 2FA stays disabled and enrolment can be
  retried with the same pending secret.
- `429 RATE_LIMITED` — repeated wrong codes hit the progressive lockout
  (S1-41, per account+IP); while locked the code is not checked.
- `409 TOTP_ALREADY_ENABLED` — as above.

(`POST /api/admin/auth/2fa/confirm` is accepted as an alias.)

### GET /api/admin/me

Requires an admin-role, 2FA-verified access token (see the status codes at
the top of this section).

- `200 { user }`

## Platform support invites + mandatory TOTP 2FA (S1-44..S1-47)

Roles are `merchant`, `super_admin` and `platform_support`. There is **no
public support registration endpoint** — a support account exists only when
a Super Admin invites it and the invitee accepts. TOTP 2FA is mandatory
for `platform_support`: no full sign-in (no session/refresh token) until
enrolment is verified, and a valid code is required at every later login.
TOTP secrets are stored only AES-256-GCM-encrypted under env
`TOTP_ENCRYPTION_KEY` (32 bytes, base64 or hex).

### POST /api/admin/support/invites

Auth: `Authorization: Bearer <accessToken>` with role `super_admin` only
(`requireRole` middleware). Merchant and `platform_support` callers get
`403 FORBIDDEN`; no token gets `401 UNAUTHORIZED`.

Request: `{ email }`

Creates a single-use invite valid 48 hours (`SUPPORT_INVITE_TTL_HOURS`);
only the SHA-256 hash of the token is stored. A new invite for the same
email supersedes any pending one. The invite email is sent via the shared
mail service (Brevo, currently paused); a failed/skipped send is logged
and never fails the request.

- `201 { id, email, role: "platform_support", status: "pending", sentAt,
createdAt, expiresAt, message }` — the raw token is never returned, only
  emailed.
- `400 VALIDATION_ERROR` — invalid email.
- `409 EMAIL_EXISTS` — an account with this email already exists.

### GET /api/admin/support/invites

Auth: `super_admin` only, 2FA-verified session (same guards as create).

Lists pending invitations only (unused, unrevoked, unexpired), newest
first. Token hashes are never returned.

- `200 { invites: [{ id, email, role: "platform_support",
status: "pending", sentAt, createdAt, expiresAt, invitedBy }] }`
- `401 UNAUTHORIZED` / `403 FORBIDDEN` — as create.

### POST /api/admin/support/invites/:id/resend

Auth: `super_admin` only, 2FA-verified session.

Issues a brand-new token with a fresh 48-hour expiry, emails it, and
supersedes the old invite (the previous link then returns
`INVITE_REVOKED`). An expired-but-unused invite may be resent.

- `201 { id, email, role, status: "pending", sentAt, createdAt,
expiresAt, message }` — `id` is the new invite's id.
- `404 INVITE_NOT_FOUND` — unknown id.
- `409 INVITE_ALREADY_USED` / `409 INVITE_REVOKED` — cannot resend.
- `409 EMAIL_EXISTS` — an account with this email now exists.

### DELETE /api/admin/support/invites/:id

Auth: `super_admin` only, 2FA-verified session.
(`POST /api/admin/support/invites/:id/revoke` is accepted as an alias.)

Revokes a pending invitation; its link can no longer be accepted
(`INVITE_REVOKED`).

- `200 { id, email, role, status: "revoked", revokedAt, message }`
- `404 INVITE_NOT_FOUND` — unknown id.
- `409 INVITE_ALREADY_USED` / `409 INVITE_REVOKED` — already used/revoked.

### POST /api/auth/support/accept-invite

Request: `{ token, name, password, confirmPassword }`

The invitee sets their own password under the registration rules (≥ 10
chars, confirm must match, common passwords rejected; a rejected password
does not consume the token). On success the account is created with role
`platform_support` and `emailVerified: true` (the invite proved mailbox
control), terms acceptance recorded with timestamp + version, and the
token is consumed (single-use).

- `201 { user, totpEnrolmentRequired: true, enrolmentToken, message }` —
  no session/refresh token: enrolment must come first. `enrolmentToken`
  is a short-lived (30m) single-purpose token that only authorizes the
  2FA enrolment endpoints below; it is not an access token.
- `400 VALIDATION_ERROR` — missing name or weak/mismatched/common password.
- `400 INVALID_INVITE_TOKEN` — unknown token.
- `400 INVITE_EXPIRED` — token past its 48-hour expiry.
- `400 INVITE_REVOKED` — revoked or superseded by a newer invite/resend.
- `400 INVITE_ALREADY_USED` — token already accepted (single-use).
- `429 RATE_LIMITED` — repeated invalid-token attempts from one IP hit the
  progressive lockout (S1-41); password-rule rejections are not counted.
- `409 EMAIL_EXISTS` — the email was registered after the invite was sent.

### POST /api/auth/support/2fa/enrol

Auth: `Authorization: Bearer <enrolmentToken>` (or a `platform_support`
access token). Issues a fresh TOTP secret, stored encrypted and not yet
enabled; calling again before verification replaces the pending secret.

- `200 { secret, otpauthUrl, message }` — `otpauthUrl` is the standard
  `otpauth://totp/Atrio:<email>?...` URI for authenticator apps.
- `403 FORBIDDEN` — not a platform-support account.
- `409 TOTP_ALREADY_ENABLED`.

### POST /api/auth/support/2fa/verify

Auth: as enrol. Request: `{ code }` (6-digit TOTP; ±1 step drift allowed).

- `200 { user, accessToken, refreshToken, tokenType: "Bearer",
totpEnabled: true, twoFactorEnabled: true, twoFactorVerified: true,
recoveryCodes }` — same as Super Admin verify: `recoveryCodes` (8 codes)
  returned once and stored hashed, full session issued. Recovery codes
  can later be presented as `recoveryCode` to support-login (single-use).
- `400 TOTP_ENROLMENT_NOT_STARTED` — enrol was not called first.
- `401 INVALID_TOTP` — wrong code; 2FA stays disabled.
- `429 RATE_LIMITED` — repeated wrong codes hit the progressive lockout
  (S1-41, same shared enrolment flow as `/api/admin/auth/2fa/verify`).
- `409 TOTP_ALREADY_ENABLED`.

### Login behaviour for platform_support

Merchant `POST /api/auth/login` refuses `platform_support` (and
`super_admin`) with `403 ADMIN_LOGIN_REQUIRED` — there is no non-2FA path.
Support sign-in is `POST /api/admin/auth/login` (see Admin auth above):
before enrolment it returns only an `enrolmentToken`; after enrolment a
valid `totpCode` (or single-use recovery code) is required, missing code
`403 TWO_FACTOR_REQUIRED`, wrong code `401 INVALID_TOTP` counting toward
lockout. The support enrolment aliases above and
`/api/admin/auth/2fa/*` share one enrolment-token flow and one TOTP
service; enrolment stores the pending secret encrypted
(`totpPendingSecretEncrypted`) and verify promotes it to
`totpSecretEncrypted` with `totpEnabled: true` / `totpEnrolledAt`.
Invite creation requires a 2FA-verified `super_admin` session.

## POST /api/admin/auth/support-login (S1-49/S1-50/S1-51)

Support sign-in. Request: `{ email, password, totpCode }` (or
`recoveryCode` instead of `totpCode`; single-use).

- `platform_support` accounts ONLY. Merchant and `super_admin` credentials
  are refused with the same generic `401 INVALID_CREDENTIALS`
  ("Invalid email or password") as a wrong password or unknown email, and
  count as lockout failures identically (same progressive lockout as login).
- TOTP is MANDATORY (D-09; RFC 6238, 6 digits, 30s step, ±1 drift), using
  the shared `totp.service` and User fields `totpSecretEncrypted` /
  `totpEnabled` / `totpEnrolledAt`. Missing/wrong/malformed codes:
  `401 INVALID_TOTP`, counted as lockout failures, no session issued.
- Password correct but TOTP not yet enrolled: `403` with
  `{ enrolmentRequired: true, enrolmentToken, user, error: { code: "TOTP_ENROLMENT_REQUIRED" } }`
  — no access/refresh tokens; the enrolment token works only on the 2FA
  enrolment endpoints (`/api/admin/auth/2fa/*`, `/api/auth/support/2fa/*`).
- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }` — same
  session shape as merchant/admin login (rotating refresh, 2FA-verified).
- No Google sign-in for support/admin: no `/api/admin/auth/google`
  endpoint, Google callback and merchant `POST /api/auth/login` refuse
  `super_admin` / `platform_support` with `403 ADMIN_LOGIN_REQUIRED`.

### Admin role restrictions (S1-50/S1-51)

Auth: Bearer access token from a 2FA-verified session; stored role checked
by `requireRole` (`403 FORBIDDEN`, `401` unauthenticated).

| Route                                            | platform_support | super_admin | merchant |
| ------------------------------------------------ | ---------------- | ----------- | -------- |
| `GET /api/admin/status` (deployment/audit stubs) | 200              | 200         | 403      |
| `POST /api/admin/stores/:id/suspend`             | 403              | 501 stub    | 403      |
| `PUT /api/admin/plans/:id`                       | 403              | 501 stub    | 403      |

Suspend/plan handlers are guard-only stubs (`501 NOT_IMPLEMENTED` for
super_admin) until the AD epic, behind these same guards.

## Session ending and parallel refresh (RA-07)

- After logout, session revoke, reuse detection or password reset, access tokens
  of that session family are refused at once (`401 INVALID_TOKEN`).
- Two refresh calls with the same token at the same moment: one rotates, the
  other gets `409 REFRESH_IN_PROGRESS` and should retry with the new stored
  token. A replay after rotation has finished still revokes the family.

## Support accounts (RA-09)

Both endpoints: `super_admin` only, 2FA-verified session.

- `GET /api/admin/support/accounts` returns `200 { accounts: [{ id, name, email,
twoFactorEnabled, createdAt, deactivatedAt }] }`.
- `POST /api/admin/support/accounts/:id/deactivate` returns `200` with the
  account and `status: "deactivated"`. Its sessions and every token already
  issued stop working at once, and later sign-ins get
  `403 ACCOUNT_DEACTIVATED`. `404 SUPPORT_ACCOUNT_NOT_FOUND` for any account
  that is not a support account; `409 ALREADY_DEACTIVATED`.
