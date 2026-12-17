# Auth API Contract v1

Base: `/api/auth`. JSON. Errors: `{ "error": { "message": string, "code": string } }`.

## POST /api/auth/register (RA-01, S1-11/S1-12)

Request: `{ name, email, password, confirmPassword, termsAccepted: true }`

Rules: valid email (stored lowercase, unique — one store per merchant email);
password ≥ 10 chars, confirm must match, common passwords rejected;
terms acceptance required and recorded with timestamp + version.
Password stored only as bcrypt hash; never returned.

- `201 { user: { id, name, email, role, emailVerified: false, termsAcceptedAt, termsVersion } }`
- `400 VALIDATION_ERROR`, `409 EMAIL_EXISTS`

Email verification is required before publishing/AI quota (D-09). Registration
triggers a verification email; registration still succeeds if sending fails.

## POST /api/auth/login (RA-04, S1-23/S1-24)

Request: `{ email, password }`

- `200 { user, accessToken, refreshToken, tokenType: "Bearer" }`
  Access token short-lived (default 15m), refresh default 7d; rotation on
  refresh endpoint is a later task.
- `401 INVALID_CREDENTIALS` — generic "Invalid email or password" for both
  unknown email and wrong password.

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
