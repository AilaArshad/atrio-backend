# Demo Prep — Sprint 1 Backend (S1-57)

Demo script for the Sprint 1 accounts service on `dev`. Everything below is
exercised by the automated suite (`npm test`); this script is the manual,
narrated version. Endpoint details: `docs/contracts/auth.md`. Story-to-test
mapping: `docs/acceptance-checklist.md`.

## Before the demo

```bash
npm install
cp .env.example .env   # fill local values; never commit .env
npm test               # full suite green before showing anything
npm run dev            # http://localhost:5000/health
```

Use throwaway demo accounts only — never real merchant data or real
passwords (free-tier / test-data rule).

## Script (in order)

1. **Register** — `POST /api/auth/register` with name, email, password
   (≥10 chars, confirm match, common passwords refused) and
   `termsAccepted: true`. Show: `201`, `emailVerified: false`, no password
   hash or token hash in the response; terms acceptance recorded with
   timestamp + version.
2. **Verify email** — open the verification link
   (`GET /api/auth/verify-email?token=…`). Show: verified, link is
   single-use (second click refused generically), welcome email follows
   verification (not registration). Before verifying,
   `GET /api/merchant/publish-readiness` is refused by the verified-email
   gate; after verifying it opens.
3. **Login** — `POST /api/auth/login`. Show: access + refresh tokens,
   wrong password and unknown email get the identical generic `401`,
   repeated failures lock the account (`429 ACCOUNT_LOCKED` +
   `Retry-After`, progressive 1m/5m/15m/60m).
4. **Google** — `GET /api/auth/google` → callback. Show: a verified Google
   account registers/links only to the same verified email (no silent
   merge), a linked merchant can sign in with Google, and Google never
   signs in admin/support accounts.
5. **Password reset** — `POST /api/auth/forgot-password` (generic `200`
   whether the email exists or not) → reset link →
   `POST /api/auth/reset-password`. Show: link single-use and expiring,
   old password refused, all previous sessions/tokens invalidated
   (sign out everywhere).
6. **Sessions** — `GET /api/auth/sessions` lists active sessions;
   `DELETE /api/auth/sessions/:id` revokes one (another account's id gets
   the same generic `404` as an unknown id); refresh rotates the refresh
   token and reuse of an old one revokes the family.
7. **Admin 2FA** — `POST /api/admin/auth/login` with the bootstrapped
   Super Admin. Show: password alone is not enough — first login forces
   TOTP enrolment (`403 TOTP_ENROLMENT_REQUIRED` + enrolment-only token),
   later logins need the 6-digit code; admin routes refuse tokens without
   a 2FA-verified session.
8. **Support** — Super Admin invites support
   (`POST /api/admin/support/invites`), support accepts the invite,
   enrols in mandatory TOTP, and signs in via
   `POST /api/admin/auth/support-login`. Show the role matrix:
   support can read `GET /api/admin/status` but cannot suspend stores or
   edit plans (`403`); merchants get `403` on all admin routes.

## Honest limits (say these out loud)

- **Email sending (Brevo) is paused** under provider compliance review.
  Verification/reset/invite/welcome sending is implemented and tested with
  Brevo mocked, but a live demo inbox may receive nothing until sending is
  re-enabled; registration still succeeds and resend works once unpaused.
  Do not claim live email delivery.
- **Google sign-in needs real env config** (`GOOGLE_CLIENT_ID`,
  `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` matching the Google
  console). Tests mock Google HTTP; a live Google demo only works with
  those values set for the demo origin.
- **2FA needs an authenticator app on a phone** (any TOTP app) for the
  admin/support steps; there is no SMS/email fallback, by design.
- **Lockout state is in-memory per process** — restarting the server
  clears it, and it is not shared between instances yet.
- **Not deployed yet** — see `docs/deployment.md` (S1-2) for exactly what
  remains. The demo runs locally.
- Suspend/plan admin handlers are guard-only `501` stubs until the AD
  epic; the guards and role matrix around them are real.
