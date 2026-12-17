# Deployment — What Remains (S1-2)

**Status: not deployed.** Sprint 1 backend is complete and merged on `dev`,
but no live deployment exists yet. This document is the exact remaining
checklist — nothing here has been done or faked, and no new accounts have
been created for it.

## 1. Choose a free host (team decision, not yet made)

Pick one free-tier Node host and confirm its current limits before
committing (free tiers change; re-verify at decision time — see
`docs/provider-shortlist.md`, S1-9):

- Must run Node ≥20, `npm start` (`node src/server.js`), honour `PORT`.
- Must support HTTPS (required for Google OAuth redirect + secure use).
- Note cold-start/sleep behaviour on free tiers and whether the demo can
  tolerate it.
- One instance only for now: login lockout state is in-memory per process,
  so multiple instances would each keep separate lockout counters.

Record the choice in the decision log in `docs/provider-shortlist.md`.

## 2. Environment variables (set on the host, never committed)

Names only — values come from the team's own accounts, entered directly
into the host's env settings (never in chat, code, or this repo).
`.env.example` is the canonical list:

| Variable                                                                    | Notes                                                                                                |
| --------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `NODE_ENV=production`                                                       |                                                                                                      |
| `PORT`                                                                      | Usually injected by the host                                                                         |
| `MONGODB_URI`                                                               | Atlas connection string, after the lockdown in §3                                                    |
| `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`                                   | Long random values, unique to production                                                             |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL`                                     | Optional; defaults apply if unset                                                                    |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`                                  | From the team's Google Cloud OAuth client                                                            |
| `GOOGLE_REDIRECT_URI`                                                       | Must exactly match the deployed callback URL registered in Google console                            |
| `BREVO_API_KEY`, `EMAIL_FROM` / `BREVO_SENDER_EMAIL`                        | Sending is currently paused under provider review — deploy does not unpause it                       |
| `FRONTEND_URL`, `ADMIN_URL`                                                 | Deployed frontend/admin origins; these are the only non-localhost CORS origins                       |
| `TOTP_ENCRYPTION_KEY`, `TOTP_ISSUER`                                        | Required for admin/support 2FA; losing/rotating the key invalidates enrolled admins                  |
| `SUPER_ADMIN_EMAIL`, `SUPER_ADMIN_PASSWORD`, `SUPER_ADMIN_NAME`             | Only for the one-time `scripts/bootstrap-super-admin.js` run, then remove the password from host env |
| `EMAIL_VERIFICATION_TTL_HOURS`, `SUPPORT_INVITE_TTL_HOURS`, `TERMS_VERSION` | Optional; defaults apply if unset                                                                    |
| `LOGIN_MAX_FAILED_ATTEMPTS`, `LOGIN_LOCKOUT_DURATIONS_SECONDS`              | Optional; defaults 5 and 60,300,900,3600                                                             |

## 3. Atlas lockdown (before any real data)

The dev database currently allows network access from anywhere
(`0.0.0.0/0`, test data only). Before production use:

1. Remove the `0.0.0.0/0` network-access entry in Atlas.
2. Allow only the host's egress IPs (or the narrowest range the host
   supports); if the free host has no static egress IP, that is a
   decision point to record, not a reason to silently keep `0.0.0.0/0`.
3. Rotate the database user password (the current one was used while
   access was open) and update `MONGODB_URI` everywhere it is set.
4. Use a separate production database/user from dev.

## 4. Domain + Google/Brevo alignment

- Point the chosen domain/subdomain at the host and confirm HTTPS works.
- Register the exact production `GOOGLE_REDIRECT_URI` in Google console.
- Set `FRONTEND_URL` / `ADMIN_URL` to the real deployed origins (CORS
  refuses everything else).
- Brevo: confirm sender domain authentication (SPF/DKIM) and that sending
  is unpaused before promising verification/reset emails in production.

## 5. First-deploy verification

1. `GET /health` returns OK over HTTPS.
2. Register → verify → login → refresh → logout with a throwaway account.
3. Bootstrap the Super Admin once, enrol TOTP, remove
   `SUPER_ADMIN_PASSWORD` from host env.
4. Confirm unknown CORS origins are refused and helmet headers present
   (covered locally by `tests/security-suite.test.js`).
5. Only then merge `dev` → `staging` (sprint-complete rule); `staging` →
   `master` is the release step. Neither has happened yet.

## Explicitly not done

- No host chosen, no deployment, no domain, no production env set.
- Atlas `0.0.0.0/0` still open on the dev database (test data only).
- Brevo sending still paused; live email unverified.
