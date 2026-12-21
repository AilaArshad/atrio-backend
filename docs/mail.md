# Mail Service Interface (S1-7)

One provider-agnostic interface sends all transactional mail. Callers
(the auth service) depend on this interface only; swapping providers
means replacing `src/services/mail.service.js`, not the callers.

**Current provider: Brevo** (`POST https://api.brevo.com/v3/smtp/email`,
`api-key` header). Sending may be paused by the provider (compliance
review), so every caller treats mail failure as non-fatal: the account
action (register, reset request, invite) stands, and the email can be
re-sent. `tests/mail.service.test.js` covers every outcome below with
the Brevo HTTP call mocked.

## Interface

`createMailService({ fetchImpl, env, logger })` — all injectable for
tests; production defaults are the global `fetch`, `process.env`, and
`console`. It returns four methods (incl. `sendWelcomeEmail({ to, name })`), each taking `{ to, name, token }`
(`name` optional) and building the action link itself:

| Method                   | Link                                                        | Validity stated in the email |
| ------------------------ | ----------------------------------------------------------- | ---------------------------- |
| `sendVerificationEmail`  | `{BACKEND_URL}/api/auth/verify-email?token=…`               | 24 h, single use             |
| `sendPasswordResetEmail` | `{FRONTEND_URL}/reset-password?token=…`                     | 1 h, single use              |
| `sendSupportInviteEmail` | `{ADMIN_URL or FRONTEND_URL}/support/accept-invite?token=…` | 48 h, single use             |

The raw token exists only in the email link; the database stores its
SHA-256 hash (see `docs/database-schema.md`). Sender name is `Atrio`.
Every message uses the branded Atrio template (logo mark + ATRIO wordmark, CTA button, Team Atrio signature; user name HTML-escaped) with plain-text and HTML bodies saying what happened,
how long the link lasts, and to ignore the email if it was unexpected.

## Outcomes: skipped / sent / failed

Every method resolves to exactly one of these — except verification,
which throws on failure so its caller can log and offer a resend:

| Situation                                | Verification                                          | Password reset                   | Support invite                   |
| ---------------------------------------- | ----------------------------------------------------- | -------------------------------- | -------------------------------- |
| Not configured (no API key or no sender) | `{ skipped: true }`, warning logged, **no HTTP call** | same                             | same                             |
| Provider 2xx                             | `{ sent: true }`                                      | `{ sent: true }`                 | `{ sent: true }`                 |
| Provider error status                    | **throws** `Brevo send failed with status N`          | `{ failed: true }`, error logged | `{ failed: true }`, error logged |
| Network failure                          | **throws** the fetch error                            | `{ failed: true }`, error logged | `{ failed: true }`, error logged |

Why the difference: registration/resend catch the verification throw,
log it, and still succeed (the merchant can resend). Forgot-password
must return its generic response either way so it never reveals whether
the account exists, and an invite record stands whether or not its
email went out — so reset/invite failures are swallowed inside the
service and reported only as `{ failed: true }` plus a log line.

## Configuration (names only; values live in `.env`, never in git)

| Variable             | Meaning                                                                                                     |
| -------------------- | ----------------------------------------------------------------------------------------------------------- |
| `BREVO_API_KEY`      | Provider API key. Absent ⇒ all mail skips (dev mode)                                                        |
| `BREVO_SENDER_EMAIL` | From address; falls back to `EMAIL_FROM`                                                                    |
| `EMAIL_FROM`         | Fallback from address                                                                                       |
| `FRONTEND_URL`       | Merchant app base for reset/welcome links (default `http://localhost:5173`; trailing slash is trimmed)      |
| `BACKEND_URL`        | Public backend base for verification links; falls back to `GOOGLE_REDIRECT_URI` origin, then `FRONTEND_URL` |
| `ADMIN_URL`          | Admin app base for invite links; falls back to `FRONTEND_URL`                                               |

Unconfigured is a supported state, not an error: local development and
tests run with mail skipping, and the flows remain fully usable except
that no email leaves the machine.

## Adding a message or a provider

- **New message type**: add a method here following the outcome table
  (decide up front: throw or `{ failed: true }`, based on whether the
  caller must stay generic), build its link from the right base URL,
  and add skip/sent/failed tests with a mocked fetch.
- **New provider**: replace the internal `send()` transport, keep the
  three method signatures and outcome semantics identical, update this
  document and `.env.example` names. Callers must not change.
- Never log tokens, links, or the API key. Log lines carry the message
  type and provider status only.
