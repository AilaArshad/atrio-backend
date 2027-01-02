# Database Schema (S1-4)

Audit of the Sprint 1 accounts-service collections, verified against the
Mongoose models in `src/models/` and the queries in `src/repositories/`.
`tests/database-schema.test.js` guards the index promises made here, so
this document and the models cannot silently drift apart.

Sprint 1 has exactly four collections. There is no store/product/order
collection yet; when commerce collections arrive, each merchant-owned
document must carry the owning user's id (the tenant key) and follow
`docs/tenant-isolation.md`.

| Collection            | Model                   | Purpose                                                 |
| --------------------- | ----------------------- | ------------------------------------------------------- |
| `users`               | `User.js`               | Accounts: merchants, Super Admin, platform support      |
| `sessions`            | `Session.js`            | One record per refresh token (rotating, family-grouped) |
| `supportinvites`      | `SupportInvite.js`      | Single-use platform-support invites (48 h)              |
| `googleexchangecodes` | `GoogleExchangeCode.js` | One-time Google sign-in exchange codes (5 min)          |

All four use Mongoose `timestamps` (`createdAt`, `updatedAt`).

## users

| Field                        | Type                                                                                | Notes                                                                                                       |
| ---------------------------- | ----------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `name`                       | String, required, trimmed, ≤100                                                     | Display name                                                                                                |
| `email`                      | String, required, lowercase, trimmed, **unique**                                    | Login identity; one account (one store) per merchant email                                                  |
| `passwordHash`               | String, `select: false`                                                             | Required for local accounts; absent/null for Google-only. Never returned by queries by default              |
| `role`                       | Enum `merchant` \| `super_admin` \| `platform_support`, default `merchant`, indexed | Self-registration can only ever create `merchant`; admin roles come from the bootstrap script / invite flow |
| `emailVerified`              | Boolean, default `false`                                                            | Gate for publish/AI quota (D-09)                                                                            |
| `googleId`                   | String, **unique, sparse**                                                          | Google subject id; sparse so local-only accounts (field absent) do not collide                              |
| `authProvider`               | Enum `local` \| `google` \| `local+google`, default `local`                         | How the account can sign in                                                                                 |
| `emailVerificationTokenHash` | String, `select: false`, partial index                                              | SHA-256 hash only; the raw token exists only in the email link                                              |
| `emailVerificationExpiresAt` | Date                                                                                | 24 h default (`EMAIL_VERIFICATION_TTL_HOURS`)                                                               |
| `passwordResetTokenHash`     | String, `select: false`, partial index                                              | SHA-256 hash only, single-use                                                                               |
| `passwordResetExpiresAt`     | Date                                                                                | 1 h                                                                                                         |
| `tokenVersion`               | Number, default `0`                                                                 | Incremented on password reset; access/refresh tokens issued before are rejected                             |
| `deactivatedAt`              | Date, default `null`                                                                | Set when a Super Admin deactivates a support account (RA-09)                                                |
| `totpEnabled`                | Boolean, default `false`                                                            | Mandatory for `super_admin` / `platform_support`, optional for merchants                                    |
| `totpSecretEncrypted`        | String, `select: false`                                                             | AES-256-GCM encrypted at rest, never plaintext                                                              |
| `totpPendingSecretEncrypted` | String, `select: false`                                                             | Enrolment started but not yet verified                                                                      |
| `totpEnrolledAt`             | Date                                                                                |                                                                                                             |
| `recoveryCodeHashes`         | [String], `select: false`                                                           | SHA-256 hashes, single-use                                                                                  |
| `termsAcceptedAt`            | Date, required                                                                      | Terms acceptance is recorded, not assumed                                                                   |
| `termsVersion`               | String, required                                                                    | Version accepted (`TERMS_VERSION`)                                                                          |

## sessions

One record per issued refresh token. Rotation creates a new record in the
same `familyId` and revokes the old one with reason `rotated`; presenting
a rotated token again is treated as theft and revokes the whole family.

| Field                   | Type                                                                                            | Notes                                                                      |
| ----------------------- | ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `user`                  | ObjectId ref `User`, required                                                                   | Tenant/owner key (see tenant-isolation doc)                                |
| `familyId`              | String, required                                                                                | Groups every rotation of one sign-in                                       |
| `refreshTokenHash`      | String, required, **unique**, `select: false`                                                   | SHA-256 hash only; the raw refresh token is never stored                   |
| `expiresAt`             | Date, required, indexed                                                                         | Indexed for expiry cleanup scans; deliberately **not** a TTL index (below) |
| `tokenVersion`          | Number, default `0`                                                                             | User's version at issue time; mismatch after reset refuses refresh         |
| `twoFactorVerified`     | Boolean, default `false`                                                                        | True only for admin sessions that passed TOTP; preserved across rotation   |
| `revoked` / `revokedAt` | Boolean / Date                                                                                  |                                                                            |
| `revokedReason`         | Enum `rotated` \| `logout` \| `reuse_detected` \| `password_reset` \| `session_revoked` \| null | Audit trail for why a session died                                         |
| `replacedBySessionId`   | ObjectId ref `Session`                                                                          | Rotation chain link                                                        |
| `lastUsedAt`            | Date                                                                                            | Sessions list sorts by this                                                |
| `userAgent` / `ip`      | String, ≤512 / ≤64                                                                              | Device metadata shown in the sessions list                                 |

## supportinvites

Created only by a Super Admin. There is no public support registration;
the account exists only after the invitee accepts with the token.

| Field       | Type                                                  | Notes                                                                                        |
| ----------- | ----------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `email`     | String, required, lowercase, trimmed                  | Invitee; a fresh invite supersedes pending ones for the same email                           |
| `role`      | Enum [`platform_support`], default `platform_support` | An invite can never grant Super Admin                                                        |
| `tokenHash` | String, required, **unique**, `select: false`         | SHA-256 hash only, single-use                                                                |
| `expiresAt` | Date, required, indexed                               | 48 h default (`SUPPORT_INVITE_TTL_HOURS`); not TTL, used/revoked invites are the audit trail |
| `usedAt`    | Date                                                  | Set on accept (single-use claim is atomic in the repository)                                 |
| `revokedAt` | Date                                                  | Set when superseded by a newer invite                                                        |
| `invitedBy` | ObjectId ref `User`                                   | Which Super Admin issued it                                                                  |

## googleexchangecodes

Issued by a successful Google callback for the secure redirect hand-off
(RA-03, see `docs/contracts/auth.md`): the browser is redirected to the
frontend with the raw code, and the frontend exchanges it once for tokens.
No session exists until that exchange.

| Field       | Type                                          | Notes                                                                |
| ----------- | --------------------------------------------- | -------------------------------------------------------------------- |
| `user`      | ObjectId ref `User`, required, indexed        | Merchant the code signs in once exchanged                            |
| `codeHash`  | String, required, **unique**, `select: false` | SHA-256 hash only; the raw code exists only in the redirect URL      |
| `expiresAt` | Date, required, **TTL index** (`expires: 0`)  | 5 minutes; MongoDB deletes the record at expiry (see TTL note below) |
| `usedAt`    | Date                                          | Set by the atomic claim on exchange (single-use, replay-proof)       |

## Tokens and roles, in one place

- **Access token**: short-lived JWT, not stored. Carries `sub` (user id),
  `role`, `tokenVersion`, session/family ids, and `twoFactorVerified`
  for admin sessions. Verified on every request against the user record's
  `tokenVersion`.
- **Refresh token**: opaque, stored only as a SHA-256 hash in `sessions`,
  single-use with rotation + reuse detection (above).
- **Email verification / password reset / support invite tokens**: opaque,
  stored only as SHA-256 hashes on `users` / `supportinvites`,
  single-use and expiring (24 h / 1 h / 48 h defaults).
- **Google exchange code**: opaque, stored only as a SHA-256 hash in
  `googleexchangecodes`, single-use, 5 minutes. It is the only credential
  that ever appears in a redirect URL; access/refresh tokens never do.
- **Enrolment token**: short-lived JWT accepted only by the TOTP
  enrolment endpoints; rejected everywhere else.
- **Roles**: `merchant` (self-registered), `super_admin` (bootstrap
  script only), `platform_support` (invite only). Admin roles require
  TOTP 2FA before any admin route answers.

## Indexes: every repository query has one

| Query (repository)                                                | Index                                                          |
| ----------------------------------------------------------------- | -------------------------------------------------------------- |
| `findByEmail`                                                     | `users.email` unique                                           |
| `findByGoogleId`                                                  | `users.googleId` unique sparse                                 |
| `findByRole`                                                      | `users.role`                                                   |
| `findByVerificationTokenHash`                                     | `users.emailVerificationTokenHash` partial (`$type: 'string'`) |
| `findByPasswordResetTokenHash`                                    | `users.passwordResetTokenHash` partial (`$type: 'string'`)     |
| `findByRefreshTokenHash`                                          | `sessions.refreshTokenHash` unique                             |
| `listActiveForUser` (filter owner+active, sort `lastUsedAt` desc) | `sessions {user: 1, revoked: 1, lastUsedAt: -1}`               |
| `revokeAllForUser`                                                | same compound (prefix)                                         |
| `revokeFamily`                                                    | `sessions {familyId: 1, revoked: 1}`                           |
| expiry cleanup scans                                              | `sessions.expiresAt`, `supportinvites.expiresAt`               |
| `findByTokenHash` (invite accept)                                 | `supportinvites.tokenHash` unique                              |
| `revokePendingForEmail`                                           | `supportinvites {email: 1, usedAt: 1, revokedAt: 1}`           |
| `claimByCodeHash` (Google exchange)                               | `googleexchangecodes.codeHash` unique                          |

By-id lookups use the default `_id` index. Partial token-hash indexes
only contain accounts with a live token, so the common `null` state
costs nothing.

### Changes made by the S1-4 audit

- Added: `users.role`, partial indexes on both user token hashes,
  `sessions {user, revoked, lastUsedAt}` and `{familyId, revoked}`
  compounds, `supportinvites {email, usedAt, revokedAt}` compound and
  `supportinvites.expiresAt`.
- Removed redundant duplicates: `index: true` next to `unique: true`
  (`users.email`, `sessions.refreshTokenHash` — unique already builds
  the index), and single-field `sessions.user` / `familyId` / `revoked`
  / `supportinvites.email` indexes that are prefixes of the new
  compounds. Fewer indexes = cheaper writes on every login/rotation.
- Verified already-correct: email unique, googleId unique+sparse,
  refresh-token-hash unique, invite token-hash unique, session family
  grouping, all secret fields `select: false`.

Index builds run in the background by default in Mongoose/MongoDB; on
the current (small, test-data) database they complete immediately. No
data migration is needed: no field was added, renamed, or retyped.

### Why no TTL indexes

`sessions.expiresAt` and `supportinvites.expiresAt` are plain indexes,
not TTL. The one exception is `googleexchangecodes.expiresAt`: a dead
5-minute exchange code has no audit/reuse-detection value (a replay just
finds nothing and is refused), so it carries a TTL index and MongoDB
deletes it at expiry. A TTL index would delete a rotated session record at expiry —
and with it the evidence that a presented rotated token is reuse
(theft). Revoked/used records are the audit trail. If cleanup is wanted
later, delete records well past expiry (e.g. 30 days) in a scheduled
job, never at expiry itself.

## Invariants to keep

1. Raw tokens and plaintext secrets are never stored — hashes (tokens,
   recovery codes, passwords) or AES-256-GCM ciphertext (TOTP secret).
2. Secret fields stay `select: false`; repositories opt in explicitly
   (`+field`) and strip secrets before returning user records.
3. Every new query pattern ships with its index in the same PR, and this
   document + `tests/database-schema.test.js` are updated with it.
4. Every merchant-owned document carries its owner id and is only ever
   queried scoped by it (`docs/tenant-isolation.md`).
