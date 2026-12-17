# Tenant Isolation Pattern (S1-5)

Atrio is multi-tenant: many merchants share one backend and one
database, and no merchant may ever see, guess at, or mutate another
merchant's data. This document is the pattern every endpoint follows,
including the commerce endpoints (stores, products, orders) that arrive
after Sprint 1.

## What a tenant is

In Sprint 1 the tenant boundary is the **account**: the tenant key is
the user id (`users._id`). One store per merchant email, so when store
documents arrive they will carry the owning user's id (and later their
own store id, always resolved through the owner). Platform roles
(`super_admin`, `platform_support`) are not tenants; their cross-account
access is the explicit exception at the bottom of this document.

## The rules

1. **Identity comes from the token, never the client.** The caller id is
   `req.user._id`, loaded by `requireAuth` from the access token's
   `sub`. A `userId` / `ownerId` / `storeId` in the body, query, or
   params is data, never identity, and is ignored for authorization.
2. **Every merchant-owned record carries its owner id** (`user` on
   sessions today; the equivalent field on future collections), indexed
   as the first key of its compound indexes (see
   `docs/database-schema.md`).
3. **Scope the query, don't filter afterwards.** List/read queries
   include the owner in the filter (`listActiveForUser(userId)`), so
   another tenant's records are never even loaded. Loading a record by
   id alone is allowed only when followed immediately by rule 4.
4. **Assert ownership before acting.** Use
   `assertOwnership(callerId, record, { resourceName, code })` from
   `src/middleware/ownership.js` in services, or the
   `requireOwnership(loadFn, options)` middleware on routes that load by
   id. `isOwner(callerId, record)` is for silent/idempotent paths (e.g.
   logout ignoring a refresh token that is not the caller's).
5. **Another tenant's record is a generic 404, never 403.** "Exists but
   not yours" and "does not exist" return byte-identical responses, so
   ids cannot be probed across tenants. 403 is reserved for role
   failures (`requireRole`), where the route itself is not secret.
6. **Responses contain only the caller's data.** No other tenant's ids,
   emails, or metadata in any field, including error details. Secret
   fields (token hashes etc.) are never serialized for anyone.
7. **Writes are owner-scoped too.** Update/delete/revoke operations
   either include the owner in the filter or assert ownership first;
   bulk operations (`revokeAllForUser`) take the caller id as their
   scope, never a client-supplied one.

## Where it is enforced today

| Surface                         | Enforcement                                                                                                 |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `GET /api/auth/me`              | Returns `req.user` (from the token) only; query ids ignored                                                 |
| `GET /api/auth/sessions`        | `listActiveForUser(callerId)` — owner-scoped query                                                          |
| `DELETE /api/auth/sessions/:id` | `assertOwnership` → generic `404 SESSION_NOT_FOUND` for foreign/unknown ids                                 |
| `POST /api/auth/logout`         | `isOwner` — a foreign refresh token in the body revokes nothing                                             |
| `POST /api/auth/refresh`        | Possession of the refresh token itself is the credential; rotation/reuse rules in `docs/database-schema.md` |

`tests/tenant-isolation.test.js` proves both directions (A cannot reach
B, B cannot reach A), the identical-404 property, and id-tampering
resistance. Every new tenant-owned endpoint adds its cross-tenant case
to that file (or its own) in the same PR.

## Checklist for a new tenant-owned endpoint

- [ ] Route behind `requireAuth` (plus `requireRole` if role-restricted)
- [ ] Owner id taken from `req.user`, never from client input
- [ ] Query scoped by owner, or `assertOwnership` / `requireOwnership`
      immediately after loading by id
- [ ] Foreign id and unknown id return the identical generic 404
- [ ] Response shape contains no other tenant's data and no secrets
- [ ] Cross-tenant test: A cannot read/update/delete B's record, B's
      record is unaffected, and the 404 matches the unknown-id 404

## The admin/support exception

`super_admin` and `platform_support` exist to operate the platform, so
admin routes may act across accounts — but only through routes guarded
by `requireRole` **and** a TOTP-verified session
(`requireTwoFactorVerified`), never by relaxing the merchant pattern.
Admin/support accounts cannot use the merchant login, merchants cannot
reach admin routes (403), and there is no public support registration
(invite only). Any future cross-tenant admin capability must be a
deliberate, separately reviewed route, not a flag on a merchant query.
