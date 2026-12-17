const mongoose = require('mongoose');

// Server-side session record for one refresh token (S1-34/S1-37, RA-07).
// Only the SHA-256 hash of the refresh token is stored, never the token
// itself. Rotating a refresh token creates a new Session in the same
// familyId and marks the old one revoked with reason 'rotated'; presenting
// a rotated token again is treated as theft and revokes the whole family.
const sessionSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    familyId: { type: String, required: true },
    // unique creates the lookup index for refresh-by-hash; no duplicate index.
    refreshTokenHash: { type: String, required: true, unique: true, select: false },
    expiresAt: { type: Date, required: true, index: true },
    // User tokenVersion at issue time. A password reset increments the
    // user's version (and revokes all sessions), so pre-reset refresh
    // tokens cannot mint new sessions (RA-06 + RA-07).
    tokenVersion: { type: Number, default: 0 },
    // True only for admin sessions that passed TOTP 2FA (S1-54/S1-56);
    // refresh preserves it so rotated admin tokens keep the claim, and
    // merchant sessions can never gain it by refreshing.
    twoFactorVerified: { type: Boolean, default: false },
    revoked: { type: Boolean, default: false },
    revokedAt: { type: Date, default: null },
    revokedReason: {
      type: String,
      enum: ['rotated', 'logout', 'reuse_detected', 'password_reset', 'session_revoked', null],
      default: null,
    },
    replacedBySessionId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Session',
      default: null,
    },
    lastUsedAt: { type: Date, default: Date.now },
    userAgent: { type: String, maxlength: 512, default: null },
    ip: { type: String, maxlength: 64, default: null },
  },
  { timestamps: true },
);

// Compound indexes matched to the repository queries (S1-4 audit, see
// docs/database-schema.md). Single-field user/familyId/revoked indexes
// would be redundant prefixes of these, so they are not declared.
// - Sessions list + revoke-all-for-user: filter by owner (and revoked),
//   list sorts most-recently-used first.
// - Revoke-family (rotation reuse, logout, session revoke): family + active.
sessionSchema.index({ user: 1, revoked: 1, lastUsedAt: -1 });
sessionSchema.index({ familyId: 1, revoked: 1 });
// expiresAt keeps its single-field index for expiry cleanup scans. It is
// deliberately NOT a TTL index: rotated/revoked records must survive until
// expiry so presenting a rotated token again is detected as reuse.

module.exports = mongoose.models.Session || mongoose.model('Session', sessionSchema);
