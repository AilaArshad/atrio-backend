const mongoose = require('mongoose');

// Server-side session record for one refresh token (S1-34/S1-37, RA-07).
// Only the SHA-256 hash of the refresh token is stored, never the token
// itself. Rotating a refresh token creates a new Session in the same
// familyId and marks the old one revoked with reason 'rotated'; presenting
// a rotated token again is treated as theft and revokes the whole family.
const sessionSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    familyId: { type: String, required: true, index: true },
    refreshTokenHash: { type: String, required: true, unique: true, index: true, select: false },
    expiresAt: { type: Date, required: true, index: true },
    // User tokenVersion at issue time. A password reset increments the
    // user's version (and revokes all sessions), so pre-reset refresh
    // tokens cannot mint new sessions (RA-06 + RA-07).
    tokenVersion: { type: Number, default: 0 },
    revoked: { type: Boolean, default: false, index: true },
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

module.exports = mongoose.models.Session || mongoose.model('Session', sessionSchema);
