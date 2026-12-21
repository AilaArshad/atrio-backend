const mongoose = require('mongoose');

// Platform-support invite (S1-44..S1-47): created only by a Super Admin.
// There is no public support registration; an account exists only after the
// invitee accepts with the single-use, expiring (48h) token. Only the
// SHA-256 hash of the token is stored, mirroring verification/reset tokens.
const supportInviteSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
    },
    role: { type: String, enum: ['platform_support'], default: 'platform_support' },
    tokenHash: { type: String, required: true, unique: true, select: false },
    // Indexed for expiry cleanup scans; not TTL, used/revoked invites are
    // kept as the audit trail of who was invited (S1-4).
    expiresAt: { type: Date, required: true, index: true },
    // Set when the invite is accepted (single-use) or superseded by a newer
    // invite for the same email (revokedAt); either makes the token dead.
    usedAt: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
    invitedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  },
  { timestamps: true },
);

// Superseding a pending invite queries by email + still-pending state
// (revokePendingForEmail); the email prefix also serves plain email
// lookups, so no single-field email index is declared (S1-4).
// tokenHash unique above creates the accept-by-token lookup index.
supportInviteSchema.index({ email: 1, usedAt: 1, revokedAt: 1 });

module.exports =
  mongoose.models.SupportInvite || mongoose.model('SupportInvite', supportInviteSchema);
