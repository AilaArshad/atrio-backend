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
      index: true,
    },
    role: { type: String, enum: ['platform_support'], default: 'platform_support' },
    tokenHash: { type: String, required: true, unique: true, select: false },
    expiresAt: { type: Date, required: true },
    // Set when the invite is accepted (single-use) or superseded by a newer
    // invite for the same email (revokedAt); either makes the token dead.
    usedAt: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
    invitedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  },
  { timestamps: true },
);

module.exports =
  mongoose.models.SupportInvite || mongoose.model('SupportInvite', supportInviteSchema);
