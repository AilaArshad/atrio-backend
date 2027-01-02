const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 100 },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      // unique already creates the index; a separate index:true would be a
      // duplicate. One account per email (one store per merchant email).
    },
    // Required for local (password) accounts; Google-only accounts have none.
    passwordHash: {
      type: String,
      default: null,
      select: false,
      required: function requiredForLocal() {
        return this.authProvider !== 'google';
      },
    },
    role: {
      type: String,
      enum: ['merchant', 'super_admin', 'platform_support'],
      default: 'merchant',
      // findByRole (bootstrap/admin checks) must not scan every user (S1-4).
      index: true,
    },
    emailVerified: { type: Boolean, default: false },
    // Google subject id; sparse so local-only accounts (no googleId) do not
    // collide on the unique index. No default: absent, not null.
    googleId: { type: String, unique: true, sparse: true },
    authProvider: {
      type: String,
      enum: ['local', 'google', 'local+google'],
      default: 'local',
    },
    emailVerificationTokenHash: { type: String, default: null, select: false },
    emailVerificationExpiresAt: { type: Date, default: null },
    // Password reset (RA-06, S1-31/S1-32): only the SHA-256 hash of the
    // single-use token is stored, with its expiry.
    passwordResetTokenHash: { type: String, default: null, select: false },
    passwordResetExpiresAt: { type: Date, default: null },
    // Incremented on password reset so tokens issued before the reset are
    // rejected (all sessions signed out).
    tokenVersion: { type: Number, default: 0 },
    // RA-09: set when a Super Admin deactivates a support account.
    deactivatedAt: { type: Date, default: null },
    // TOTP 2FA (S1-54), mandatory for super_admin/platform_support. The
    // secret is stored only AES-256-GCM-encrypted (see totp.service.js);
    // the pending secret holds an enrolment that has not been verified yet.
    // Recovery codes are stored only as SHA-256 hashes, single-use.
    totpEnabled: { type: Boolean, default: false },
    totpSecretEncrypted: { type: String, default: null, select: false },
    totpPendingSecretEncrypted: { type: String, default: null, select: false },
    totpEnrolledAt: { type: Date, default: null },
    recoveryCodeHashes: { type: [String], default: [], select: false },
    termsAcceptedAt: { type: Date, required: true },
    termsVersion: { type: String, required: true },
  },
  { timestamps: true },
);

// Verification/reset lookups query by token hash (S1-4). Partial indexes:
// only accounts with a live token are indexed, so the common null state
// costs nothing and a hash lookup never scans the collection.
userSchema.index(
  { emailVerificationTokenHash: 1 },
  { partialFilterExpression: { emailVerificationTokenHash: { $type: 'string' } } },
);
userSchema.index(
  { passwordResetTokenHash: 1 },
  { partialFilterExpression: { passwordResetTokenHash: { $type: 'string' } } },
);

module.exports = mongoose.models.User || mongoose.model('User', userSchema);
