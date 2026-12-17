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
      index: true,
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
    // TOTP 2FA (D-09, S1-49..S1-51): mandatory for super_admin /
    // platform_support. Only the AES-256-GCM encrypted secret is stored
    // (see services/totp.service.js); totpEnabledAt is set when enrolment
    // completes. Both absent/null = not enrolled.
    totpSecretEncrypted: { type: String, default: null, select: false },
    totpEnabledAt: { type: Date, default: null },
    termsAcceptedAt: { type: Date, required: true },
    termsVersion: { type: String, required: true },
  },
  { timestamps: true },
);

module.exports = mongoose.models.User || mongoose.model('User', userSchema);
