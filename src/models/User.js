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
    termsAcceptedAt: { type: Date, required: true },
    termsVersion: { type: String, required: true },
  },
  { timestamps: true },
);

module.exports = mongoose.models.User || mongoose.model('User', userSchema);
