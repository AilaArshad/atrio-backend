#!/usr/bin/env node
// Secure super-admin bootstrap (S1-55).
//
// Creates the FIRST super_admin account from environment variables only —
// there are no default credentials anywhere in this script or the codebase:
//
//   SUPER_ADMIN_EMAIL=you@example.com \
//   SUPER_ADMIN_PASSWORD='a-strong-password' \
//   SUPER_ADMIN_NAME='Your Name' \        # optional
//   node scripts/bootstrap-super-admin.js
//
// Safety rules:
// - Refuses to run if SUPER_ADMIN_EMAIL / SUPER_ADMIN_PASSWORD are missing.
// - Refuses if ANY super_admin already exists (bootstrap is one-time; later
//   admins are created through admin tooling, not this script).
// - Refuses if the email already belongs to another account.
// - Enforces the same password rules as registration (length, common
//   password blocklist).
// - The password is stored only as a bcrypt hash and is never printed.
// - The new admin has emailVerified: true and 2FA not yet enrolled, so the
//   first admin login returns the enrolment-required state and TOTP must be
//   enrolled before any admin access is granted.
const bcrypt = require('bcryptjs');
const AppError = require('../src/utils/AppError');
const { validatePassword, CURRENT_TERMS_VERSION } = require('../src/services/auth.service');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function createSuperAdmin({
  userRepository,
  env = process.env,
  hashPassword = (pw) => bcrypt.hash(pw, 12),
  logger = console,
} = {}) {
  const email = String(env.SUPER_ADMIN_EMAIL || '')
    .trim()
    .toLowerCase();
  const password = String(env.SUPER_ADMIN_PASSWORD || '');
  const name = String(env.SUPER_ADMIN_NAME || 'Super Admin').trim() || 'Super Admin';

  if (!email || !password) {
    throw new AppError(
      400,
      'SUPER_ADMIN_EMAIL and SUPER_ADMIN_PASSWORD must be set; there are no default credentials',
      'BOOTSTRAP_NOT_CONFIGURED',
    );
  }
  if (!EMAIL_RE.test(email)) {
    throw new AppError(400, 'SUPER_ADMIN_EMAIL must be a valid email', 'VALIDATION_ERROR');
  }
  const passwordErrors = validatePassword(password, password);
  if (passwordErrors.length) {
    throw new AppError(400, passwordErrors.join('; '), 'VALIDATION_ERROR');
  }

  // One-time only: once a super admin exists this script must never create
  // another one, even with valid environment variables.
  const existingAdmin = userRepository.findByRole
    ? await userRepository.findByRole('super_admin')
    : null;
  if (existingAdmin) {
    throw new AppError(
      409,
      'A super admin already exists; bootstrap is disabled',
      'SUPER_ADMIN_EXISTS',
    );
  }
  const existingAccount = await userRepository.findByEmail(email);
  if (existingAccount) {
    throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
  }

  const user = await userRepository.create({
    name,
    email,
    passwordHash: await hashPassword(password),
    role: 'super_admin',
    emailVerified: true,
    authProvider: 'local',
    tokenVersion: 0,
    totpEnabled: false,
    termsAcceptedAt: new Date(),
    termsVersion: env.TERMS_VERSION || CURRENT_TERMS_VERSION,
  });
  logger.log(`Super admin created for ${email}. Sign in via the admin login to enrol 2FA.`);
  return user;
}

async function main() {
  require('dotenv').config();
  if (!process.env.MONGODB_URI) {
    console.error('MONGODB_URI is not set; cannot bootstrap the super admin.');
    process.exitCode = 1;
    return;
  }
  const mongoose = require('mongoose');
  const { createMongooseUserRepository } = require('../src/repositories/user.repository');
  await mongoose.connect(process.env.MONGODB_URI);
  try {
    await createSuperAdmin({ userRepository: createMongooseUserRepository() });
  } finally {
    await mongoose.disconnect();
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`Bootstrap refused: ${err.message}`);
    process.exitCode = 1;
  });
}

module.exports = { createSuperAdmin };
