const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const AppError = require('../utils/AppError');
const { isCommonPassword } = require('../utils/commonPasswords');
const { issueTokens } = require('./token.service');
const { createMailService } = require('./mail.service');
const { createGoogleService } = require('./google.service');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CURRENT_TERMS_VERSION = process.env.TERMS_VERSION || '1.0';
const PASSWORD_RESET_TTL_MS = 60 * 60 * 1000; // 1 hour (RA-06)

function normalizeEmail(email) {
  return String(email || '')
    .trim()
    .toLowerCase();
}

// Shared by registration and password reset (RA-06): same rules both places.
function validatePassword(password, confirmPassword) {
  const errors = [];
  if (password.length < 10) errors.push('Password must be at least 10 characters');
  if (password !== confirmPassword) errors.push('Passwords do not match');
  if (password && isCommonPassword(password)) {
    errors.push('Password is too common; choose a stronger password');
  }
  return errors;
}

function validateRegistration(input) {
  const errors = [];
  const name = String(input.name || '').trim();
  const email = normalizeEmail(input.email);
  const password = String(input.password || '');
  const confirmPassword = String(input.confirmPassword || '');
  if (!name) errors.push('Name is required');
  if (!EMAIL_RE.test(email)) errors.push('A valid email is required');
  errors.push(...validatePassword(password, confirmPassword));
  if (input.termsAccepted !== true) errors.push('Terms acceptance is required');
  return { errors, name, email, password };
}

const VERIFICATION_TTL_MS = Number(process.env.EMAIL_VERIFICATION_TTL_HOURS || 24) * 60 * 60 * 1000;

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function createAuthService({
  userRepository,
  hashPassword,
  comparePassword,
  tokens,
  mailService,
  googleService,
  logger = console,
  now = () => new Date(),
}) {
  const mail = mailService || createMailService({ logger });
  const hash = hashPassword || ((pw) => bcrypt.hash(pw, 12));
  const compare = comparePassword || ((pw, hashValue) => bcrypt.compare(pw, hashValue));
  const issue = tokens || issueTokens;
  const google = googleService || createGoogleService();

  // Single-use expiring verification token (S1-13). Only the SHA-256 hash is
  // stored; issuing a new token overwrites the old hash, invalidating it.
  async function issueVerification(user) {
    const token = crypto.randomBytes(32).toString('hex');
    await userRepository.update(user._id || user.id, {
      emailVerificationTokenHash: hashToken(token),
      emailVerificationExpiresAt: new Date(now().getTime() + VERIFICATION_TTL_MS),
    });
    await mail.sendVerificationEmail({ to: user.email, name: user.name, token });
  }

  async function register(input = {}) {
    const { errors, name, email, password } = validateRegistration(input);
    if (errors.length) throw new AppError(400, errors.join('; '), 'VALIDATION_ERROR');
    const existing = await userRepository.findByEmail(email);
    if (existing) {
      throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
    }
    const user = await userRepository.create({
      name,
      email,
      passwordHash: await hash(password),
      role: 'merchant',
      emailVerified: false,
      authProvider: 'local',
      tokenVersion: 0,
      termsAcceptedAt: new Date(),
      termsVersion: CURRENT_TERMS_VERSION,
    });
    // Registration must not fail if verification email sending fails
    // (e.g. provider review pause); log and let the merchant resend.
    try {
      await issueVerification(user);
    } catch (err) {
      logger.error('Verification email failed after registration:', err.message);
    }
    return publicUser(user);
  }

  async function verifyEmail(token) {
    const invalid = () =>
      new AppError(
        400,
        'Verification link is invalid or has expired',
        'INVALID_VERIFICATION_TOKEN',
      );
    if (!token) throw invalid();
    const user = await userRepository.findByVerificationTokenHash(hashToken(token));
    if (!user || !user.emailVerificationExpiresAt) throw invalid();
    if (new Date(user.emailVerificationExpiresAt).getTime() < now().getTime()) throw invalid();
    await userRepository.update(user._id || user.id, {
      emailVerified: true,
      emailVerificationTokenHash: null,
      emailVerificationExpiresAt: null,
    });
    return { email: user.email, emailVerified: true };
  }

  async function resendVerification(input = {}) {
    const email = normalizeEmail(input.email);
    const user = email ? await userRepository.findByEmail(email) : null;
    if (user && !user.emailVerified) {
      try {
        await issueVerification(user);
      } catch (err) {
        logger.error('Verification email resend failed:', err.message);
      }
    }
    // Generic response: never reveal whether the account exists.
    return {
      message: 'If an unverified account exists for this email, a verification link has been sent.',
    };
  }

  async function login(input = {}) {
    const email = normalizeEmail(input.email);
    const password = String(input.password || '');
    const user = email ? await userRepository.findByEmail(email) : null;
    // Generic error: never reveal whether the email exists (D-09).
    // Google-only accounts have no password hash and cannot password-login.
    const ok =
      user && password && user.passwordHash ? await compare(password, user.passwordHash) : false;
    if (!ok) throw new AppError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    return { user: publicUser(user), ...issue(user) };
  }

  function getGoogleAuthUrl({ termsAccepted } = {}) {
    return google.getAuthorizationUrl({ termsAccepted: termsAccepted === true });
  }

  // Google callback + account linking (RA-03, S1-19/S1-20, D-09):
  // - Google email must be verified by Google.
  // - Same verified email links Google to the existing verified account.
  // - An existing UNVERIFIED account is never silently merged: refused.
  // - A new account is created only when terms were accepted.
  async function googleCallback({ code, state, termsAccepted } = {}) {
    if (!code) throw new AppError(400, 'Authorization code is required', 'VALIDATION_ERROR');
    const stateData = google.decodeState(state);
    const terms = termsAccepted === true || stateData.termsAccepted === true;
    const profile = await google.fetchProfile(code);
    if (!profile.emailVerified) {
      throw new AppError(403, 'Google account email is not verified', 'GOOGLE_EMAIL_UNVERIFIED');
    }

    if (userRepository.findByGoogleId) {
      const byGoogleId = await userRepository.findByGoogleId(profile.googleId);
      if (byGoogleId) return { user: publicUser(byGoogleId), ...issue(byGoogleId) };
    }

    const existing = await userRepository.findByEmail(profile.email);
    if (existing) {
      if (!existing.emailVerified) {
        throw new AppError(
          409,
          'An unverified account with this email already exists; ' +
            'verify that account before linking Google',
          'ACCOUNT_EMAIL_UNVERIFIED',
        );
      }
      if (existing.googleId && existing.googleId !== profile.googleId) {
        throw new AppError(
          409,
          'This account is already linked to a different Google account',
          'GOOGLE_ACCOUNT_CONFLICT',
        );
      }
      const linked =
        (await userRepository.update(existing._id || existing.id, {
          googleId: profile.googleId,
          authProvider: existing.authProvider === 'google' ? 'google' : 'local+google',
        })) || existing;
      return { user: publicUser(linked), ...issue(linked) };
    }

    if (!terms) {
      throw new AppError(400, 'Terms acceptance is required', 'TERMS_REQUIRED');
    }
    const user = await userRepository.create({
      name: profile.name || profile.email.split('@')[0],
      email: profile.email,
      passwordHash: null,
      role: 'merchant',
      emailVerified: true,
      googleId: profile.googleId,
      authProvider: 'google',
      tokenVersion: 0,
      termsAcceptedAt: new Date(),
      termsVersion: CURRENT_TERMS_VERSION,
    });
    return { user: publicUser(user), ...issue(user) };
  }

  // RA-06 (S1-31): always the same generic response, whether or not an
  // account exists, so the endpoint cannot be used to probe registered
  // emails. A single-use token (1 hour) is created only for accounts that
  // have a password; Google-only accounts are excluded silently. Only the
  // SHA-256 hash is stored; issuing a new token overwrites the old one.
  async function forgotPassword(input = {}) {
    const email = normalizeEmail(input.email);
    try {
      const user = email ? await userRepository.findByEmail(email) : null;
      if (user && user.passwordHash) {
        const token = crypto.randomBytes(32).toString('hex');
        await userRepository.update(user._id || user.id, {
          passwordResetTokenHash: hashToken(token),
          passwordResetExpiresAt: new Date(now().getTime() + PASSWORD_RESET_TTL_MS),
        });
        // Mail failure (e.g. Brevo compliance-review pause) must not change
        // the response or fail the request.
        try {
          if (mail.sendPasswordResetEmail) {
            await mail.sendPasswordResetEmail({ to: user.email, name: user.name, token });
          }
        } catch (err) {
          logger.error('Password reset email failed:', err.message);
        }
      }
    } catch (err) {
      logger.error('Forgot-password handling failed:', err.message);
    }
    return {
      message:
        'If an account with a password exists for this email, a password reset link has been sent.',
    };
  }

  // RA-06 (S1-32): valid token sets the new password, clears the token
  // (single-use) and increments tokenVersion so every session/token issued
  // before the reset is rejected. Unknown, expired and reused tokens get
  // the same generic refusal.
  async function resetPassword(input = {}) {
    const token = String(input.token || '');
    const newPassword = String(input.newPassword || '');
    const confirmPassword = String(input.confirmPassword || '');
    const errors = validatePassword(newPassword, confirmPassword);
    if (errors.length) throw new AppError(400, errors.join('; '), 'VALIDATION_ERROR');
    const invalid = () =>
      new AppError(400, 'Reset link is invalid or has expired', 'INVALID_RESET_TOKEN');
    if (!token) throw invalid();
    const user = await userRepository.findByPasswordResetTokenHash(hashToken(token));
    if (!user || !user.passwordResetExpiresAt) throw invalid();
    if (new Date(user.passwordResetExpiresAt).getTime() < now().getTime()) throw invalid();
    await userRepository.update(user._id || user.id, {
      passwordHash: await hash(newPassword),
      passwordResetTokenHash: null,
      passwordResetExpiresAt: null,
      tokenVersion: (user.tokenVersion || 0) + 1,
    });
    return { message: 'Password has been reset. Please sign in with your new password.' };
  }

  return {
    register,
    login,
    verifyEmail,
    resendVerification,
    getGoogleAuthUrl,
    googleCallback,
    forgotPassword,
    resetPassword,
  };
}

function publicUser(user) {
  return {
    id: String(user._id || user.id),
    name: user.name,
    email: user.email,
    role: user.role || 'merchant',
    emailVerified: Boolean(user.emailVerified),
    authProvider: user.authProvider || 'local',
    termsAcceptedAt: user.termsAcceptedAt,
    termsVersion: user.termsVersion,
  };
}

module.exports = {
  createAuthService,
  validateRegistration,
  validatePassword,
  publicUser,
  CURRENT_TERMS_VERSION,
  hashToken,
  PASSWORD_RESET_TTL_MS,
};
