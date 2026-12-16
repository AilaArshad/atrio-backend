const bcrypt = require('bcryptjs');
const AppError = require('../utils/AppError');
const { isCommonPassword } = require('../utils/commonPasswords');
const { issueTokens } = require('./token.service');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CURRENT_TERMS_VERSION = process.env.TERMS_VERSION || '1.0';

function normalizeEmail(email) {
  return String(email || '')
    .trim()
    .toLowerCase();
}

function validateRegistration(input) {
  const errors = [];
  const name = String(input.name || '').trim();
  const email = normalizeEmail(input.email);
  const password = String(input.password || '');
  const confirmPassword = String(input.confirmPassword || '');
  if (!name) errors.push('Name is required');
  if (!EMAIL_RE.test(email)) errors.push('A valid email is required');
  if (password.length < 10) errors.push('Password must be at least 10 characters');
  if (password !== confirmPassword) errors.push('Passwords do not match');
  if (password && isCommonPassword(password)) {
    errors.push('Password is too common; choose a stronger password');
  }
  if (input.termsAccepted !== true) errors.push('Terms acceptance is required');
  return { errors, name, email, password };
}

function createAuthService({ userRepository, hashPassword, comparePassword, tokens }) {
  const hash = hashPassword || ((pw) => bcrypt.hash(pw, 12));
  const compare = comparePassword || ((pw, hashValue) => bcrypt.compare(pw, hashValue));
  const issue = tokens || issueTokens;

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
      termsAcceptedAt: new Date(),
      termsVersion: CURRENT_TERMS_VERSION,
    });
    return publicUser(user);
  }

  async function login(input = {}) {
    const email = normalizeEmail(input.email);
    const password = String(input.password || '');
    const user = email ? await userRepository.findByEmail(email) : null;
    // Generic error: never reveal whether the email exists (D-09).
    const ok = user && password ? await compare(password, user.passwordHash) : false;
    if (!ok) throw new AppError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    return { user: publicUser(user), ...issue(user) };
  }

  return { register, login };
}

function publicUser(user) {
  return {
    id: String(user._id || user.id),
    name: user.name,
    email: user.email,
    role: user.role || 'merchant',
    emailVerified: Boolean(user.emailVerified),
    termsAcceptedAt: user.termsAcceptedAt,
    termsVersion: user.termsVersion,
  };
}

module.exports = { createAuthService, validateRegistration, CURRENT_TERMS_VERSION };
