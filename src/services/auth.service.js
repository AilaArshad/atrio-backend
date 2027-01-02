const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const AppError = require('../utils/AppError');
const { assertOwnership, isOwner } = require('../middleware/ownership');
const { isCommonPassword } = require('../utils/commonPasswords');
const tokenService = require('./token.service');
const { createInMemorySessionRepository } = require('../repositories/session.repository');
const { createMailService } = require('./mail.service');
const { createBreachedPasswordService } = require('./breachedPassword.service');
const { createGoogleService } = require('./google.service');
const {
  createLoginAttemptService,
  lockedError,
  rateLimitedError,
} = require('./loginAttempt.service');
const {
  createInMemorySupportInviteRepository,
} = require('../repositories/supportInvite.repository');
const {
  createInMemoryGoogleExchangeCodeRepository,
} = require('../repositories/googleExchangeCode.repository');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CURRENT_TERMS_VERSION = process.env.TERMS_VERSION || '1.0';
const PASSWORD_RESET_TTL_MS = 60 * 60 * 1000; // 1 hour (RA-06)
const SUPPORT_INVITE_TTL_MS = Number(process.env.SUPPORT_INVITE_TTL_HOURS || 48) * 60 * 60 * 1000; // 48 hours
const GOOGLE_EXCHANGE_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes (RA-03 redirect)

function normalizeEmail(email) {
  return String(email || '')
    .trim()
    .toLowerCase();
}

// Shared by registration and password reset (RA-06): same rules both places.
// bcrypt reads only the first 72 bytes, so longer passwords are refused rather
// than silently truncated.
const MAX_PASSWORD_BYTES = 72;
const MAX_NAME_LENGTH = 100;
const BREACHED_MESSAGE = 'This password has appeared in a data breach; choose a different password';

function validatePassword(password, confirmPassword) {
  const errors = [];
  if (password.length < 10) errors.push('Password must be at least 10 characters');
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    errors.push('Password must be at most 72 characters');
  }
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
  if (name.length > MAX_NAME_LENGTH) errors.push('Name must be at most 100 characters');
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
  sessionRepository,
  hashPassword,
  comparePassword,
  tokens,
  mailService,
  googleService,
  loginAttempts,
  supportInviteRepository,
  googleExchangeCodeRepository,
  breachChecker,
  logger = console,
  now = () => new Date(),
}) {
  const mail = mailService || createMailService({ logger });
  const hash = hashPassword || ((pw) => bcrypt.hash(pw, 12));
  const compare = comparePassword || ((pw, hashValue) => bcrypt.compare(pw, hashValue));
  // `tokens` may inject (part of) the token.service interface in tests.
  const tokenSvc =
    tokens && typeof tokens === 'object' ? { ...tokenService, ...tokens } : tokenService;
  // Routes inject the Mongoose session repository; the in-memory fallback
  // keeps the service usable standalone (tests, no-DB dev) without silently
  // pretending sessions persist across restarts in production wiring.
  const sessions = sessionRepository || createInMemorySessionRepository();
  const google = googleService || createGoogleService();
  // Progressive login lockout (S1-39/S1-40, RA-08). Injectable so tests can
  // supply a fake clock / config and reset state between cases.
  const attempts = loginAttempts || createLoginAttemptService();
  // No network calls from the test suite unless a checker is injected.
  const breaches =
    breachChecker ||
    (process.env.NODE_ENV === 'test'
      ? { isBreached: async () => false }
      : createBreachedPasswordService({ logger }));

  async function assertNotBreached(password) {
    if (await breaches.isBreached(password)) {
      throw new AppError(400, BREACHED_MESSAGE, 'VALIDATION_ERROR');
    }
  }

  // Rate limiting beyond login (S1-41, RA-08), reusing the loginAttempt
  // tracker with purpose-namespaced identifiers so endpoints throttle
  // independently: e.g. forgot-password spam for an email never locks that
  // account's login (bare-email key), and token guessing is throttled per IP.
  // Same threshold/schedule config as login (LOGIN_MAX_FAILED_ATTEMPTS /
  // LOGIN_LOCKOUT_DURATIONS_SECONDS).
  function assertNotThrottled(identifier, ip) {
    const lock = attempts.check(identifier, ip);
    if (lock.locked) throw rateLimitedError(lock.retryAfterSeconds);
  }

  // Records a failed credential/token attempt; the failure that reaches the
  // threshold is itself answered 429 (like login), earlier ones keep their
  // usual generic refusal.
  function recordThrottledFailure(identifier, ip) {
    const after = attempts.recordFailure(identifier, ip);
    if (after.locked) throw rateLimitedError(after.retryAfterSeconds);
  }
  // Support invites (S1-44..S1-47). Routes inject the Mongoose repository;
  // the in-memory fallback keeps the service usable standalone, mirroring
  // the session repository pattern above.
  const supportInvites = supportInviteRepository || createInMemorySupportInviteRepository();
  // Google exchange codes (RA-03 redirect). Routes inject the Mongoose
  // repository; the in-memory fallback keeps the service usable standalone,
  // mirroring the session/support-invite repository pattern above.
  const googleExchangeCodes =
    googleExchangeCodeRepository || createInMemoryGoogleExchangeCodeRepository();

  // Creates a server-side session and the refresh token bound to it. Only
  // the SHA-256 hash of the refresh token is stored (S1-34/S1-37, RA-07).
  // The user's current tokenVersion is recorded so a later password reset
  // (which increments it) also invalidates this session's refresh token.
  async function createSession(user, familyId, meta = {}, { twoFactorVerified = false } = {}) {
    const refreshToken = tokenSvc.generateRefreshToken();
    const issuedAt = now();
    const session = await sessions.create({
      user: user._id || user.id,
      familyId: familyId || crypto.randomUUID(),
      refreshTokenHash: tokenSvc.hashRefreshToken(refreshToken),
      expiresAt: new Date(issuedAt.getTime() + tokenSvc.refreshTokenTtlMs()),
      tokenVersion: user.tokenVersion || 0,
      twoFactorVerified: twoFactorVerified === true,
      revoked: false,
      revokedAt: null,
      revokedReason: null,
      lastUsedAt: issuedAt,
      userAgent: meta.userAgent ? String(meta.userAgent).slice(0, 512) : null,
      ip: meta.ip ? String(meta.ip).slice(0, 64) : null,
    });
    return { session, refreshToken };
  }

  function tokenResponse(user, session, refreshToken, { twoFactorVerified } = {}) {
    return {
      user: publicUser(user),
      accessToken: tokenSvc.issueAccessToken(user, session, {
        twoFactorVerified:
          twoFactorVerified !== undefined
            ? twoFactorVerified
            : Boolean(session && session.twoFactorVerified),
      }),
      refreshToken,
      tokenType: 'Bearer',
    };
  }

  // Every successful sign-in (password login or Google) starts a session
  // family and returns the same response shape as before.
  async function signIn(user, meta = {}, { twoFactorVerified = false } = {}) {
    const { session, refreshToken } = await createSession(user, null, meta, {
      twoFactorVerified,
    });
    return tokenResponse(user, session, refreshToken, { twoFactorVerified });
  }

  // Single-use expiring verification token (S1-13). Only the SHA-256 hash is
  // stored; issuing a new token overwrites the old hash, invalidating it.
  async function issueVerification(user) {
    const token = crypto.randomBytes(32).toString('hex');
    await userRepository.update(user._id || user.id, {
      emailVerificationTokenHash: hashToken(token),
      emailVerificationExpiresAt: new Date(now().getTime() + VERIFICATION_TTL_MS),
    });
    await sendWithRetry('Verification', user, () =>
      mail.sendVerificationEmail({ to: user.email, name: user.name, token }),
    );
  }

  // RA-02: one retry on failure, then log and give up. A failed email never
  // fails or rolls back the action that triggered it. A skipped send (mail not
  // configured) is not retried: retrying cannot fix missing configuration.
  async function sendWithRetry(label, user, send) {
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      try {
        const result = await send();
        if (!result || !result.failed) return;
        logger.error(`${label} email attempt ${attempt} failed for ${user.email}`);
      } catch (err) {
        logger.error(`${label} email attempt ${attempt} failed for ${user.email}:`, err.message);
      }
    }
    logger.error(`${label} email giving up after retry for ${user.email}`);
  }

  async function register(input = {}, meta = {}) {
    const { errors, name, email, password } = validateRegistration(input);
    if (errors.length) throw new AppError(400, errors.join('; '), 'VALIDATION_ERROR');
    // S1-41: repeated registration attempts for the same email+IP (the
    // duplicate-email probe) throttle like login failures. Validation errors
    // above are not counted: they reveal nothing about the account.
    await assertNotBreached(password);
    const throttleKey = `register:${email}`;
    assertNotThrottled(throttleKey, meta.ip);
    const emailExists = () =>
      new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
    const existing = await userRepository.findByEmail(email);
    if (existing) {
      recordThrottledFailure(throttleKey, meta.ip);
      throw emailExists();
    }
    let user;
    try {
      user = await userRepository.create({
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
    } catch (err) {
      // Simultaneous registrations: the unique email index is the final guard.
      if (err && err.code === 11000) throw emailExists();
      throw err;
    }
    // Registration must not fail if verification email sending fails
    // (e.g. provider review pause); log and let the merchant resend.
    try {
      await issueVerification(user);
    } catch (err) {
      logger.error('Verification email failed after registration:', err.message);
    }
    attempts.recordSuccess(throttleKey, meta.ip);
    return publicUser(user);
  }

  // Welcome email (S1-14..S1-17): sent once, after email verification
  // succeeds — deliberately NOT at registration. At registration the
  // address is unproven (it may belong to someone else) and the account
  // cannot publish or use AI quota yet, so a "welcome, you are ready"
  // email would be both misdirected and wrong; verification is the first
  // moment both are true. The verification token is single-use, so this
  // fires at most once per account through this path. Accounts created
  // already-verified via Google registration get the same welcome email
  // at creation (see googleCallback); Google login/link never sends it.
  // Retried once by sendWithRetry.
  async function sendWelcomeEmailWithRetry(user) {
    if (!mail.sendWelcomeEmail) return;
    await sendWithRetry('Welcome', user, () =>
      mail.sendWelcomeEmail({ to: user.email, name: user.name }),
    );
  }

  async function verifyEmail(token, meta = {}) {
    // S1-41: token guessing throttled per IP. While locked, even a valid
    // token gets the generic 429 before any lookup, so the response never
    // reveals whether the presented token was valid.
    const throttleKey = 'verify-email-token';
    assertNotThrottled(throttleKey, meta.ip);
    const invalid = () => {
      recordThrottledFailure(throttleKey, meta.ip);
      return new AppError(
        400,
        'Verification link is invalid or has expired',
        'INVALID_VERIFICATION_TOKEN',
      );
    };
    if (!token) throw invalid();
    const user = await userRepository.findByVerificationTokenHash(hashToken(token));
    if (!user || !user.emailVerificationExpiresAt) throw invalid();
    if (new Date(user.emailVerificationExpiresAt).getTime() < now().getTime()) throw invalid();
    attempts.recordSuccess(throttleKey, meta.ip);
    await userRepository.update(user._id || user.id, {
      emailVerified: true,
      emailVerificationTokenHash: null,
      emailVerificationExpiresAt: null,
    });
    // Verification is recorded first; the welcome email (with one retry)
    // can fail without affecting it. See sendWelcomeEmailWithRetry.
    await sendWelcomeEmailWithRetry(user);
    return { email: user.email, emailVerified: true };
  }

  async function resendVerification(input = {}, meta = {}) {
    const email = normalizeEmail(input.email);
    // S1-41: internally throttled per email+IP, but the response stays the
    // same generic 200 whether throttled or not, known or unknown — a 429
    // here would only help enumeration/abuse probing. While throttled no new
    // token is issued, so the last emailed link stays valid. Every request
    // counts identically (known, unknown, already verified).
    const throttleKey = `resend-verification:${email}`;
    if (!attempts.check(throttleKey, meta.ip).locked) {
      attempts.recordFailure(throttleKey, meta.ip);
      const user = email ? await userRepository.findByEmail(email) : null;
      if (user && !user.emailVerified) {
        try {
          await issueVerification(user);
        } catch (err) {
          logger.error('Verification email resend failed:', err.message);
        }
      }
    }
    // Generic response: never reveal whether the account exists.
    return {
      message: 'If an unverified account exists for this email, a verification link has been sent.',
    };
  }

  let dummyHashPromise = null;
  function dummyHash() {
    dummyHashPromise = dummyHashPromise || Promise.resolve(hash(crypto.randomUUID()));
    return dummyHashPromise;
  }

  async function login(input = {}, meta = {}) {
    const email = normalizeEmail(input.email);
    const password = String(input.password || '');
    // Locked account+IP pairs are refused before the password is checked
    // and before any session is created, so the response never reveals
    // whether the password was correct. Unknown emails accumulate
    // failures and lock out identically, so it does not reveal whether
    // the account exists either.
    const lock = attempts.check(email, meta.ip);
    if (lock.locked) throw lockedError(lock.retryAfterSeconds);
    const user = email ? await userRepository.findByEmail(email) : null;
    // Generic error: never reveal whether the email exists (D-09).
    // Google-only accounts have no password hash and cannot password-login;
    // that generic refusal counts as a failure, exactly like an unknown
    // email or a wrong password.
    // Compare against a dummy hash when there is no password to check, so the
    // response time does not reveal whether the email is registered.
    const knownHash = user && user.passwordHash;
    const matches = password ? await compare(password, knownHash || (await dummyHash())) : false;
    const ok = Boolean(knownHash) && matches;
    if (!ok) {
      const after = attempts.recordFailure(email, meta.ip);
      // The failure that reaches the threshold starts the lockout and is
      // itself answered 429 with retry-after; earlier failures stay 401.
      if (after.locked) throw lockedError(after.retryAfterSeconds);
      throw new AppError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    }
    // Admin/support accounts must use the admin login with mandatory TOTP
    // 2FA (S1-54/S1-56); the merchant login never issues them a session.
    // Revealed only after the correct password, like the admin login's 403.
    if (user.role && user.role !== 'merchant') {
      throw new AppError(
        403,
        'Admin accounts must sign in through the admin login',
        'ADMIN_LOGIN_REQUIRED',
      );
    }
    // Session creation is part of success: only reset the counter/level
    // once the session-bound sign-in has actually completed.
    const result = await signIn(user, meta);
    attempts.recordSuccess(email, meta.ip);
    return result;
  }

  // Rotating refresh (S1-34/S1-37, RA-07): the presented refresh token is
  // single-use. Success invalidates it and issues a new refresh token in
  // the same session family plus a new access token. Reuse of an
  // already-rotated token is treated as theft: the entire family is
  // revoked. Unknown/expired/revoked tokens all get the same generic 401.
  // Two tabs can present the same refresh token at the same moment. The second
  // one is told to retry instead of being treated as token theft. A replay after
  // the first has finished still revokes the whole family.
  const refreshing = new Set();

  async function refresh(input = {}, meta = {}) {
    const key = hashToken(input.refreshToken || '');
    if (refreshing.has(key)) {
      throw new AppError(409, 'This session is already being renewed', 'REFRESH_IN_PROGRESS');
    }
    refreshing.add(key);
    try {
      return await rotate(input, meta);
    } finally {
      refreshing.delete(key);
    }
  }

  async function rotate(input = {}, meta = {}) {
    const invalid = () =>
      new AppError(401, 'Invalid or expired refresh token', 'INVALID_REFRESH_TOKEN');
    const presented = String(input.refreshToken || '');
    if (!presented) throw invalid();
    const session = await sessions.findByRefreshTokenHash(tokenSvc.hashRefreshToken(presented));
    if (!session) throw invalid();

    if (session.revoked) {
      if (session.revokedReason === 'rotated') {
        await sessions.revokeFamily(session.familyId, {
          revoked: true,
          revokedAt: now(),
          revokedReason: 'reuse_detected',
        });
      }
      throw invalid();
    }
    if (new Date(session.expiresAt).getTime() <= now().getTime()) throw invalid();

    const user = userRepository.findById ? await userRepository.findById(session.user) : null;
    if (userRepository.findById && !user) throw invalid();
    // Sign-out-everywhere on password reset (RA-06): the reset increments
    // tokenVersion and revokes all sessions; this check also refuses a
    // session issued before a reset even if its record was not revoked.
    if (user && (session.tokenVersion || 0) !== (user.tokenVersion || 0)) {
      await sessions.revokeFamily(session.familyId, {
        revoked: true,
        revokedAt: now(),
        revokedReason: 'password_reset',
      });
      throw invalid();
    }
    const effectiveUser = user || { _id: session.user, role: 'merchant' };

    // Claim the old session first (atomic in the Mongoose repository) so a
    // concurrent refresh with the same token cannot also succeed; the loser
    // is treated as reuse and revokes the family.
    const claimed = await sessions.revokeIfActive(session._id || session.id, {
      revoked: true,
      revokedAt: now(),
      revokedReason: 'rotated',
      lastUsedAt: now(),
    });
    if (!claimed) {
      await sessions.revokeFamily(session.familyId, {
        revoked: true,
        revokedAt: now(),
        revokedReason: 'reuse_detected',
      });
      throw invalid();
    }

    const { session: nextSession, refreshToken } = await createSession(
      effectiveUser,
      session.familyId,
      meta,
      { twoFactorVerified: Boolean(session.twoFactorVerified) },
    );
    await sessions.update(session._id || session.id, {
      replacedBySessionId: nextSession._id || nextSession.id,
    });
    return tokenResponse(effectiveUser, nextSession, refreshToken);
  }

  // Revokes the caller's current session family. Idempotent and generic:
  // unknown/already-revoked sessions still return success so logout never
  // leaks session state. An optional refreshToken in the body revokes that
  // token's family too, when it belongs to the caller.
  async function logout({ userId, sessionId, familyId, refreshToken } = {}) {
    const families = new Set();
    if (sessionId) {
      const session = await sessions.findById(sessionId);
      if (isOwner(userId, session)) families.add(session.familyId);
      else if (!session && familyId) families.add(familyId);
    } else if (familyId) {
      families.add(familyId);
    }
    if (refreshToken) {
      const session = await sessions.findByRefreshTokenHash(
        tokenSvc.hashRefreshToken(String(refreshToken)),
      );
      if (isOwner(userId, session)) families.add(session.familyId);
    }
    for (const family of families) {
      await sessions.revokeFamily(family, {
        revoked: true,
        revokedAt: now(),
        revokedReason: 'logout',
      });
    }
    return { message: 'Logged out successfully' };
  }

  // Sessions list (S1-35, RA-07): the caller's active sessions only, one
  // per session family (rotation revokes the previous record). The current
  // session is the one the access token was issued for; matching by family
  // keeps the flag correct even if the token predates the latest rotation.
  // Never exposes the refresh token hash or other users' sessions.
  async function endSessionsForUser(userId) {
    await sessions.revokeAllForUser(userId, {
      revoked: true,
      revokedAt: now(),
      revokedReason: 'session_revoked',
    });
  }

  async function listSessions({ userId, sessionId, familyId } = {}) {
    const active = sessions.listActiveForUser
      ? await sessions.listActiveForUser(userId, now())
      : [];
    return {
      sessions: active.map((session) => ({
        id: String(session._id || session.id),
        createdAt: session.createdAt || null,
        lastUsedAt: session.lastUsedAt || null,
        expiresAt: session.expiresAt || null,
        userAgent: session.userAgent || null,
        ip: session.ip || null,
        current: Boolean(
          (familyId && session.familyId === familyId) ||
          (sessionId && String(session._id || session.id) === String(sessionId)),
        ),
      })),
    };
  }

  // Revoke one session (S1-36, RA-07): revokes the target session's whole
  // family, so its current refresh token is refused afterwards. Revoking
  // the current session is equivalent to logout. Only the caller's own
  // sessions can be revoked: another user's session id and an unknown id
  // get the same generic 404, so existence is never leaked across accounts.
  async function revokeSession({ userId, targetSessionId } = {}) {
    const session = targetSessionId ? await sessions.findById(targetSessionId) : null;
    // S1-5 tenant isolation: another account's session id gets the same
    // generic 404 as an unknown id (see docs/tenant-isolation.md).
    assertOwnership(userId, session, { resourceName: 'Session', code: 'SESSION_NOT_FOUND' });
    await sessions.revokeFamily(session.familyId, {
      revoked: true,
      revokedAt: now(),
      revokedReason: 'session_revoked',
    });
    return { message: 'Session revoked successfully' };
  }

  // RA-03 registration (default) vs RA-05 login (S1-27): the mode is chosen
  // at initiation and carried in the signed OAuth state, so the callback
  // cannot be switched between modes by editing its query string.
  function normalizeGoogleMode(mode) {
    if (mode === undefined || mode === null || mode === '' || mode === 'register') {
      return 'register';
    }
    if (mode === 'login') return 'login';
    throw new AppError(
      400,
      'Invalid Google sign-in mode; use mode=login or omit it to register',
      'VALIDATION_ERROR',
    );
  }

  function getGoogleAuthUrl({ termsAccepted, mode } = {}) {
    return google.getAuthorizationUrl({
      termsAccepted: termsAccepted === true,
      mode: normalizeGoogleMode(mode),
    });
  }

  // Secure redirect hand-off (RA-03): a successful Google callback never
  // returns tokens to the browser redirect. Instead it issues a one-time
  // exchange code (32 random bytes; only its SHA-256 hash is stored, valid
  // 5 minutes, single-use) that the controller puts in the frontend redirect
  // URL. No session or token exists until the frontend exchanges the code,
  // so an abandoned redirect leaves nothing behind and no access/refresh
  // token ever appears in a URL (history, logs, referrers).
  async function issueGoogleExchangeCode(user) {
    const code = crypto.randomBytes(32).toString('base64url');
    await googleExchangeCodes.create({
      user: user._id || user.id,
      codeHash: hashToken(code),
      expiresAt: new Date(now().getTime() + GOOGLE_EXCHANGE_CODE_TTL_MS),
      usedAt: null,
    });
    return { exchangeCode: code };
  }

  // POST /api/auth/google/exchange: claim the one-time code atomically
  // (exactly one caller wins; replay/expired/unknown all get the same
  // generic refusal) and only then mint the session, returning exactly the
  // token/user shape the callback used to return as JSON. The account is
  // re-read at exchange time, so a code issued for an account that has
  // since been removed or promoted to admin/support cannot sign in.
  // Guessing is throttled per IP like other token endpoints (S1-41).
  async function exchangeGoogleCode(input = {}, meta = {}) {
    const throttleKey = 'google-exchange-code';
    assertNotThrottled(throttleKey, meta.ip);
    const invalid = () => {
      recordThrottledFailure(throttleKey, meta.ip);
      return new AppError(
        400,
        'Google sign-in code is invalid or has expired; sign in with Google again',
        'INVALID_GOOGLE_EXCHANGE_CODE',
      );
    };
    const code = typeof input.code === 'string' ? input.code.trim() : '';
    if (!code) throw invalid();
    const claimed = await googleExchangeCodes.claimByCodeHash(hashToken(code), now());
    if (!claimed) throw invalid();
    const user = userRepository.findById ? await userRepository.findById(claimed.user) : null;
    if (!user) throw invalid();
    if (user.role && user.role !== 'merchant') {
      throw new AppError(
        403,
        'Admin accounts must sign in through the admin login',
        'ADMIN_LOGIN_REQUIRED',
      );
    }
    attempts.recordSuccess(throttleKey, meta.ip);
    return signIn(user, meta);
  }

  // Google callback + account linking (RA-03 S1-19/S1-20 registration,
  // RA-05 S1-27..S1-29 login, D-09). Mode comes from the signed state
  // (default 'register' for callbacks started before modes existed):
  // - Google email must be verified by Google (both modes).
  // - An already-linked googleId signs its merchant in (both modes).
  // - Same verified email as an existing VERIFIED account links Google to
  //   that account and signs in (both modes; D-09 same-verified-email rule).
  // - An existing UNVERIFIED account is never silently merged: refused.
  // - Registration mode only: a new account is created when terms were
  //   accepted. Login mode NEVER creates an account: an unlinked Google
  //   identity (no account, or only an unverified one) is refused with
  //   409 GOOGLE_NOT_LINKED directing the merchant to register first.
  // - Admin/support accounts are refused in both modes
  //   (403 ADMIN_LOGIN_REQUIRED; mandatory-TOTP admin login only).
  async function googleCallback({ code, state, termsAccepted } = {}) {
    if (!code) throw new AppError(400, 'Authorization code is required', 'VALIDATION_ERROR');
    const stateData = google.decodeState(state);
    const mode = stateData.mode === 'login' ? 'login' : 'register';
    const terms = termsAccepted === true || stateData.termsAccepted === true;
    const profile = await google.fetchProfile(code);
    if (!profile.emailVerified) {
      throw new AppError(403, 'Google account email is not verified', 'GOOGLE_EMAIL_UNVERIFIED');
    }

    if (userRepository.findByGoogleId) {
      const byGoogleId = await userRepository.findByGoogleId(profile.googleId);
      if (byGoogleId) {
        if (byGoogleId.role && byGoogleId.role !== 'merchant') {
          throw new AppError(
            403,
            'Admin accounts must sign in through the admin login',
            'ADMIN_LOGIN_REQUIRED',
          );
        }
        return issueGoogleExchangeCode(byGoogleId);
      }
    }

    const existing = await userRepository.findByEmail(profile.email);
    if (existing) {
      if (existing.role && existing.role !== 'merchant') {
        throw new AppError(
          403,
          'Admin accounts must sign in through the admin login',
          'ADMIN_LOGIN_REQUIRED',
        );
      }
      if (!existing.emailVerified) {
        if (mode === 'login') {
          throw new AppError(
            409,
            'This Google account is not linked to a verified Atrio account. ' +
              'Register first, or verify your existing account and link Google.',
            'GOOGLE_NOT_LINKED',
          );
        }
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
      return issueGoogleExchangeCode(linked);
    }

    if (mode === 'login') {
      // RA-05: login never creates an account, even with terms accepted.
      throw new AppError(
        409,
        'This Google account is not linked to an Atrio account. ' +
          'Register first, then sign in with Google.',
        'GOOGLE_NOT_LINKED',
      );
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
    // New Google registration is already email-verified by Google, so the
    // welcome email fires here (once, at creation). Failure is non-fatal.
    await sendWelcomeEmailWithRetry(user);
    // RA-03: a new registration goes to the login page, so no session is issued.
    return { registered: true };
  }

  // RA-06 (S1-31): always the same generic response, whether or not an
  // account exists, so the endpoint cannot be used to probe registered
  // emails. A single-use token (1 hour) is created only for accounts that
  // have a password; Google-only accounts are excluded silently. Only the
  // SHA-256 hash is stored; issuing a new token overwrites the old one.
  async function forgotPassword(input = {}, meta = {}) {
    const email = normalizeEmail(input.email);
    // S1-41: internally throttled per email+IP with the generic 200 kept
    // exactly as before (see resendVerification). While throttled no token
    // is created and no email sent, so the last reset link stays valid and
    // the account's login is unaffected (separate throttle key). Every
    // request counts identically: known, unknown and Google-only alike.
    const throttleKey = `forgot-password:${email}`;
    if (attempts.check(throttleKey, meta.ip).locked) {
      return {
        message:
          'If an account with a password exists for this email, a password reset link has been sent.',
      };
    }
    attempts.recordFailure(throttleKey, meta.ip);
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
  async function resetPassword(input = {}, meta = {}) {
    const token = String(input.token || '');
    const newPassword = String(input.newPassword || '');
    const confirmPassword = String(input.confirmPassword || '');
    // Password-rule rejections are not counted and do not consume the token
    // (unchanged); only token guessing is throttled (S1-41, per IP, generic
    // 429 while locked before any token lookup).
    const errors = validatePassword(newPassword, confirmPassword);
    if (errors.length) throw new AppError(400, errors.join('; '), 'VALIDATION_ERROR');
    await assertNotBreached(newPassword);
    const throttleKey = 'reset-password-token';
    assertNotThrottled(throttleKey, meta.ip);
    const invalid = () => {
      recordThrottledFailure(throttleKey, meta.ip);
      return new AppError(400, 'Reset link is invalid or has expired', 'INVALID_RESET_TOKEN');
    };
    if (!token) throw invalid();
    const user = await userRepository.findByPasswordResetTokenHash(hashToken(token));
    if (!user || !user.passwordResetExpiresAt) throw invalid();
    if (new Date(user.passwordResetExpiresAt).getTime() < now().getTime()) throw invalid();
    attempts.recordSuccess(throttleKey, meta.ip);
    await userRepository.update(user._id || user.id, {
      passwordHash: await hash(newPassword),
      passwordResetTokenHash: null,
      passwordResetExpiresAt: null,
      tokenVersion: (user.tokenVersion || 0) + 1,
    });
    // Sign out everywhere (RA-06): revoke every session family so no
    // pre-reset refresh token can mint a new session. The tokenVersion
    // increment above additionally rejects pre-reset access tokens in the
    // auth middleware and pre-reset sessions at refresh time.
    if (sessions.revokeAllForUser) {
      await sessions.revokeAllForUser(user._id || user.id, {
        revoked: true,
        revokedAt: now(),
        revokedReason: 'password_reset',
      });
    }
    return { message: 'Password has been reset. Please sign in with your new password.' };
  }

  // S1-44..S1-47: a Super Admin invites a platform-support account by
  // email. This is the ONLY way a support account comes to exist — there
  // is deliberately no public support registration endpoint. The invite is
  // a single-use token valid 48 hours; only its SHA-256 hash is stored and
  // a fresh invite supersedes any pending one for the same email. Mail
  // failure (Brevo paused) is logged, never fatal.
  async function createSupportInvite(input = {}, actor = {}) {
    if (!actor || actor.role !== 'super_admin') {
      throw new AppError(403, 'You do not have permission to do this', 'FORBIDDEN');
    }
    const email = normalizeEmail(input.email);
    if (!EMAIL_RE.test(email)) {
      throw new AppError(400, 'A valid email is required', 'VALIDATION_ERROR');
    }
    const existing = await userRepository.findByEmail(email);
    if (existing) {
      throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
    }
    return issueSupportInvite(email, actor);
  }

  // Shared by create + resend: supersedes any pending invite for the
  // email, stores only the token hash, emails the raw token once.
  async function issueSupportInvite(email, actor) {
    const token = crypto.randomBytes(32).toString('hex');
    const sentAt = now();
    const expiresAt = new Date(sentAt.getTime() + SUPPORT_INVITE_TTL_MS);
    await supportInvites.revokePendingForEmail(email, sentAt);
    const created = await supportInvites.create({
      email,
      role: 'platform_support',
      tokenHash: hashToken(token),
      expiresAt,
      invitedBy: actor._id || actor.id || null,
      createdAt: sentAt,
      updatedAt: sentAt,
    });
    try {
      if (mail.sendSupportInviteEmail) {
        await mail.sendSupportInviteEmail({ to: email, token });
      }
    } catch (err) {
      logger.error('Support invite email failed:', err.message);
    }
    return {
      id: String(created._id || created.id),
      email,
      role: 'platform_support',
      status: 'pending',
      sentAt,
      createdAt: sentAt,
      expiresAt,
      message: 'Support invite sent. The link is valid for 48 hours and can be used once.',
    };
  }

  function assertSuperAdmin(actor) {
    if (!actor || actor.role !== 'super_admin') {
      throw new AppError(403, 'You do not have permission to do this', 'FORBIDDEN');
    }
  }

  function publicInvite(invite) {
    const sentAt = invite.createdAt || invite.sentAt || null;
    return {
      id: String(invite._id || invite.id),
      email: invite.email,
      role: invite.role || 'platform_support',
      status: 'pending',
      sentAt,
      createdAt: sentAt,
      expiresAt: invite.expiresAt,
      invitedBy: invite.invitedBy ? String(invite.invitedBy) : null,
    };
  }

  // Pending invitations for the Super Admin invite screen: unused,
  // unrevoked, unexpired only. Token hashes are never exposed.
  async function listPendingSupportInvites(actor = {}) {
    assertSuperAdmin(actor);
    const invites = await supportInvites.listPending(now());
    return { invites: invites.map(publicInvite) };
  }

  async function findInviteOr404(id) {
    const invite = id ? await supportInvites.findById(id) : null;
    if (!invite) {
      throw new AppError(404, 'Invitation not found', 'INVITE_NOT_FOUND');
    }
    return invite;
  }

  // Resend: issues a brand-new token with a fresh 48h expiry and
  // supersedes the old invite, so the previous link stops working.
  // An expired-but-unused invite may be resent; used/revoked may not.
  async function resendSupportInvite(id, actor = {}) {
    assertSuperAdmin(actor);
    const invite = await findInviteOr404(id);
    if (invite.usedAt) {
      throw new AppError(409, 'This invitation has already been used', 'INVITE_ALREADY_USED');
    }
    if (invite.revokedAt) {
      throw new AppError(409, 'This invitation has been revoked', 'INVITE_REVOKED');
    }
    const existing = await userRepository.findByEmail(invite.email);
    if (existing) {
      throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
    }
    return issueSupportInvite(invite.email, actor);
  }

  // Revoke: the pending link can no longer be accepted. Used or
  // already-revoked invites are refused with distinct codes.
  async function revokeSupportInvite(id, actor = {}) {
    assertSuperAdmin(actor);
    const invite = await findInviteOr404(id);
    if (invite.usedAt) {
      throw new AppError(409, 'This invitation has already been used', 'INVITE_ALREADY_USED');
    }
    if (invite.revokedAt) {
      throw new AppError(409, 'This invitation has already been revoked', 'INVITE_REVOKED');
    }
    const revokedAt = now();
    const revoked = await supportInvites.revokeById(invite._id || invite.id, revokedAt);
    if (!revoked) {
      // Lost a race with accept/revoke; report the current state.
      const current = await supportInvites.findById(invite._id || invite.id);
      if (current && current.usedAt) {
        throw new AppError(409, 'This invitation has already been used', 'INVITE_ALREADY_USED');
      }
      throw new AppError(409, 'This invitation has already been revoked', 'INVITE_REVOKED');
    }
    return {
      id: String(revoked._id || revoked.id),
      email: revoked.email,
      role: revoked.role || 'platform_support',
      status: 'revoked',
      revokedAt,
      message: 'Invitation revoked. The invite link can no longer be used.',
    };
  }

  // S1-44..S1-47: the invitee sets their own password (same rules as
  // registration). Unknown, expired, revoked and reused tokens get
  // distinct error codes; a rejected password does not consume it. The account
  // is created emailVerified (the invite proved mailbox control) and must
  // enrol TOTP 2FA before any full sign-in, so accept returns only a
  // short-lived enrolment token, never a session.
  async function acceptSupportInvite(input = {}, meta = {}) {
    const name = String(input.name || '').trim();
    const password = String(input.password || '');
    const confirmPassword = String(input.confirmPassword || '');
    const errors = [];
    if (!name) errors.push('Name is required');
    errors.push(...validatePassword(password, confirmPassword));
    if (errors.length) throw new AppError(400, errors.join('; '), 'VALIDATION_ERROR');
    await assertNotBreached(password);
    // S1-41: invite-token guessing throttled per IP like reset tokens.
    // Password-rule rejections above are not counted / do not consume it.
    const throttleKey = 'support-accept-invite-token';
    assertNotThrottled(throttleKey, meta.ip);
    const refuse = (message, code) => {
      recordThrottledFailure(throttleKey, meta.ip);
      return new AppError(400, message, code);
    };
    const invalid = () => refuse('Invite link is invalid', 'INVALID_INVITE_TOKEN');
    // Distinct codes so the frontend can show separate expired /
    // revoked / already-used screens (RA-09).
    const stateError = (invite) => {
      if (invite.usedAt) {
        return refuse('This invitation has already been used', 'INVITE_ALREADY_USED');
      }
      if (invite.revokedAt) {
        return refuse('This invitation has been revoked', 'INVITE_REVOKED');
      }
      if (new Date(invite.expiresAt).getTime() <= now().getTime()) {
        return refuse('This invitation has expired', 'INVITE_EXPIRED');
      }
      return null;
    };
    const token = String(input.token || '');
    if (!token) throw invalid();
    const invite = await supportInvites.findByTokenHash(hashToken(token));
    if (!invite) throw invalid();
    const inviteStateError = stateError(invite);
    if (inviteStateError) throw inviteStateError;
    const existing = await userRepository.findByEmail(invite.email);
    if (existing) {
      throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
    }
    // Atomic single-use claim: a concurrent accept with the same token
    // loses here and gets the generic refusal.
    const claimed = await supportInvites.claim(invite._id || invite.id, now());
    if (!claimed) {
      const current = await supportInvites.findByTokenHash(hashToken(token));
      throw (current && stateError(current)) || invalid();
    }
    attempts.recordSuccess(throttleKey, meta.ip);
    const user = await userRepository.create({
      name,
      email: invite.email,
      passwordHash: await hash(password),
      role: 'platform_support',
      emailVerified: true,
      authProvider: 'local',
      totpEnabled: false,
      tokenVersion: 0,
      termsAcceptedAt: now(),
      termsVersion: CURRENT_TERMS_VERSION,
    });
    return {
      user: publicUser(user),
      totpEnrolmentRequired: true,
      enrolmentToken: tokenSvc.issueEnrolmentToken(user),
      message: 'Account created. Enrol two-factor authentication to finish signing in.',
    };
  }

  return {
    register,
    login,
    refresh,
    logout,
    listSessions,
    endSessionsForUser,
    revokeSession,
    verifyEmail,
    resendVerification,
    getGoogleAuthUrl,
    googleCallback,
    exchangeGoogleCode,
    forgotPassword,
    resetPassword,
    createSupportInvite,
    listPendingSupportInvites,
    resendSupportInvite,
    revokeSupportInvite,
    acceptSupportInvite,
    // Shared with the admin service (S1-56) so admin sessions use exactly
    // the same session/refresh machinery as merchant sessions.
    signIn,
    comparePassword: compare,
    hashPassword: hash,
    userRepository,
    supportInviteRepository: supportInvites,
    googleExchangeCodeRepository: googleExchangeCodes,
    sessionRepository: sessions,
    loginAttempts: attempts,
  };
}

function publicUser(user) {
  return {
    id: String(user._id || user.id),
    name: user.name,
    email: user.email,
    role: user.role || 'merchant',
    emailVerified: Boolean(user.emailVerified),
    totpEnabled: Boolean(user.totpEnabled),
    twoFactorEnabled: Boolean(user.totpEnabled),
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
  SUPPORT_INVITE_TTL_MS,
  GOOGLE_EXCHANGE_CODE_TTL_MS,
};
