const bcrypt = require('bcryptjs');
const AppError = require('../utils/AppError');
const { publicUser } = require('./auth.service');
const tokenService = require('./token.service');
const totp = require('./totp.service');
const { ADMIN_ROLES } = require('../middleware/requireRole');
const {
  createLoginAttemptService,
  lockedError,
  rateLimitedError,
} = require('./loginAttempt.service');

// Admin/support sign-in with mandatory TOTP 2FA (S1-54/S1-56).
//
// Flow:
// 1. POST /api/admin/auth/login with email + password.
//    - Wrong password / unknown email: generic 401 (same as merchant login),
//      counted toward the shared progressive lockout (RA-08).
//    - Merchant account with correct password: 403 FORBIDDEN.
//    - Admin account that has not enrolled in 2FA yet: 200 with
//      { enrolmentRequired: true, enrolmentToken }. The enrolment token is
//      a short-lived, single-purpose token that can ONLY call the 2FA
//      enrolment endpoints — it is not an access token and grants no admin
//      access.
//    - Admin account with 2FA enrolled: a valid totpCode (or a single-use
//      recoveryCode) is required in the same request. Missing code:
//      403 TWO_FACTOR_REQUIRED. Wrong code: 401 INVALID_TOTP, counted
//      toward lockout.
// 2. Enrolment (enrolment token): POST .../2fa/enrol returns the secret +
//    otpauth:// URI once; POST .../2fa/verify with a code from the
//    authenticator app enables 2FA, returns single-use recovery codes once,
//    and issues a full session (the password was already proved to obtain
//    the enrolment token).
// 3. Successful admin login issues the same session shape as merchant login
//    (access JWT + rotating refresh token bound to a server-side session),
//    with twoFactorVerified: true on both the token and the session record,
//    which admin routes require (see requireTwoFactorVerified).
function createAdminService({
  userRepository,
  authService,
  comparePassword,
  loginAttempts,
  totpService = totp,
  tokens = tokenService,
  now = () => new Date(),
  logger = console,
} = {}) {
  const compare =
    comparePassword ||
    (authService && authService.comparePassword) ||
    ((pw, hashValue) => bcrypt.compare(pw, hashValue));
  const attempts =
    loginAttempts || (authService && authService.loginAttempts) || createLoginAttemptService();

  function userId(user) {
    return user._id || user.id;
  }

  // Loads the account including the select:false TOTP fields when the
  // repository supports it (Mongoose); injected fakes return whole records.
  async function loadWithSecrets(user) {
    if (userRepository.findByIdWithTotp) {
      return (await userRepository.findByIdWithTotp(userId(user))) || user;
    }
    return user;
  }

  // Checked only after the password, so it reveals nothing to anyone else.
  function assertActive(user) {
    if (user.deactivatedAt) {
      throw new AppError(403, 'This account has been deactivated', 'ACCOUNT_DEACTIVATED');
    }
  }

  function supportAccount(user) {
    return {
      id: String(userId(user)),
      name: user.name,
      email: user.email,
      twoFactorEnabled: Boolean(user.totpEnabled),
      createdAt: user.createdAt || null,
      deactivatedAt: user.deactivatedAt || null,
    };
  }

  async function listSupportAccounts() {
    const users = await userRepository.listByRole('platform_support');
    return { accounts: users.map(supportAccount) };
  }

  // RA-09: deactivating ends the account's sessions immediately. Raising
  // tokenVersion rejects every access, refresh and enrolment token already issued.
  async function deactivateSupportAccount(id, actor = {}) {
    if (!actor || actor.role !== 'super_admin') {
      throw new AppError(403, 'You do not have permission to do this', 'FORBIDDEN');
    }
    const user = id ? await userRepository.findById(id) : null;
    if (!user || user.role !== 'platform_support') {
      throw new AppError(404, 'Support account not found', 'SUPPORT_ACCOUNT_NOT_FOUND');
    }
    if (user.deactivatedAt) {
      throw new AppError(409, 'This account is already deactivated', 'ALREADY_DEACTIVATED');
    }
    const updated = await userRepository.update(userId(user), {
      deactivatedAt: now(),
      tokenVersion: (user.tokenVersion || 0) + 1,
    });
    await authService.endSessionsForUser(userId(user));
    return { ...supportAccount({ ...user, ...updated }), status: 'deactivated' };
  }

  async function adminLogin(input = {}, meta = {}) {
    const email = String(input.email || '')
      .trim()
      .toLowerCase();
    const password = String(input.password || '');
    const lock = attempts.check(email, meta.ip);
    if (lock.locked) throw lockedError(lock.retryAfterSeconds);

    const user = email ? await userRepository.findByEmail(email) : null;
    const ok =
      user && password && user.passwordHash ? await compare(password, user.passwordHash) : false;
    if (!ok) {
      const after = attempts.recordFailure(email, meta.ip);
      if (after.locked) throw lockedError(after.retryAfterSeconds);
      throw new AppError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    }
    if (!ADMIN_ROLES.includes(user.role)) {
      throw new AppError(403, 'You do not have access to this resource', 'FORBIDDEN');
    }
    assertActive(user);

    if (!user.totpEnabled) {
      // No session is issued until 2FA is enrolled and verified. The
      // enrolment token is the only credential handed out here.
      attempts.recordSuccess(email, meta.ip);
      return {
        enrolmentRequired: true,
        totpEnrolmentRequired: true,
        twoFactorEnrolmentRequired: true,
        enrolmentToken: tokens.issueEnrolmentToken(user),
        tokenType: 'Bearer',
        user: publicUser(user),
      };
    }

    const totpCode = String(input.totpCode || '').trim();
    const recoveryCode = String(input.recoveryCode || '').trim();
    if (!totpCode && !recoveryCode) {
      throw new AppError(403, 'Two-factor authentication is required', 'TWO_FACTOR_REQUIRED');
    }

    let secondFactorOk = false;
    if (totpCode) {
      try {
        const secret = totpService.decryptTotpSecret(user.totpSecretEncrypted, { logger });
        secondFactorOk = totpService.verifyTotpCode(secret, totpCode, {
          atMs: now().getTime(),
        });
      } catch (err) {
        logger.error('TOTP verification failed:', err.message);
        secondFactorOk = false;
      }
    } else {
      // Recovery codes are single-use: a match consumes the stored hash
      // before the session is issued, so the same code can never work twice.
      const hashes = Array.isArray(user.recoveryCodeHashes) ? user.recoveryCodeHashes : [];
      const presentedHash = totpService.hashRecoveryCode(recoveryCode);
      if (hashes.includes(presentedHash)) {
        await userRepository.update(userId(user), {
          recoveryCodeHashes: hashes.filter((hash) => hash !== presentedHash),
        });
        secondFactorOk = true;
      }
    }

    if (!secondFactorOk) {
      const after = attempts.recordFailure(email, meta.ip);
      if (after.locked) throw lockedError(after.retryAfterSeconds);
      throw new AppError(401, 'Invalid two-factor code', 'INVALID_TOTP');
    }

    const result = await authService.signIn(user, meta, { twoFactorVerified: true });
    attempts.recordSuccess(email, meta.ip);
    return { ...result, twoFactorVerified: true };
  }

  // Starts (or restarts) enrolment: generates a fresh secret, stores it
  // encrypted as the pending secret, and returns it + the otpauth:// URI
  // once. Restarting invalidates any previously returned pending secret.
  // Accounts that already have 2FA enabled cannot re-enrol here.
  async function enrolTotp(user) {
    const account = await loadWithSecrets(user);
    if (account.totpEnabled) {
      throw new AppError(
        409,
        'Two-factor authentication is already enabled',
        'TOTP_ALREADY_ENABLED',
      );
    }
    const secret = totpService.generateTotpSecret();
    await userRepository.update(userId(account), {
      totpPendingSecretEncrypted: totpService.encryptTotpSecret(secret, { logger }),
    });
    const issuer = process.env.TOTP_ISSUER || 'Atrio';
    const otpauthUri = totpService.otpauthUri({ secret, account: account.email, issuer });
    return {
      secret,
      otpauthUri,
      otpauthUrl: otpauthUri,
      issuer,
      account: account.email,
    };
  }

  // Confirms enrolment with a code from the authenticator app. On success
  // 2FA becomes mandatory for this account, recovery codes are generated
  // (returned once, stored hashed), and a full 2FA-verified session is
  // issued because the password was already proved for the enrolment token.
  async function verifyTotpEnrolment(user, input = {}, meta = {}) {
    const account = await loadWithSecrets(user);
    if (account.totpEnabled) {
      throw new AppError(
        409,
        'Two-factor authentication is already enabled',
        'TOTP_ALREADY_ENABLED',
      );
    }
    if (!account.totpPendingSecretEncrypted) {
      throw new AppError(400, 'Start two-factor enrolment first', 'TOTP_ENROLMENT_NOT_STARTED');
    }
    let secret;
    try {
      secret = totpService.decryptTotpSecret(account.totpPendingSecretEncrypted, { logger });
    } catch (err) {
      logger.error('Pending TOTP secret could not be decrypted:', err.message);
      throw new AppError(400, 'Start two-factor enrolment again', 'TOTP_ENROLMENT_NOT_STARTED');
    }
    // S1-41: enrolment-code guessing throttled per account+IP (namespaced,
    // so it neither locks nor is locked by password login). While locked the
    // code is not checked; the threshold failure itself returns 429.
    const throttleKey = `totp-enrolment:${String(account.email || '').toLowerCase()}`;
    const lock = attempts.check(throttleKey, meta.ip);
    if (lock.locked) throw rateLimitedError(lock.retryAfterSeconds);
    const code = String(input.totpCode || input.code || '').trim();
    if (!totpService.verifyTotpCode(secret, code, { atMs: now().getTime() })) {
      const after = attempts.recordFailure(throttleKey, meta.ip);
      if (after.locked) throw rateLimitedError(after.retryAfterSeconds);
      throw new AppError(401, 'Invalid two-factor code', 'INVALID_TOTP');
    }
    attempts.recordSuccess(throttleKey, meta.ip);
    const recoveryCodes = totpService.generateRecoveryCodes(8);
    const updated =
      (await userRepository.update(userId(account), {
        totpEnabled: true,
        totpSecretEncrypted: account.totpPendingSecretEncrypted,
        totpPendingSecretEncrypted: null,
        totpEnrolledAt: now(),
        recoveryCodeHashes: recoveryCodes.map((recoveryCode) =>
          totpService.hashRecoveryCode(recoveryCode),
        ),
      })) || account;
    const sessionUser = { ...account, ...updated, totpEnabled: true };
    const result = await authService.signIn(sessionUser, meta, { twoFactorVerified: true });
    return {
      ...result,
      totpEnabled: true,
      twoFactorEnabled: true,
      twoFactorVerified: true,
      recoveryCodes,
    };
  }

  // Support sign-in (S1-49..S1-51, D-09): platform_support ONLY, password +
  // mandatory TOTP. Merchant and super_admin credentials are refused with
  // the same generic error as a wrong password / unknown email, and count
  // as lockout failures identically, so the endpoint reveals neither the
  // account's existence nor its role. No Google sign-in exists for support.
  // An unenrolled support account (password correct, TOTP not set up) gets
  // the enrolment-required limited state with an enrolment token (usable
  // only on the 2FA enrolment endpoints) and NO session/tokens. Missing or
  // wrong TOTP codes are refused and counted as failures, so guessing codes
  // locks out like guessing passwords.
  async function supportLogin(input = {}, meta = {}) {
    const email = String(input.email || '')
      .trim()
      .toLowerCase();
    const password = String(input.password || '');
    const totpCode = String(input.totpCode || '').trim();
    const recoveryCode = String(input.recoveryCode || '').trim();
    const lock = attempts.check(email, meta.ip);
    if (lock.locked) throw lockedError(lock.retryAfterSeconds);
    const fail = () => {
      const after = attempts.recordFailure(email, meta.ip);
      if (after.locked) throw lockedError(after.retryAfterSeconds);
    };
    const user = email ? await userRepository.findByEmail(email) : null;
    const passwordOk =
      user && password && user.passwordHash && user.role === 'platform_support'
        ? await compare(password, user.passwordHash)
        : false;
    if (!passwordOk) {
      fail();
      throw new AppError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    }
    assertActive(user);
    if (!user.totpEnabled || !user.totpSecretEncrypted) {
      attempts.recordSuccess(email, meta.ip);
      return {
        enrolmentRequired: true,
        totpEnrolmentRequired: true,
        twoFactorEnrolmentRequired: true,
        enrolmentToken: tokens.issueEnrolmentToken(user),
        user: publicUser(user),
      };
    }
    let secondFactorOk = false;
    if (totpCode) {
      try {
        const secret = totpService.decryptTotpSecret(user.totpSecretEncrypted, { logger });
        secondFactorOk = totpService.verifyTotpCode(secret, totpCode, {
          atMs: now().getTime(),
        });
      } catch (err) {
        logger.error('TOTP verification failed:', err.message);
        secondFactorOk = false;
      }
    } else if (recoveryCode) {
      // Recovery codes issued at enrolment verify work for support too,
      // single-use exactly as for Super Admin.
      const hashes = Array.isArray(user.recoveryCodeHashes) ? user.recoveryCodeHashes : [];
      const presentedHash = totpService.hashRecoveryCode(recoveryCode);
      if (hashes.includes(presentedHash)) {
        await userRepository.update(userId(user), {
          recoveryCodeHashes: hashes.filter((hash) => hash !== presentedHash),
        });
        secondFactorOk = true;
      }
    }
    if (!secondFactorOk) {
      fail();
      throw new AppError(401, 'A valid two-factor code is required', 'INVALID_TOTP');
    }
    const result = await authService.signIn(user, meta, { twoFactorVerified: true });
    attempts.recordSuccess(email, meta.ip);
    return { ...result, twoFactorVerified: true };
  }

  return {
    adminLogin,
    supportLogin,
    listSupportAccounts,
    deactivateSupportAccount,
    enrolTotp,
    verifyTotpEnrolment,
    userRepository,
    loginAttempts: attempts,
  };
}

module.exports = { createAdminService };
