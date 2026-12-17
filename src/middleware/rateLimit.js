const { lockedError, LOCKED_MESSAGE } = require('../services/loginAttempt.service');

// Reusable login rate-limit guard (S1-39/S1-40, RA-08).
//
// Mounted before a login handler, it refuses the request with
// 429 ACCOUNT_LOCKED while the account+IP pair is locked out — before the
// password is checked, so the response never reveals whether the password
// was correct. The same generic message is used for unknown accounts
// (unknown emails accumulate failures and lock out identically), so it does
// not reveal whether the account exists either.
//
// Counting failures and resetting on success is the login handler's job via
// the shared loginAttempt service (see auth.service.js / admin.service.js).
// Merchant, admin and support logins all mount this guard (S1-41); the
// non-login credential/token endpoints enforce the same tracker inside the
// services, where generic responses (forgot-password / resend-verification)
// must be preserved instead of returning 429.

function createLoginRateLimit(loginAttempts, { getIdentifier } = {}) {
  const identifierOf = getIdentifier || ((req) => req.body && req.body.email);
  return function loginRateLimit(req, res, next) {
    const { locked, retryAfterSeconds } = loginAttempts.check(identifierOf(req), req.ip);
    if (locked) return next(lockedError(retryAfterSeconds));
    return next();
  };
}

module.exports = { createLoginRateLimit, lockedError, LOCKED_MESSAGE };
