const AppError = require('../utils/AppError');
const {
  verifyAccessToken,
  verifyEnrolmentToken,
  isTokenVersionCurrent,
} = require('../services/token.service');
const { ADMIN_ROLES } = require('./requireRole');

// Requires a valid Bearer <redacted> token whose tokenVersion still matches
// the user record. A password reset increments tokenVersion, so every token
// issued before the reset is rejected here (all sessions signed out, RA-06).
// Attaches the user record as req.user and the token payload as req.auth;
// req.auth.sid / req.auth.familyId identify the session family (S1-34/S1-37)
// that logout revokes. Once that family is logged out or revoked, its access
// tokens are refused too (RA-07: logging out ends the session).
function createRequireAuth({
  userRepository,
  sessionRepository,
  verifyToken = verifyAccessToken,
  verify,
} = {}) {
  const verifyFn = verify || verifyToken;
  return async function requireAuth(req, res, next) {
    try {
      const header =
        (req.get ? req.get('authorization') : null) ||
        (req.headers && req.headers.authorization) ||
        '';
      const match = /^Bearer\s+(.+)$/i.exec(String(header));
      if (!match) {
        throw new AppError(401, 'Authentication required', 'UNAUTHORIZED');
      }
      let payload;
      try {
        payload = verifyFn(match[1].trim());
      } catch {
        throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
      }
      let user = null;
      if (userRepository && userRepository.findById) {
        user = await userRepository.findById(payload.sub);
        if (!isTokenVersionCurrent(payload, user)) {
          throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
        }
      }
      if (
        payload.familyId &&
        sessionRepository &&
        sessionRepository.isFamilyEnded &&
        (await sessionRepository.isFamilyEnded(payload.familyId))
      ) {
        throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
      }
      req.user = user || {
        id: String(payload.sub),
        role: payload.role || 'merchant',
      };
      req.auth = payload;
      next();
    } catch (err) {
      next(err);
    }
  };
}

const requireAuth = createRequireAuth();

// Guards the TOTP enrolment endpoints (admin + support aliases): accepts
// only the short-lived enrolment token issued when an admin/support
// account proved its password (or accepted an invite) but has not enrolled
// mandatory 2FA yet. That token type is rejected by verifyAccessToken, so
// it cannot call any other route; here it is verified explicitly, the
// account is reloaded, and only admin roles may proceed.
function createRequireEnrolmentAuth({ userRepository } = {}) {
  return async function requireEnrolmentAuth(req, res, next) {
    try {
      const header =
        (req.get ? req.get('authorization') : null) ||
        (req.headers && req.headers.authorization) ||
        '';
      const match = /^Bearer\s+(.+)$/i.exec(String(header));
      if (!match) throw new AppError(401, 'Authentication required', 'UNAUTHORIZED');
      let payload;
      try {
        payload = verifyEnrolmentToken(match[1].trim());
      } catch {
        throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
      }
      const user =
        userRepository && userRepository.findById
          ? await userRepository.findById(payload.sub)
          : null;
      if (!user || !isTokenVersionCurrent(payload, user)) {
        throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
      }
      if (!ADMIN_ROLES.includes(user.role)) {
        throw new AppError(403, 'You do not have access to this resource', 'FORBIDDEN');
      }
      req.user = user;
      req.auth = payload;
      next();
    } catch (err) {
      next(err);
    }
  };
}

module.exports = { createRequireAuth, requireAuth, createRequireEnrolmentAuth };
