const AppError = require('../utils/AppError');
const { verifyAccessToken, isTokenVersionCurrent } = require('../services/token.service');

// Requires a valid Bearer <redacted> token whose tokenVersion still matches
// the user record. A password reset increments tokenVersion, so every token
// issued before the reset is rejected here (all sessions signed out, RA-06).
// Attaches the user record as req.user and the token payload as req.auth;
// req.auth.sid / req.auth.familyId identify the session family (S1-34/S1-37)
// that logout revokes. An access token issued before logout stays valid
// until its short expiry, but it can no longer be refreshed once the family
// is revoked.
function createRequireAuth({ userRepository, verifyToken = verifyAccessToken, verify } = {}) {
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

module.exports = { createRequireAuth, requireAuth };
