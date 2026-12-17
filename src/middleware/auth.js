const AppError = require('../utils/AppError');
const { verifyAccessToken, isTokenVersionCurrent } = require('../services/token.service');

// Requires a valid access token whose tokenVersion still matches the user
// record. A password reset increments tokenVersion, so every token issued
// before the reset is rejected here (all sessions signed out, RA-06).
function createRequireAuth({ userRepository, verifyToken = verifyAccessToken } = {}) {
  return async function requireAuth(req, res, next) {
    try {
      const header = req.headers.authorization || '';
      const [scheme, token] = header.split(' ');
      if (scheme !== 'Bearer' || !token) {
        throw new AppError(401, 'Authentication required', 'UNAUTHORIZED');
      }
      let payload;
      try {
        payload = verifyToken(token);
      } catch {
        throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
      }
      const user = await userRepository.findById(payload.sub);
      if (!isTokenVersionCurrent(payload, user)) {
        throw new AppError(401, 'Invalid or expired token', 'INVALID_TOKEN');
      }
      req.user = user;
      req.auth = payload;
      next();
    } catch (err) {
      next(err);
    }
  };
}

module.exports = { createRequireAuth };
