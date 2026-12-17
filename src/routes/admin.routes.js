const express = require('express');
const AppError = require('../utils/AppError');
const { createAdminController } = require('../controllers/admin.controller');
const { createAdminService } = require('../services/admin.service');
const { createRequireAuth } = require('../middleware/auth');
const { requireRole, requireTwoFactorVerified, ADMIN_ROLES } = require('../middleware/requireRole');
const { createLoginRateLimit } = require('../middleware/rateLimit');
const { verifyEnrolmentToken, isTokenVersionCurrent } = require('../services/token.service');

// The 2FA enrolment endpoints accept the limited enrolment token issued by
// admin login when 2FA is not enrolled yet. That token type is rejected by
// verifyAccessToken, so it cannot call any other route; here it is verified
// explicitly, the account is reloaded, and only admin roles may proceed.
function createRequireEnrolmentAuth({ userRepository }) {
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
      const user = userRepository.findById ? await userRepository.findById(payload.sub) : null;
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

function createAdminRoutes({ authService, adminService, userRepository, loginAttempts } = {}) {
  const repository = userRepository || (authService && authService.userRepository);
  const attempts = loginAttempts || (authService && authService.loginAttempts) || undefined;
  const service =
    adminService ||
    createAdminService({ userRepository: repository, authService, loginAttempts: attempts });
  const controller = createAdminController(service);
  const requireAuth = createRequireAuth({ userRepository: repository });
  const requireEnrolmentAuth = createRequireEnrolmentAuth({ userRepository: repository });
  const router = express.Router();

  router.post('/auth/login', createLoginRateLimit(service.loginAttempts), controller.login);
  router.post('/auth/2fa/enrol', requireEnrolmentAuth, controller.enrolTotp);
  router.post('/auth/2fa/enroll', requireEnrolmentAuth, controller.enrolTotp);
  router.post('/auth/2fa/verify', requireEnrolmentAuth, controller.verifyTotp);
  router.post('/auth/2fa/confirm', requireEnrolmentAuth, controller.verifyTotp);
  router.get(
    '/me',
    requireAuth,
    requireRole(...ADMIN_ROLES),
    requireTwoFactorVerified,
    controller.me,
  );
  return router;
}

module.exports = { createAdminRoutes, createRequireEnrolmentAuth };
