const express = require('express');
const { createAdminController } = require('../controllers/admin.controller');
const { createAdminService } = require('../services/admin.service');
const { createRequireAuth, createRequireEnrolmentAuth } = require('../middleware/auth');
const { requireRole, requireTwoFactorVerified, ADMIN_ROLES } = require('../middleware/requireRole');
const { createLoginRateLimit } = require('../middleware/rateLimit');

function createAdminRoutes({ authService, adminService, userRepository, loginAttempts } = {}) {
  const repository = userRepository || (authService && authService.userRepository);
  const attempts = loginAttempts || (authService && authService.loginAttempts) || undefined;
  const service =
    adminService ||
    createAdminService({ userRepository: repository, authService, loginAttempts: attempts });
  const controller = createAdminController(service, authService);
  const requireAuth = createRequireAuth({ userRepository: repository });
  const requireEnrolmentAuth = createRequireEnrolmentAuth({ userRepository: repository });
  const router = express.Router();

  router.post('/auth/login', createLoginRateLimit(service.loginAttempts), controller.login);
  router.post('/auth/2fa/enrol', requireEnrolmentAuth, controller.enrolTotp);
  router.post('/auth/2fa/enroll', requireEnrolmentAuth, controller.enrolTotp);
  router.post('/auth/2fa/verify', requireEnrolmentAuth, controller.verifyTotp);
  router.post('/auth/2fa/confirm', requireEnrolmentAuth, controller.verifyTotp);
  // Support invites (S1-44): Super Admin only, 2FA-verified session.
  router.post(
    '/support/invites',
    requireAuth,
    requireRole('super_admin'),
    requireTwoFactorVerified,
    controller.createSupportInvite,
  );
  router.get(
    '/me',
    requireAuth,
    requireRole(...ADMIN_ROLES),
    requireTwoFactorVerified,
    controller.me,
  );
  return router;
}

module.exports = { createAdminRoutes };
