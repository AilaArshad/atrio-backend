const express = require('express');
const { createAdminController } = require('../controllers/admin.controller');
const { createAdminService } = require('../services/admin.service');
const { createRequireAuth, createRequireEnrolmentAuth } = require('../middleware/auth');
const { requireRole, requireTwoFactorVerified, ADMIN_ROLES } = require('../middleware/requireRole');
const { createLoginRateLimit } = require('../middleware/rateLimit');

function createAdminRoutes({
  authService,
  adminService,
  userRepository,
  sessionRepository,
  loginAttempts,
} = {}) {
  const repository = userRepository || (authService && authService.userRepository);
  const attempts = loginAttempts || (authService && authService.loginAttempts) || undefined;
  const service =
    adminService ||
    createAdminService({ userRepository: repository, authService, loginAttempts: attempts });
  const controller = createAdminController(service, authService);
  const requireAuth = createRequireAuth({ userRepository: repository, sessionRepository });
  const requireEnrolmentAuth = createRequireEnrolmentAuth({ userRepository: repository });
  const router = express.Router();

  router.post('/auth/login', createLoginRateLimit(service.loginAttempts), controller.login);
  router.post(
    '/auth/support-login',
    createLoginRateLimit(service.loginAttempts),
    controller.supportLogin,
  );
  router.post('/auth/2fa/enrol', requireEnrolmentAuth, controller.enrolTotp);
  router.post('/auth/2fa/enroll', requireEnrolmentAuth, controller.enrolTotp);
  router.post('/auth/2fa/verify', requireEnrolmentAuth, controller.verifyTotp);
  router.post('/auth/2fa/confirm', requireEnrolmentAuth, controller.verifyTotp);
  // Support invites (S1-44): Super Admin only, 2FA-verified session.
  const superAdminOnly = [requireAuth, requireRole('super_admin'), requireTwoFactorVerified];
  router.post('/support/invites', ...superAdminOnly, controller.createSupportInvite);
  router.get('/support/invites', ...superAdminOnly, controller.listPendingSupportInvites);
  router.post('/support/invites/:id/resend', ...superAdminOnly, controller.resendSupportInvite);
  router.delete('/support/invites/:id', ...superAdminOnly, controller.revokeSupportInvite);
  router.post('/support/invites/:id/revoke', ...superAdminOnly, controller.revokeSupportInvite);
  router.get('/support/accounts', ...superAdminOnly, controller.listSupportAccounts);
  router.post(
    '/support/accounts/:id/deactivate',
    ...superAdminOnly,
    controller.deactivateSupportAccount,
  );
  // Role matrix (S1-50/S1-51): status support+admin read-only; suspend/plan
  // super_admin only (501 stubs until AD epic). All require 2FA session.
  router.get(
    '/status',
    requireAuth,
    requireRole(...ADMIN_ROLES),
    requireTwoFactorVerified,
    controller.status,
  );
  router.post(
    '/stores/:id/suspend',
    requireAuth,
    requireRole('super_admin'),
    requireTwoFactorVerified,
    controller.suspendStore,
  );
  router.put(
    '/plans/:id',
    requireAuth,
    requireRole('super_admin'),
    requireTwoFactorVerified,
    controller.updatePlan,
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
