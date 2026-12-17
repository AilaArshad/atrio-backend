const express = require('express');
const { createAdminController } = require('../controllers/admin.controller');
const { createAuthService } = require('../services/auth.service');
const { createMongooseUserRepository } = require('../repositories/user.repository');
const { createMongooseSessionRepository } = require('../repositories/session.repository');
const {
  createMongooseSupportInviteRepository,
} = require('../repositories/supportInvite.repository');
const { createRequireAuth, requireRole } = require('../middleware/auth');

// /api/admin (S1-44..S1-47). Support invites are Super Admin only:
// merchant and platform_support callers are refused 403 by requireRole.
// Shares the injected auth service with the auth routes when one is
// provided (tests), so invite creation and accept read the same store.
function createAdminRoutes(authService, userRepository) {
  const repository =
    userRepository || (authService && authService.userRepository) || createMongooseUserRepository();
  const service =
    authService ||
    createAuthService({
      userRepository: repository,
      sessionRepository: createMongooseSessionRepository(),
      supportInviteRepository: createMongooseSupportInviteRepository(),
    });
  const controller = createAdminController(service);
  const requireAuth = createRequireAuth({ userRepository: repository });
  const router = express.Router();
  router.post(
    '/support/invites',
    requireAuth,
    requireRole('super_admin'),
    controller.createSupportInvite,
  );
  return router;
}

module.exports = { createAdminRoutes };
