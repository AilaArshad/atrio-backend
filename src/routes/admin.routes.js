const express = require('express');
const { createAdminController } = require('../controllers/admin.controller');
const { createRequireAuth } = require('../middleware/auth');
const { requireRole } = require('../middleware/requireRole');
const { createLoginRateLimit } = require('../middleware/rateLimit');

// Admin/support routes (S1-49..S1-51), mounted at /api/admin.
// Role matrix demonstrated here:
//   POST /auth/support-login   platform_support only, password + mandatory TOTP
//   GET  /status               platform_support + super_admin (read-only)
//   POST /stores/:id/suspend   super_admin only (support/merchant: 403)
//   PUT  /plans/:id            super_admin only (support/merchant: 403)
// Suspend/plan handlers are stubs (501) until the AD epic; the guards are
// the deliverable. No Google sign-in route exists under /api/admin.
function createAdminRoutes({ authService, userRepository, loginAttempts }) {
  const controller = createAdminController(authService);
  const requireAuth = createRequireAuth({ userRepository });
  const router = express.Router();
  router.post('/auth/support-login', createLoginRateLimit(loginAttempts), controller.supportLogin);
  router.get(
    '/status',
    requireAuth,
    requireRole('platform_support', 'super_admin'),
    controller.status,
  );
  router.post(
    '/stores/:id/suspend',
    requireAuth,
    requireRole('super_admin'),
    controller.suspendStore,
  );
  router.put('/plans/:id', requireAuth, requireRole('super_admin'), controller.updatePlan);
  return router;
}

module.exports = { createAdminRoutes };
