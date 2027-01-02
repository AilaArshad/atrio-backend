const express = require('express');
const { createMerchantController } = require('../controllers/merchant.controller');
const { createRequireAuth } = require('../middleware/auth');
const { requireVerifiedEmail } = require('../middleware/requireVerifiedEmail');

// Merchant routes (S1-14..S1-17). Publish/AI-quota endpoints land in later
// sprints and must mount requireVerifiedEmail exactly like the placeholder
// below (after requireAuth, and after requireRole('merchant') where the
// route is merchant-only). publish-readiness deliberately has no role
// restriction so the gate's admin/support exemption is observable: an
// unverified merchant gets 403 EMAIL_NOT_VERIFIED, a verified merchant
// passes, and super_admin/platform_support are unaffected.
function createMerchantRoutes({ userRepository, authService, sessionRepository } = {}) {
  const repository = userRepository || (authService && authService.userRepository);
  const controller = createMerchantController();
  const requireAuth = createRequireAuth({ userRepository: repository, sessionRepository });
  const router = express.Router();
  router.get('/publish-readiness', requireAuth, requireVerifiedEmail, controller.publishReadiness);
  return router;
}

module.exports = { createMerchantRoutes };
