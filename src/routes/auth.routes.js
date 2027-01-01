const express = require('express');
const { createAuthController } = require('../controllers/auth.controller');
const { createAuthService } = require('../services/auth.service');
const { createMongooseUserRepository } = require('../repositories/user.repository');
const { createMongooseSessionRepository } = require('../repositories/session.repository');
const { createRequireAuth, createRequireEnrolmentAuth } = require('../middleware/auth');
const { createAdminService } = require('../services/admin.service');
const {
  createMongooseSupportInviteRepository,
} = require('../repositories/supportInvite.repository');
const {
  createMongooseGoogleExchangeCodeRepository,
} = require('../repositories/googleExchangeCode.repository');
const { createLoginAttemptService } = require('../services/loginAttempt.service');
const { createLoginRateLimit } = require('../middleware/rateLimit');

function createAuthRoutes(
  authService,
  userRepository,
  sessionRepository,
  { loginAttempts, adminService, supportInviteRepository, googleExchangeCodeRepository } = {},
) {
  // Prefer repositories explicitly passed in, then the ones an injected
  // auth service was built with (tests), then the Mongoose implementations
  // (production). This keeps requireAuth's tokenVersion check reading from
  // the same user store the service writes to.
  const repository =
    userRepository || (authService && authService.userRepository) || createMongooseUserRepository();
  const sessions =
    sessionRepository ||
    (authService && authService.sessionRepository) ||
    createMongooseSessionRepository();
  // One shared login-attempt tracker for the rate-limit guard and the auth
  // service, so the guard sees the failures the service records. When an
  // authService is injected (tests), its own tracker is reused unless one
  // is passed explicitly; the service enforces the lockout either way.
  const attempts =
    loginAttempts || (authService && authService.loginAttempts) || createLoginAttemptService();
  const service =
    authService ||
    createAuthService({
      userRepository: repository,
      sessionRepository: sessions,
      loginAttempts: attempts,
      supportInviteRepository: supportInviteRepository || createMongooseSupportInviteRepository(),
      googleExchangeCodeRepository:
        googleExchangeCodeRepository || createMongooseGoogleExchangeCodeRepository(),
    });
  const admin =
    adminService ||
    createAdminService({
      userRepository: repository,
      authService: service,
      loginAttempts: attempts,
    });
  const controller = createAuthController(service, admin);
  const requireAuth = createRequireAuth({
    userRepository: repository,
    sessionRepository: sessions,
  });
  const router = express.Router();
  router.post('/register', controller.register);
  router.post('/login', createLoginRateLimit(attempts), controller.login);
  router.post('/refresh', controller.refresh);
  router.post('/logout', requireAuth, controller.logout);
  router.get('/sessions', requireAuth, controller.listSessions);
  router.delete('/sessions/:id', requireAuth, controller.revokeSession);
  router.get('/verify-email', controller.verifyEmail);
  router.post('/resend-verification', controller.resendVerification);
  router.get('/google', controller.google);
  router.get('/google/callback', controller.googleCallback);
  router.post('/google/exchange', controller.googleExchange);
  router.post('/forgot-password', controller.forgotPassword);
  router.post('/reset-password', controller.resetPassword);
  // Platform support (S1-44..S1-47): invite accept + mandatory TOTP
  // enrolment (aliases of the admin enrolment flow). No /support/register.
  const requireEnrolmentAuth = createRequireEnrolmentAuth({ userRepository: repository });
  router.post('/support/accept-invite', controller.acceptSupportInvite);
  router.post('/support/2fa/enrol', requireEnrolmentAuth, controller.enrolSupportTotp);
  router.post('/support/2fa/verify', requireEnrolmentAuth, controller.verifySupportTotp);
  router.get('/me', requireAuth, controller.me);
  return router;
}

module.exports = { createAuthRoutes };
