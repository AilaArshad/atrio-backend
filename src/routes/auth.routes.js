const express = require('express');
const { createAuthController } = require('../controllers/auth.controller');
const { createAuthService } = require('../services/auth.service');
const { createMongooseUserRepository } = require('../repositories/user.repository');
const { createMongooseSessionRepository } = require('../repositories/session.repository');
const { createRequireAuth } = require('../middleware/auth');

function createAuthRoutes(authService, userRepository, sessionRepository) {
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
  const service =
    authService || createAuthService({ userRepository: repository, sessionRepository: sessions });
  const controller = createAuthController(service);
  const requireAuth = createRequireAuth({ userRepository: repository });
  const router = express.Router();
  router.post('/register', controller.register);
  router.post('/login', controller.login);
  router.post('/refresh', controller.refresh);
  router.post('/logout', requireAuth, controller.logout);
  router.get('/verify-email', controller.verifyEmail);
  router.post('/resend-verification', controller.resendVerification);
  router.get('/google', controller.google);
  router.get('/google/callback', controller.googleCallback);
  router.post('/forgot-password', controller.forgotPassword);
  router.post('/reset-password', controller.resetPassword);
  router.get('/me', requireAuth, controller.me);
  return router;
}

module.exports = { createAuthRoutes };
