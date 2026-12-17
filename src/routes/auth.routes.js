const express = require('express');
const { createAuthController } = require('../controllers/auth.controller');
const { createAuthService } = require('../services/auth.service');
const { createMongooseUserRepository } = require('../repositories/user.repository');
const { createRequireAuth } = require('../middleware/auth');

function createAuthRoutes(authService, userRepository) {
  const repository = userRepository || createMongooseUserRepository();
  const service = authService || createAuthService({ userRepository: repository });
  const controller = createAuthController(service);
  const requireAuth = createRequireAuth({ userRepository: repository });
  const router = express.Router();
  router.post('/register', controller.register);
  router.post('/login', controller.login);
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
