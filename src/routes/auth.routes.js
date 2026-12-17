const express = require('express');
const { createAuthController } = require('../controllers/auth.controller');
const { createAuthService } = require('../services/auth.service');
const { createMongooseUserRepository } = require('../repositories/user.repository');

function createAuthRoutes(authService) {
  const service =
    authService || createAuthService({ userRepository: createMongooseUserRepository() });
  const controller = createAuthController(service);
  const router = express.Router();
  router.post('/register', controller.register);
  router.post('/login', controller.login);
  router.get('/verify-email', controller.verifyEmail);
  router.post('/resend-verification', controller.resendVerification);
  router.get('/google', controller.google);
  router.get('/google/callback', controller.googleCallback);
  return router;
}

module.exports = { createAuthRoutes };
