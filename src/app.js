const fs = require('fs');
const path = require('path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const healthRoutes = require('./routes/health.routes');
const { createAuthRoutes } = require('./routes/auth.routes');
const { createAdminRoutes } = require('./routes/admin.routes');
const { createMerchantRoutes } = require('./routes/merchant.routes');
const { createAuthService } = require('./services/auth.service');
const { createMongooseUserRepository } = require('./repositories/user.repository');
const { createMongooseSessionRepository } = require('./repositories/session.repository');
const { createLoginAttemptService } = require('./services/loginAttempt.service');
const { createAdminService } = require('./services/admin.service');
const {
  createMongooseSupportInviteRepository,
} = require('./repositories/supportInvite.repository');
const {
  createMongooseGoogleExchangeCodeRepository,
} = require('./repositories/googleExchangeCode.repository');
const errorHandler = require('./middleware/errorHandler');
const AppError = require('./utils/AppError');

function createApp({
  authService,
  adminService,
  userRepository,
  sessionRepository,
  loginAttempts,
  supportInviteRepository,
  googleExchangeCodeRepository,
} = {}) {
  const app = express();
  // Railway terminates TLS at one proxy hop; without this req.ip is the
  // proxy for every client, so lockout/rate-limit keys collide globally.
  app.set('trust proxy', 1);
  app.use(helmet());
  const allowedOrigins = [
    process.env.FRONTEND_URL,
    process.env.ADMIN_URL,
    'http://localhost:5173',
    'http://localhost:5174',
  ].filter(Boolean);
  app.use(
    cors({
      origin(origin, callback) {
        // Non-browser clients (tests, curl) have no Origin header.
        if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
        // Clean 403 JSON refusal instead of an unhandled 500.
        return callback(new AppError(403, 'Origin not allowed by CORS', 'CORS_ORIGIN_DENIED'));
      },
      credentials: true,
    }),
  );
  app.use(express.json());
  app.use('/health', healthRoutes);
  // Email logo (exact Atrio PNG) referenced by absolute URL in mail
  // templates; Gmail strips inline SVG. Long cache: logo changes rarely.
  // Stored base64 in-repo; decoded once and served as the exact PNG bytes.
  const logoPng = Buffer.from(
    fs.readFileSync(path.join(__dirname, 'assets', 'atrio-logo.png.b64'), 'utf8'),
    'base64',
  );
  app.get('/assets/atrio-logo.png', (req, res) => {
    res.set('Cache-Control', 'public, max-age=604800, immutable');
    res.type('png');
    res.send(logoPng);
  });
  // One shared user/session store and login-attempt tracker for merchant and
  // admin auth, so lockout and sessions behave identically on both logins.
  // Injected services (tests) bring their own repositories/tracker.
  const repository =
    userRepository || (authService && authService.userRepository) || createMongooseUserRepository();
  const sessions =
    sessionRepository ||
    (authService && authService.sessionRepository) ||
    createMongooseSessionRepository();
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
  app.use(
    '/api/auth',
    createAuthRoutes(service, repository, sessions, {
      loginAttempts: attempts,
      adminService: admin,
    }),
  );
  app.use(
    '/api/admin',
    createAdminRoutes({
      authService: service,
      adminService: admin,
      userRepository: repository,
      sessionRepository: sessions,
      loginAttempts: attempts,
    }),
  );
  // Verified-email gate placeholder (S1-14..S1-17): publish/AI-quota routes
  // in later sprints mount the same requireVerifiedEmail guard.
  app.use(
    '/api/merchant',
    createMerchantRoutes({ userRepository: repository, sessionRepository: sessions }),
  );
  // Unknown routes return the standard JSON error shape, not Express HTML.
  app.use((req, res) => {
    res.status(404).json({ error: { message: 'Route not found', code: 'NOT_FOUND' } });
  });
  app.use(errorHandler);
  return app;
}

module.exports = createApp();
module.exports.createApp = createApp;
