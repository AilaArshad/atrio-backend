const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const healthRoutes = require('./routes/health.routes');
const { createAuthRoutes } = require('./routes/auth.routes');
const { createAdminRoutes } = require('./routes/admin.routes');
const errorHandler = require('./middleware/errorHandler');

function createApp({
  authService,
  userRepository,
  sessionRepository,
  loginAttempts,
  supportInviteRepository,
} = {}) {
  const app = express();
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
        return callback(new Error('Origin not allowed by CORS'));
      },
      credentials: true,
    }),
  );
  app.use(express.json());
  app.use('/health', healthRoutes);
  app.use(
    '/api/auth',
    createAuthRoutes(authService, userRepository, sessionRepository, {
      loginAttempts,
      supportInviteRepository,
    }),
  );
  app.use('/api/admin', createAdminRoutes(authService, userRepository));
  app.use(errorHandler);
  return app;
}

module.exports = createApp();
module.exports.createApp = createApp;
