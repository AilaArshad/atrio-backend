const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const healthRoutes = require('./routes/health.routes');
const { createAuthRoutes } = require('./routes/auth.routes');
const errorHandler = require('./middleware/errorHandler');

function createApp({ authService } = {}) {
  const app = express();
  app.use(helmet());
  app.use(cors());
  app.use(express.json());
  app.use('/health', healthRoutes);
  app.use('/api/auth', createAuthRoutes(authService));
  app.use(errorHandler);
  return app;
}

module.exports = createApp();
module.exports.createApp = createApp;
