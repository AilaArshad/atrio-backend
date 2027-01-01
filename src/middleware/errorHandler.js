const AppError = require('../utils/AppError');

// Errors raised by the JSON body parser, with wording that is safe to show.
const BODY_ERRORS = {
  'entity.parse.failed': { status: 400, message: 'Invalid request body', code: 'INVALID_BODY' },
  'entity.too.large': { status: 413, message: 'Request body is too large', code: 'BODY_TOO_LARGE' },
};

const GENERIC_MESSAGE = 'Something went wrong. Please try again.';

// Central error handler: consistent error shape (S1-3 conventions). Only
// messages written by this service (AppError) reach the client.
function errorHandler(err, req, res, _next) {
  const body = BODY_ERRORS[err.type];
  const status = body ? body.status : err.status || 500;
  if (status >= 500) console.error(err);

  let error;
  if (body) error = { message: body.message, code: body.code };
  else if (err instanceof AppError) error = { message: err.message, code: err.code || 'INTERNAL' };
  else if (status >= 500) error = { message: GENERIC_MESSAGE, code: err.code || 'INTERNAL' };
  else error = { message: err.message || GENERIC_MESSAGE, code: err.code || 'INTERNAL' };
  if (typeof error.code !== 'string') error.code = 'INTERNAL';

  if (err.retryAfterSeconds) {
    res.set('Retry-After', String(err.retryAfterSeconds));
    error.retryAfterSeconds = err.retryAfterSeconds;
  }
  res.status(status).json({ error });
}

module.exports = errorHandler;
