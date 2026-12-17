function errorHandler(err, req, res, _next) {
  if (!err.status || err.status >= 500) console.error(err);
  const error = { message: err.message || 'Internal server error', code: err.code || 'INTERNAL' };
  if (err.retryAfterSeconds) {
    // Lockout / rate-limit errors carry retry-after both as the standard
    // header and in the body, so clients can show a countdown either way.
    res.set('Retry-After', String(err.retryAfterSeconds));
    error.retryAfterSeconds = err.retryAfterSeconds;
  }
  res.status(err.status || 500).json({ error });
}
module.exports = errorHandler;
