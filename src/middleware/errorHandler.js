function errorHandler(err, req, res, _next) {
  if (!err.status || err.status >= 500) console.error(err);
  res.status(err.status || 500).json({
    error: { message: err.message || 'Internal server error', code: err.code || 'INTERNAL' },
  });
}
module.exports = errorHandler;
