class AppError extends Error {
  constructor(status, message, code, details = {}) {
    super(message);
    this.status = status;
    this.code = code;
    // Optional machine-readable extras, e.g. { retryAfterSeconds } on a
    // 429 ACCOUNT_LOCKED error (see middleware/errorHandler.js).
    Object.assign(this, details);
  }
}

module.exports = AppError;
