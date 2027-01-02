const mongoose = require('mongoose');

// RA-08: failed-attempt counters, kept so that a lockout survives a restart.
const loginAttemptSchema = new mongoose.Schema({
  key: { type: String, required: true, unique: true },
  failures: { type: Number, default: 0 },
  lockoutLevel: { type: Number, default: 0 },
  lockedUntil: { type: Number, default: null },
  // Idle counters are removed after a day.
  updatedAt: { type: Date, default: Date.now, expires: 24 * 60 * 60 },
});

module.exports = mongoose.models.LoginAttempt || mongoose.model('LoginAttempt', loginAttemptSchema);
