// Login rate-limit configuration (S1-39, RA-08).
//
// Configured from the environment with safe defaults, documented in
// .env.example:
//   LOGIN_MAX_FAILED_ATTEMPTS=5
//   LOGIN_LOCKOUT_DURATIONS_SECONDS=60,300,900,3600
//
// The lockout schedule is a configurable comma-separated list of durations
// (seconds), one per successive lockout: 1m, then 5m, then 15m, then 60m.
// Once the list is exhausted the last duration repeats for further lockouts
// until a successful login resets the progression. Invalid values fall back
// to the defaults rather than disabling the protection.

const DEFAULT_MAX_FAILED_ATTEMPTS = 5;
const DEFAULT_LOCKOUT_DURATIONS_SECONDS = [60, 300, 900, 3600];

function parsePositiveInt(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function parseLockoutDurationsSeconds(value) {
  if (!value) return [...DEFAULT_LOCKOUT_DURATIONS_SECONDS];
  const durations = String(value)
    .split(',')
    .map((part) => Number.parseInt(part.trim(), 10))
    .filter((seconds) => Number.isInteger(seconds) && seconds > 0);
  return durations.length ? durations : [...DEFAULT_LOCKOUT_DURATIONS_SECONDS];
}

function getLoginRateLimitConfig(env = process.env) {
  return {
    maxFailedAttempts: parsePositiveInt(env.LOGIN_MAX_FAILED_ATTEMPTS, DEFAULT_MAX_FAILED_ATTEMPTS),
    lockoutDurationsSeconds: parseLockoutDurationsSeconds(env.LOGIN_LOCKOUT_DURATIONS_SECONDS),
  };
}

module.exports = {
  DEFAULT_MAX_FAILED_ATTEMPTS,
  DEFAULT_LOCKOUT_DURATIONS_SECONDS,
  getLoginRateLimitConfig,
  parseLockoutDurationsSeconds,
};
