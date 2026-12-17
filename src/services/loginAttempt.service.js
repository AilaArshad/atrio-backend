const { getLoginRateLimitConfig } = require('../config/rateLimit');
const AppError = require('../utils/AppError');

// Failed-login tracking with progressive lockout (S1-40, RA-08).
//
// State is kept per account identifier + IP address, so failures against one
// account (or from one IP) never lock out another. Consecutive failures are
// counted; reaching the configured maximum starts a lockout whose duration
// follows the configured schedule (default 1m, 5m, 15m, 60m, then 60m
// repeats). When a lockout expires the failure counter restarts but the
// lockout level is kept, so the next lockout is longer. A successful login
// clears both the counter and the level.
//
// Storage is an injectable Map-like store (get/set/delete/clear). The default
// in-memory store is per-process: it resets on restart and is not shared
// between instances. That is acceptable for this sprint; a later Redis/DB
// store can replace it behind this same service interface (the methods would
// become async at that point). The clock is injectable (`now`) so tests can
// advance time without waiting.

const LOCKED_MESSAGE = 'Too many failed login attempts. Please try again later.';

// Generic lockout error: same message whether the password was right or
// wrong and whether the account exists or not.
function lockedError(retryAfterSeconds) {
  return new AppError(429, LOCKED_MESSAGE, 'ACCOUNT_LOCKED', { retryAfterSeconds });
}

function normalizeIdentifier(identifier) {
  return String(identifier || '')
    .trim()
    .toLowerCase();
}

function createLoginAttemptService({
  maxFailedAttempts,
  lockoutDurationsSeconds,
  store = new Map(),
  now = () => Date.now(),
  env = process.env,
} = {}) {
  const fromEnv = getLoginRateLimitConfig(env);
  const maxAttempts = maxFailedAttempts || fromEnv.maxFailedAttempts;
  const durations =
    lockoutDurationsSeconds && lockoutDurationsSeconds.length
      ? lockoutDurationsSeconds
      : fromEnv.lockoutDurationsSeconds;

  function nowMs() {
    const value = now();
    return value instanceof Date ? value.getTime() : Number(value);
  }

  function keyFor(identifier, ip) {
    return `${normalizeIdentifier(identifier)}|${String(ip || 'unknown')}`;
  }

  function snapshot(entry, atMs) {
    const lockedUntil = entry ? entry.lockedUntil : null;
    const locked = Boolean(lockedUntil && lockedUntil > atMs);
    return {
      locked,
      retryAfterSeconds: locked ? Math.ceil((lockedUntil - atMs) / 1000) : 0,
      lockedUntil: locked ? new Date(lockedUntil) : null,
      failures: entry ? entry.failures : 0,
      lockoutLevel: entry ? entry.lockoutLevel : 0,
    };
  }

  // Returns the current entry, applying lockout expiry: an expired lockout
  // restarts the consecutive-failure counter but keeps the lockout level so
  // the next lockout is longer. Only a success resets the level.
  function currentEntry(key, atMs) {
    const entry = store.get(key);
    if (entry && entry.lockedUntil && entry.lockedUntil <= atMs) {
      entry.lockedUntil = null;
      entry.failures = 0;
    }
    return entry || null;
  }

  function check(identifier, ip) {
    const atMs = nowMs();
    return snapshot(currentEntry(keyFor(identifier, ip), atMs), atMs);
  }

  function recordFailure(identifier, ip) {
    const atMs = nowMs();
    const key = keyFor(identifier, ip);
    let entry = currentEntry(key, atMs);
    if (!entry) {
      entry = { failures: 0, lockoutLevel: 0, lockedUntil: null };
      store.set(key, entry);
    }
    // Failures during an active lockout neither extend it nor count: the
    // login is refused before the password is even checked.
    if (entry.lockedUntil && entry.lockedUntil > atMs) return snapshot(entry, atMs);
    entry.failures += 1;
    if (entry.failures >= maxAttempts) {
      const durationSeconds = durations[Math.min(entry.lockoutLevel, durations.length - 1)];
      entry.lockoutLevel += 1;
      entry.lockedUntil = atMs + durationSeconds * 1000;
    }
    return snapshot(entry, atMs);
  }

  function recordSuccess(identifier, ip) {
    store.delete(keyFor(identifier, ip));
  }

  function reset() {
    store.clear();
  }

  return { check, recordFailure, recordSuccess, reset, keyFor };
}

module.exports = { createLoginAttemptService, normalizeIdentifier, lockedError, LOCKED_MESSAGE };
