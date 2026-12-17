const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createLoginAttemptService } = require('../src/services/loginAttempt.service');
const { createLoginRateLimit } = require('../src/middleware/rateLimit');
const { getLoginRateLimitConfig } = require('../src/config/rateLimit');
const { createInMemorySessionRepository } = require('../src/repositories/session.repository');

// Login rate limiting + progressive lockout (S1-39/S1-40, RA-08).
// A fake clock is injected into the attempt tracker, so lockout expiry is
// tested by advancing time instead of waiting. Every test builds a fresh
// tracker/app, so no counter state leaks between tests.

const PASSWORD = 'correct-horse-42';

function fakeRepository() {
  const users = new Map();
  return {
    users,
    async findByEmail(email) {
      return users.get(email) || null;
    },
    async findById(id) {
      return [...users.values()].find((u) => String(u._id) === String(id)) || null;
    },
    async update(id, data) {
      const user = [...users.values()].find((u) => u._id === id);
      if (user) Object.assign(user, data);
      return user || null;
    },
    async create(data) {
      const user = { _id: `user-${users.size + 1}`, ...data };
      users.set(data.email, user);
      const rest = { ...user };
      delete rest.passwordHash;
      return rest;
    },
  };
}

function testSetup(attemptOptions = {}) {
  const clock = { nowMs: 1_700_000_000_000 };
  const loginAttempts = createLoginAttemptService({ now: () => clock.nowMs, ...attemptOptions });
  const userRepository = fakeRepository();
  const sessionRepository = createInMemorySessionRepository();
  const authService = createAuthService({
    userRepository,
    sessionRepository,
    hashPassword: async (pw) => `hash:${pw}`,
    comparePassword: async (pw, hashValue) => hashValue === `hash:${pw}`,
    // Only the access-token signing is stubbed; refresh-token generation and
    // server-side session creation run for real (S1-34/S1-37 integration).
    tokens: { issueAccessToken: () => 'access' },
    mailService: { sendVerificationEmail: async () => {} },
    loginAttempts,
  });
  const app = createApp({ authService, loginAttempts });
  return { app, authService, loginAttempts, clock, userRepository, sessionRepository };
}

async function register(app, email = 'merchant@example.com') {
  const res = await request(app).post('/api/auth/register').send({
    name: 'Test Merchant',
    email,
    password: PASSWORD,
    confirmPassword: PASSWORD,
    termsAccepted: true,
  });
  expect(res.status).toBe(201);
  return res;
}

function login(app, email = 'merchant@example.com', password = 'wrong-password') {
  return request(app).post('/api/auth/login').send({ email, password });
}

async function failTimes(app, times, email) {
  let res;
  for (let i = 0; i < times; i += 1) res = await login(app, email);
  return res;
}

describe('login rate-limit config (S1-39)', () => {
  it('defaults to 5 attempts and a 1m/5m/15m/60m schedule', () => {
    expect(getLoginRateLimitConfig({})).toEqual({
      maxFailedAttempts: 5,
      lockoutDurationsSeconds: [60, 300, 900, 3600],
    });
  });

  it('reads overrides from the environment and ignores invalid values', () => {
    expect(
      getLoginRateLimitConfig({
        LOGIN_MAX_FAILED_ATTEMPTS: '3',
        LOGIN_LOCKOUT_DURATIONS_SECONDS: '30, 120',
      }),
    ).toEqual({ maxFailedAttempts: 3, lockoutDurationsSeconds: [30, 120] });
    expect(
      getLoginRateLimitConfig({
        LOGIN_MAX_FAILED_ATTEMPTS: 'nope',
        LOGIN_LOCKOUT_DURATIONS_SECONDS: 'x,y',
      }),
    ).toEqual({ maxFailedAttempts: 5, lockoutDurationsSeconds: [60, 300, 900, 3600] });
  });
});

describe('POST /api/auth/login lockout (S1-40, RA-08)', () => {
  it('failures below the threshold stay a generic 401', async () => {
    const { app } = testSetup();
    await register(app);
    for (let i = 0; i < 4; i += 1) {
      const res = await login(app);
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
      expect(res.body.error.message).toBe('Invalid email or password');
      expect(res.body.error.retryAfterSeconds).toBeUndefined();
      expect(res.headers['retry-after']).toBeUndefined();
    }
  });

  it('the threshold failure triggers lockout with retry-after', async () => {
    const { app } = testSetup();
    await register(app);
    const res = await failTimes(app, 5);
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    expect(res.body.error.retryAfterSeconds).toBe(60);
    expect(res.headers['retry-after']).toBe('60');
  });

  it('correct password is refused during lockout, same generic message', async () => {
    const { app } = testSetup();
    await register(app);
    const locked = await failTimes(app, 5);
    const correct = await login(app, 'merchant@example.com', PASSWORD);
    const wrong = await login(app);
    for (const res of [correct, wrong]) {
      expect(res.status).toBe(429);
      expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
      expect(res.body.error.message).toBe(locked.body.error.message);
      expect(res.body.error.retryAfterSeconds).toBeGreaterThan(0);
      expect(res.body.error.retryAfterSeconds).toBeLessThanOrEqual(60);
      expect(res.headers['retry-after']).toBe(String(res.body.error.retryAfterSeconds));
    }
  });

  it('unknown emails lock out identically (no account-existence leak)', async () => {
    const { app, userRepository, sessionRepository } = testSetup();
    await register(app);
    const known = await failTimes(app, 5);
    const unknown = await failTimes(app, 5, 'nobody@example.com');
    expect(unknown.status).toBe(429);
    expect(unknown.body.error.code).toBe(known.body.error.code);
    expect(unknown.body.error.message).toBe(known.body.error.message);
    // Google-only accounts (no password hash) get the same generic refusal
    // and count as failures identically, locking out the same way.
    userRepository.users.set('google-only@example.com', {
      _id: 'google-1',
      name: 'Google Merchant',
      email: 'google-only@example.com',
      passwordHash: null,
      role: 'merchant',
      emailVerified: true,
      authProvider: 'google',
      tokenVersion: 0,
    });
    const googleOnly = await failTimes(app, 5, 'google-only@example.com');
    expect(googleOnly.status).toBe(429);
    expect(googleOnly.body.error.code).toBe(known.body.error.code);
    expect(googleOnly.body.error.message).toBe(known.body.error.message);
    // No session was created by any refused/locked login.
    expect(sessionRepository.sessions.size).toBe(0);
  });

  it('lockout expires per the injected clock and login succeeds', async () => {
    const { app, clock, sessionRepository } = testSetup();
    await register(app);
    await failTimes(app, 5);
    clock.nowMs += 59_000;
    expect((await login(app, 'merchant@example.com', PASSWORD)).status).toBe(429);
    clock.nowMs += 2_000; // 61s after the lockout started
    const res = await login(app, 'merchant@example.com', PASSWORD);
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.refreshToken).toBeTruthy();
    // The successful login created its server-side session (S1-34/S1-37).
    expect(sessionRepository.sessions.size).toBe(1);
  });

  it('a second lockout is longer than the first (progressive)', async () => {
    const { app, clock } = testSetup();
    await register(app);
    const first = await failTimes(app, 5);
    expect(first.body.error.retryAfterSeconds).toBe(60);
    clock.nowMs += 61_000;
    // Counter restarted after expiry: four failures are plain 401s again...
    expect((await failTimes(app, 4)).status).toBe(401);
    // ...and the fifth starts the next, longer lockout.
    const second = await login(app);
    expect(second.status).toBe(429);
    expect(second.body.error.retryAfterSeconds).toBe(300);
    expect(second.headers['retry-after']).toBe('300');
  });

  it('successful login resets the failure counter', async () => {
    const { app } = testSetup();
    await register(app);
    await failTimes(app, 4);
    expect((await login(app, 'merchant@example.com', PASSWORD)).status).toBe(200);
    // Four more failures after the success must not lock (counter restarted).
    expect((await failTimes(app, 4)).status).toBe(401);
    expect((await login(app, 'merchant@example.com', PASSWORD)).status).toBe(200);
  });

  it('successful login also resets the lockout level', async () => {
    const { app, clock } = testSetup();
    await register(app);
    await failTimes(app, 5);
    clock.nowMs += 61_000;
    expect((await login(app, 'merchant@example.com', PASSWORD)).status).toBe(200);
    const again = await failTimes(app, 5);
    expect(again.status).toBe(429);
    expect(again.body.error.retryAfterSeconds).toBe(60); // not 300
  });

  it('a different account is not locked by another account\u2019s failures', async () => {
    const { app } = testSetup();
    await register(app);
    await register(app, 'other@example.com');
    await failTimes(app, 5);
    const res = await login(app, 'other@example.com', PASSWORD);
    expect(res.status).toBe(200);
  });
});

describe('loginAttempt service keying (account + IP)', () => {
  it('the same account from a different IP is not locked', async () => {
    const { app, authService } = testSetup();
    await register(app);
    for (let i = 0; i < 5; i += 1) {
      await authService
        .login({ email: 'merchant@example.com', password: 'wrong-password' }, { ip: '10.0.0.1' })
        .catch(() => {});
    }
    await expect(
      authService.login({ email: 'merchant@example.com', password: PASSWORD }, { ip: '10.0.0.1' }),
    ).rejects.toMatchObject({ status: 429, code: 'ACCOUNT_LOCKED' });
    const otherIp = await authService.login(
      { email: 'merchant@example.com', password: PASSWORD },
      { ip: '10.0.0.2' },
    );
    expect(otherIp.accessToken).toBeTruthy();
  });

  it('reset() clears all tracked state between tests', () => {
    const attempts = createLoginAttemptService({ now: () => 0 });
    for (let i = 0; i < 5; i += 1) attempts.recordFailure('a@example.com', '10.0.0.1');
    expect(attempts.check('a@example.com', '10.0.0.1').locked).toBe(true);
    attempts.reset();
    expect(attempts.check('a@example.com', '10.0.0.1')).toMatchObject({
      locked: false,
      failures: 0,
      lockoutLevel: 0,
    });
  });

  it('failures during lockout do not extend it', () => {
    const clock = { nowMs: 0 };
    const attempts = createLoginAttemptService({ now: () => clock.nowMs });
    for (let i = 0; i < 5; i += 1) attempts.recordFailure('a@example.com', '10.0.0.1');
    clock.nowMs += 30_000;
    const during = attempts.recordFailure('a@example.com', '10.0.0.1');
    expect(during.retryAfterSeconds).toBe(30);
    clock.nowMs += 31_000;
    expect(attempts.check('a@example.com', '10.0.0.1').locked).toBe(false);
  });
});

describe('createLoginRateLimit middleware (reusable guard)', () => {
  it('passes unlocked requests and refuses locked ones before the handler', () => {
    const attempts = createLoginAttemptService({ now: () => 0 });
    const guard = createLoginRateLimit(attempts);
    const req = { body: { email: 'Admin@Example.com' }, ip: '10.0.0.9' };
    let nextArg = 'not-called';
    guard(req, {}, (err) => {
      nextArg = err;
    });
    expect(nextArg).toBeUndefined();

    for (let i = 0; i < 5; i += 1) attempts.recordFailure('admin@example.com', '10.0.0.9');
    guard(req, {}, (err) => {
      nextArg = err;
    });
    expect(nextArg).toMatchObject({ status: 429, code: 'ACCOUNT_LOCKED', retryAfterSeconds: 60 });
  });
});
