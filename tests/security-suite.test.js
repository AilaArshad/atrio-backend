const crypto = require('crypto');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const tokenService = require('../src/services/token.service');
const { createInMemorySessionRepository } = require('../src/repositories/session.repository');

// S1-57 security suite: cross-cutting spot checks that no single feature
// suite owns — secret leakage, generic (non-enumerating) errors, token
// hashing at rest, the role matrix, CORS origins and helmet headers.
// Fast injected hash/compare; no live Google/Brevo/DB calls.

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';

const PASSWORD = 'correct-horse-42';
const SECRET_KEYS = [
  'passwordHash',
  'emailVerificationTokenHash',
  'passwordResetTokenHash',
  'refreshTokenHash',
  'totpSecretEncrypted',
  'totpSecret',
  'googleId',
];

function fakeRepository() {
  const users = new Map();
  const byId = (id) => [...users.values()].find((u) => String(u._id) === String(id)) || null;
  return {
    users,
    async findByEmail(email) {
      return users.get(email) || null;
    },
    async findById(id) {
      return byId(id);
    },
    async findByGoogleId(googleId) {
      return [...users.values()].find((u) => u.googleId === googleId) || null;
    },
    async findByVerificationTokenHash(hash) {
      return [...users.values()].find((u) => u.emailVerificationTokenHash === hash) || null;
    },
    async findByPasswordResetTokenHash(hash) {
      return [...users.values()].find((u) => u.passwordResetTokenHash === hash) || null;
    },
    async update(id, data) {
      const user = byId(id);
      if (user) Object.assign(user, data);
      return user;
    },
    async create(data) {
      const user = { _id: `user-${users.size + 1}`, ...data };
      users.set(data.email, user);
      return user;
    },
  };
}

function testSetup() {
  const repo = fakeRepository();
  const sessions = createInMemorySessionRepository();
  const sent = { verification: [], reset: [], welcome: [] };
  const authService = createAuthService({
    userRepository: repo,
    sessionRepository: sessions,
    hashPassword: async (pw) => `hash:${pw}`,
    comparePassword: async (pw, hashValue) => hashValue === `hash:${pw}`,
    mailService: {
      async sendVerificationEmail(msg) {
        sent.verification.push(msg);
      },
      async sendPasswordResetEmail(msg) {
        sent.reset.push(msg);
      },
      async sendWelcomeEmail(msg) {
        sent.welcome.push(msg);
      },
    },
    logger: { error: () => {}, warn: () => {} },
  });
  return { app: createApp({ authService, sessionRepository: sessions }), repo, sessions, sent };
}

function seedUser(repo, overrides = {}) {
  const user = {
    _id: `seed-${repo.users.size + 1}`,
    name: 'Seed User',
    email: 'merchant@example.com',
    passwordHash: `hash:${PASSWORD}`,
    role: 'merchant',
    emailVerified: true,
    authProvider: 'local',
    tokenVersion: 0,
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
    ...overrides,
  };
  repo.users.set(user.email, user);
  return user;
}

function expectNoSecrets(body, rawTokens = []) {
  const text = JSON.stringify(body);
  for (const key of SECRET_KEYS) expect(text).not.toContain(`"${key}"`);
  expect(text).not.toContain(PASSWORD);
  expect(text).not.toContain(`hash:${PASSWORD}`);
  for (const raw of rawTokens) expect(text).not.toContain(raw);
}

describe('no secrets in responses (S1-57)', () => {
  it('register, login, /me and sessions responses carry no secret fields or values', async () => {
    const { app, sent } = testSetup();
    const register = await request(app).post('/api/auth/register').send({
      name: 'Test Merchant',
      email: 'merchant@example.com',
      password: PASSWORD,
      confirmPassword: PASSWORD,
      termsAccepted: true,
    });
    expect(register.status).toBe(201);
    expectNoSecrets(register.body, [sent.verification[0].token]);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    expect(login.status).toBe(200);
    expectNoSecrets(login.body, [sent.verification[0].token]);

    const me = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${login.body.accessToken}`);
    expect(me.status).toBe(200);
    expectNoSecrets(me.body, [login.body.refreshToken]);

    const list = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', `Bearer ${login.body.accessToken}`);
    expect(list.status).toBe(200);
    expectNoSecrets(list.body, [login.body.refreshToken]);
  });
});

describe('generic errors do not enumerate accounts (S1-57)', () => {
  it('unknown email and wrong password get the identical login refusal', async () => {
    const { app, repo } = testSetup();
    seedUser(repo);
    const unknown = await request(app)
      .post('/api/auth/login')
      .send({ email: 'nobody@example.com', password: PASSWORD });
    const wrong = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: 'wrong-password-1' });
    expect(unknown.status).toBe(401);
    expect(wrong.status).toBe(401);
    expect(unknown.body).toEqual(wrong.body);
  });

  it('forgot-password and resend-verification answer identically for known/unknown', async () => {
    const { app, repo } = testSetup();
    seedUser(repo);
    for (const path of ['/api/auth/forgot-password', '/api/auth/resend-verification']) {
      const known = await request(app).post(path).send({ email: 'merchant@example.com' });
      const unknown = await request(app).post(path).send({ email: 'nobody@example.com' });
      expect(known.status).toBe(200);
      expect(unknown.status).toBe(200);
      expect(unknown.body).toEqual(known.body);
    }
  });

  it('unknown verification/reset tokens get generic refusals, no stack or internals', async () => {
    const { app } = testSetup();
    const verify = await request(app).get('/api/auth/verify-email?token=deadbeef');
    expect(verify.status).toBe(400);
    expect(verify.body.error.code).toBe('INVALID_VERIFICATION_TOKEN');
    const reset = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: 'deadbeef', password: 'new-password-42', confirmPassword: 'new-password-42' });
    expect(reset.status).toBe(400);
    for (const res of [verify, reset]) {
      expect(JSON.stringify(res.body)).not.toMatch(/stack|at Object|node_modules/i);
    }
  });
});

describe('tokens are hashed at rest (S1-57)', () => {
  it('verification, reset and refresh tokens are stored only as SHA-256 hashes', async () => {
    const { app, repo, sessions, sent } = testSetup();
    await request(app).post('/api/auth/register').send({
      name: 'Test Merchant',
      email: 'merchant@example.com',
      password: PASSWORD,
      confirmPassword: PASSWORD,
      termsAccepted: true,
    });
    const user = repo.users.get('merchant@example.com');
    const rawVerify = sent.verification[0].token;
    expect(user.emailVerificationTokenHash).toBe(
      crypto.createHash('sha256').update(rawVerify).digest('hex'),
    );
    expect(JSON.stringify(user)).not.toContain(rawVerify);

    await request(app).post('/api/auth/forgot-password').send({ email: 'merchant@example.com' });
    const rawReset = sent.reset[0].token;
    expect(user.passwordResetTokenHash).toBe(
      crypto.createHash('sha256').update(rawReset).digest('hex'),
    );
    expect(JSON.stringify(user)).not.toContain(rawReset);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    expect(login.status).toBe(200);
    const stored = await sessions.findByRefreshTokenHash(
      tokenService.hashRefreshToken(login.body.refreshToken),
    );
    expect(stored).toBeTruthy();
    expect(stored.refreshTokenHash).not.toBe(login.body.refreshToken);
    expect(JSON.stringify(stored)).not.toContain(login.body.refreshToken);
  });
});

describe('role matrix spot checks (S1-57)', () => {
  it('unauthenticated and merchant tokens are refused on admin routes', async () => {
    const { app, repo } = testSetup();
    const merchant = seedUser(repo);
    const anon = await request(app).get('/api/admin/status');
    expect(anon.status).toBe(401);
    const merchantToken = tokenService.issueAccessToken(merchant, null, {});
    const asMerchant = await request(app)
      .get('/api/admin/status')
      .set('Authorization', `Bearer ${merchantToken}`);
    expect(asMerchant.status).toBe(403);
    expect(asMerchant.body.error.code).toBe('FORBIDDEN');
  });

  it('admin/support roles still need a 2FA-verified session; with it, status opens', async () => {
    const { app, repo } = testSetup();
    const admin = seedUser(repo, { email: 'admin@example.com', role: 'super_admin' });
    const support = seedUser(repo, { email: 'support@example.com', role: 'platform_support' });
    for (const user of [admin, support]) {
      const noTwoFactor = tokenService.issueAccessToken(user, null, { twoFactorVerified: false });
      const refused = await request(app)
        .get('/api/admin/status')
        .set('Authorization', `Bearer ${noTwoFactor}`);
      expect(refused.status).toBe(403);
      expect(refused.body.error.code).toBe('TWO_FACTOR_REQUIRED');

      const verified = tokenService.issueAccessToken(user, null, { twoFactorVerified: true });
      const ok = await request(app)
        .get('/api/admin/status')
        .set('Authorization', `Bearer ${verified}`);
      expect(ok.status).toBe(200);
    }
    // Support stays read-only: suspend is super_admin only.
    const supportToken = tokenService.issueAccessToken(support, null, { twoFactorVerified: true });
    const suspend = await request(app)
      .post('/api/admin/stores/store-1/suspend')
      .set('Authorization', `Bearer ${supportToken}`)
      .send({});
    expect(suspend.status).toBe(403);
  });

  it('a tampered access token is refused', async () => {
    const { app, repo } = testSetup();
    const merchant = seedUser(repo);
    const token = tokenService.issueAccessToken(merchant, null, {});
    const tampered = `${token.slice(0, -2)}xx`;
    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${tampered}`);
    expect(res.status).toBe(401);
  });
});

describe('CORS origins and helmet headers (S1-57)', () => {
  it('allows the configured local frontend origins, refuses unknown origins', async () => {
    const { app } = testSetup();
    const allowed = await request(app).get('/health').set('Origin', 'http://localhost:5173');
    expect(allowed.status).toBe(200);
    expect(allowed.headers['access-control-allow-origin']).toBe('http://localhost:5173');

    const refused = await request(app).get('/health').set('Origin', 'https://evil.example.com');
    expect(refused.headers['access-control-allow-origin']).toBeUndefined();
    expect(refused.status).toBeGreaterThanOrEqual(400);
  });

  it('helmet security headers are present and Express is not advertised', async () => {
    const { app } = testSetup();
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options'] || res.headers['content-security-policy']).toBeTruthy();
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});
