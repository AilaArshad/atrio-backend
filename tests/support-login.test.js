const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const totp = require('../src/services/totp.service');
const { issueAccessToken } = require('../src/services/token.service');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.TOTP_ENCRYPTION_KEY =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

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
      return user;
    },
  };
}

function seed(repo, { email, role, enrolled = false }) {
  const secret = totp.generateTotpSecret();
  const user = {
    _id: `id-${email}`,
    name: email.split('@')[0],
    email,
    passwordHash: `hashed:${PASSWORD}`,
    role,
    emailVerified: true,
    authProvider: 'local',
    tokenVersion: 0,
    totpSecretEncrypted: enrolled ? totp.encryptTotpSecret(secret) : null,
    totpEnabled: enrolled,
    totpEnrolledAt: enrolled ? new Date() : null,
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
  };
  repo.users.set(email, user);
  return { user, secret };
}

function testApp() {
  const repo = fakeRepository();
  const authService = createAuthService({
    userRepository: repo,
    hashPassword: async (pw) => `hashed:${pw}`,
    comparePassword: async (pw, hash) => hash === `hashed:${pw}`,
  });
  const support = seed(repo, {
    email: 'support@atrio.test',
    role: 'platform_support',
    enrolled: true,
  });
  const unenrolled = seed(repo, { email: 'new-support@atrio.test', role: 'platform_support' });
  const admin = seed(repo, { email: 'admin@atrio.test', role: 'super_admin', enrolled: true });
  const merchant = seed(repo, { email: 'merchant@atrio.test', role: 'merchant' });
  return { app: createApp({ authService }), repo, support, unenrolled, admin, merchant };
}

function wrongCode(secret) {
  const valid = new Set(
    [-30000, 0, 30000].map((offset) => totp.totpCode(secret, Date.now() + offset)),
  );
  return ['000000', '111111', '222222', '333333'].find((code) => !valid.has(code));
}

describe('TOTP service (RFC 6238)', () => {
  it('matches the RFC test vector and verifies within the drift window', () => {
    // Base32 of ASCII "12345678901234567890"; at t=59s the RFC code is 94287082.
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    expect(totp.totpCode(secret, 59000)).toBe('287082');
    expect(totp.verifyTotpCode(secret, '287082', { atMs: 59000 })).toBe(true);
    expect(totp.verifyTotpCode(secret, '287082', { atMs: 89000 })).toBe(true); // +1 step drift
    expect(totp.verifyTotpCode(secret, '287082', { atMs: 119000 })).toBe(false); // +2 steps
    expect(totp.verifyTotpCode(secret, '28708', { atMs: 59000 })).toBe(false);
    expect(totp.verifyTotpCode(secret, 'abcdef', { atMs: 59000 })).toBe(false);
  });

  it('encrypts secrets with AES-256-GCM and decrypts only with the same key', () => {
    const secret = totp.generateTotpSecret();
    const encrypted = totp.encryptTotpSecret(secret);
    expect(encrypted).not.toContain(secret);
    expect(totp.decryptTotpSecret(encrypted)).toBe(secret);
    expect(() =>
      totp.decryptTotpSecret(encrypted, {
        env: { TOTP_ENCRYPTION_KEY: 'f'.repeat(64) },
      }),
    ).toThrow();
  });
});

describe('POST /api/admin/auth/support-login (S1-49)', () => {
  it('signs in an enrolled platform_support user with password + TOTP and issues a session', async () => {
    const { app, support } = testApp();
    const res = await request(app)
      .post('/api/admin/auth/support-login')
      .send({
        email: 'support@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(support.secret),
      });
    expect(res.status).toBe(200);
    expect(res.body.user.role).toBe('platform_support');
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.refreshToken).toBeTruthy();
    expect(res.body.user.totpSecretEncrypted).toBeUndefined();
    // Session issued like a normal login: the refresh token rotates.
    const refreshed = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: res.body.refreshToken });
    expect(refreshed.status).toBe(200);
    expect(refreshed.body.accessToken).toBeTruthy();
  });

  it('refuses missing, wrong and malformed TOTP codes (2FA cannot be bypassed)', async () => {
    for (const makeCode of [
      () => undefined,
      () => '',
      (support) => wrongCode(support.secret),
      () => '12345',
      () => 'abcdef',
    ]) {
      // Fresh app per attempt so the lockout threshold is not reached here.
      const { app, support } = testApp();
      const totpCode = makeCode(support);
      const res = await request(app)
        .post('/api/admin/auth/support-login')
        .send({ email: 'support@atrio.test', password: PASSWORD, totpCode });
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('INVALID_TOTP');
      expect(res.body.accessToken).toBeUndefined();
      expect(res.body.refreshToken).toBeUndefined();
    }
  });

  it('returns an enrolment-required limited state (no tokens) when TOTP is not enrolled', async () => {
    const { app } = testApp();
    const res = await request(app)
      .post('/api/admin/auth/support-login')
      .send({ email: 'new-support@atrio.test', password: PASSWORD });
    expect(res.status).toBe(403);
    expect(res.body.enrolmentRequired).toBe(true);
    expect(res.body.enrolmentToken).toBeTruthy();
    expect(res.body.error.code).toBe('TOTP_ENROLMENT_REQUIRED');
    expect(res.body.accessToken).toBeUndefined();
    expect(res.body.refreshToken).toBeUndefined();
  });

  it('refuses merchant and super_admin credentials with the generic error', async () => {
    const { app, admin } = testApp();
    const attempts = [
      { email: 'merchant@atrio.test', password: PASSWORD, totpCode: '123456' },
      {
        email: 'admin@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(admin.secret),
      },
      { email: 'support@atrio.test', password: 'wrong-password', totpCode: '123456' },
      { email: 'nobody@atrio.test', password: PASSWORD, totpCode: '123456' },
    ];
    const messages = new Set();
    for (const body of attempts) {
      const res = await request(app).post('/api/admin/auth/support-login').send(body);
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
      expect(res.body.accessToken).toBeUndefined();
      messages.add(res.body.error.message);
    }
    expect(messages.size).toBe(1); // identical generic message: no role/existence leak
  });

  it('locks out after repeated wrong TOTP codes, even for the correct code', async () => {
    const { app, support } = testApp();
    const bad = wrongCode(support.secret);
    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/admin/auth/support-login')
        .send({ email: 'support@atrio.test', password: PASSWORD, totpCode: bad });
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    const locked = await request(app)
      .post('/api/admin/auth/support-login')
      .send({
        email: 'support@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(support.secret),
      });
    expect(locked.status).toBe(429);
    expect(locked.body.accessToken).toBeUndefined();
  });

  it('support/admin accounts cannot bypass 2FA through the merchant login', async () => {
    const { app } = testApp();
    for (const email of ['support@atrio.test', 'admin@atrio.test']) {
      const res = await request(app).post('/api/auth/login').send({ email, password: PASSWORD });
      // Unified with admin login: merchant login refuses admin/support.
      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('ADMIN_LOGIN_REQUIRED');
      expect(res.body.accessToken).toBeUndefined();
    }
    const merchant = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@atrio.test', password: PASSWORD });
    expect(merchant.status).toBe(200);
  });

  it('has no Google sign-in endpoint for support/admin', async () => {
    const { app } = testApp();
    expect((await request(app).get('/api/admin/auth/google')).status).toBe(404);
    expect((await request(app).post('/api/admin/auth/google')).status).toBe(404);
    expect((await request(app).get('/api/admin/auth/google/callback')).status).toBe(404);
  });
});

describe('Admin role restrictions (S1-50/S1-51)', () => {
  async function tokens(app, seeded) {
    const supportLogin = await request(app)
      .post('/api/admin/auth/support-login')
      .send({
        email: 'support@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(seeded.support.secret),
      });
    return {
      support: supportLogin.body.accessToken,
      // Super-admin sign-in lands in its own ticket; mint its token directly
      // here to exercise the guard matrix.
      admin: issueAccessToken(seeded.admin.user, null, { twoFactorVerified: true }),
      merchant: issueAccessToken(seeded.merchant.user),
    };
  }

  it('status: support and super_admin can view, merchant cannot', async () => {
    const seeded = testApp();
    const t = await tokens(seeded.app, seeded);
    for (const [token, expected] of [
      [t.support, 200],
      [t.admin, 200],
      [t.merchant, 403],
      [null, 401],
    ]) {
      let req = request(seeded.app).get('/api/admin/status');
      if (token) req = req.set('Authorization', `Bearer ${token}`);
      const res = await req;
      expect(res.status).toBe(expected);
      if (expected === 200) {
        expect(res.body.deployment).toBeTruthy();
        expect(res.body.audit).toBeTruthy();
      }
      if (expected === 403) expect(res.body.error.code).toBe('FORBIDDEN');
    }
  });

  it('suspend store and change plans: super_admin only, support and merchant get 403', async () => {
    const seeded = testApp();
    const t = await tokens(seeded.app, seeded);
    const calls = [
      (token) =>
        request(seeded.app)
          .post('/api/admin/stores/store-1/suspend')
          .set('Authorization', `Bearer ${token}`),
      (token) =>
        request(seeded.app)
          .put('/api/admin/plans/plan-1')
          .set('Authorization', `Bearer ${token}`)
          .send({ name: 'Pro' }),
    ];
    for (const call of calls) {
      // Guard passes for super_admin; handler is an AD-epic stub (501).
      const adminRes = await call(t.admin);
      expect(adminRes.status).toBe(501);
      expect(adminRes.body.error.code).toBe('NOT_IMPLEMENTED');
      for (const token of [t.support, t.merchant]) {
        const res = await call(token);
        expect(res.status).toBe(403);
        expect(res.body.error.code).toBe('FORBIDDEN');
      }
    }
    expect((await request(seeded.app).post('/api/admin/stores/store-1/suspend')).status).toBe(401);
    expect((await request(seeded.app).put('/api/admin/plans/plan-1')).status).toBe(401);
  });
});
