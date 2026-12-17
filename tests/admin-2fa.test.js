const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const totp = require('../src/services/totp.service');
const { createSuperAdmin } = require('../scripts/bootstrap-super-admin');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';
process.env.TOTP_ENCRYPTION_KEY =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

// Fast fake hashing: these tests cover admin/2FA behaviour, not bcrypt.
const hashPassword = async (pw) => `hash:${pw}`;
const comparePassword = async (pw, hash) => hash === `hash:${pw}`;

function fakeRepository() {
  const users = new Map();
  let counter = 0;
  const byId = (id) => [...users.values()].find((u) => String(u._id) === String(id)) || null;
  return {
    users,
    async findByEmail(email) {
      return users.get(email) || null;
    },
    async findById(id) {
      return byId(id);
    },
    async findByIdWithTotp(id) {
      return byId(id);
    },
    async findByRole(role) {
      return [...users.values()].find((u) => u.role === role) || null;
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
      counter += 1;
      const user = { _id: `user-${counter}`, tokenVersion: 0, totpEnabled: false, ...data };
      users.set(data.email, user);
      return user;
    },
  };
}

async function seedUser(repo, { email, role, password }) {
  return repo.create({
    name: email.split('@')[0],
    email,
    passwordHash: await hashPassword(password),
    role,
    emailVerified: true,
    authProvider: 'local',
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
  });
}

function testApp() {
  const repo = fakeRepository();
  const authService = createAuthService({ userRepository: repo, hashPassword, comparePassword });
  return { app: createApp({ authService }), repo };
}

// Enrols 2FA for the seeded admin through the real HTTP flow and returns
// everything later steps need (secret, recovery codes, session tokens).
async function enrolAdmin(app, email, password) {
  const login = await request(app).post('/api/admin/auth/login').send({ email, password });
  expect(login.status).toBe(200);
  expect(login.body.enrolmentRequired).toBe(true);
  const enrolmentToken = login.body.enrolmentToken;
  const enrol = await request(app)
    .post('/api/admin/auth/2fa/enrol')
    .set('Authorization', `Bearer ${enrolmentToken}`);
  expect(enrol.status).toBe(200);
  const verify = await request(app)
    .post('/api/admin/auth/2fa/verify')
    .set('Authorization', `Bearer ${enrolmentToken}`)
    .send({ totpCode: totp.totpCode(enrol.body.secret) });
  expect(verify.status).toBe(200);
  return {
    login,
    enrol,
    verify,
    secret: enrol.body.secret,
    recoveryCodes: verify.body.recoveryCodes,
  };
}

function wrongCode(secret) {
  const valid = new Set(
    [-30000, 0, 30000].map((drift) => totp.totpCode(secret, Date.now() + drift)),
  );
  return ['000000', '111111', '222222', '333333'].find((code) => !valid.has(code));
}

describe('TOTP service (RFC 6238)', () => {
  it('matches the RFC 6238 test vector and verifies within the window', () => {
    // ASCII "12345678901234567890" in base32; RFC 6238 SHA1 vector at
    // T=59s is 94287082, so the 6-digit code is 287082.
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    expect(totp.totpCode(secret, 59000)).toBe('287082');
    expect(totp.verifyTotpCode(secret, '287082', { atMs: 59000 })).toBe(true);
    expect(totp.verifyTotpCode(secret, '287082', { atMs: 59000 + 30000 })).toBe(true);
    expect(totp.verifyTotpCode(secret, '000000', { atMs: 59000 })).toBe(false);
    expect(totp.verifyTotpCode(secret, 'not-a-code', { atMs: 59000 })).toBe(false);
  });

  it('encrypts secrets with AES-256-GCM and decrypts them back', () => {
    const secret = totp.generateTotpSecret();
    const encrypted = totp.encryptTotpSecret(secret);
    expect(encrypted).not.toContain(secret);
    expect(totp.decryptTotpSecret(encrypted)).toBe(secret);
  });
});

describe('requireRole on admin routes (S1-53)', () => {
  it('refuses a merchant token on an admin route with 403', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'merchant@example.com',
      role: 'merchant',
      password: 'merchant-pass-42',
    });
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: 'merchant-pass-42' });
    expect(login.status).toBe(200);
    const res = await request(app)
      .get('/api/admin/me')
      .set('Authorization', `Bearer ${login.body.accessToken}`);
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
  });

  it('refuses admin routes without a token and merchant credentials on admin login', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'merchant@example.com',
      role: 'merchant',
      password: 'merchant-pass-42',
    });
    expect((await request(app).get('/api/admin/me')).status).toBe(401);
    const res = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'merchant@example.com', password: 'merchant-pass-42' });
    expect(res.status).toBe(403);
    expect(res.body.accessToken).toBeUndefined();
  });

  it('refuses admin accounts on the merchant login', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'admin@example.com',
      role: 'super_admin',
      password: 'admin-pass-42x',
    });
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'admin@example.com', password: 'admin-pass-42x' });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('ADMIN_LOGIN_REQUIRED');
    expect(res.body.accessToken).toBeUndefined();
  });
});

describe('Admin 2FA enrolment (S1-54/S1-56)', () => {
  it('returns enrolment-required with a limited token, then enrols and issues a session', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'admin@example.com',
      role: 'super_admin',
      password: 'admin-pass-42x',
    });

    const login = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'admin@example.com', password: 'admin-pass-42x' });
    expect(login.status).toBe(200);
    expect(login.body.enrolmentRequired).toBe(true);
    expect(login.body.enrolmentToken).toBeTruthy();
    expect(login.body.accessToken).toBeUndefined();
    expect(login.body.refreshToken).toBeUndefined();

    // The limited enrolment token grants no admin (or merchant) access.
    for (const path of ['/api/admin/me', '/api/auth/me']) {
      const res = await request(app)
        .get(path)
        .set('Authorization', `Bearer ${login.body.enrolmentToken}`);
      expect(res.status).toBe(401);
    }

    const enrol = await request(app)
      .post('/api/admin/auth/2fa/enrol')
      .set('Authorization', `Bearer ${login.body.enrolmentToken}`);
    expect(enrol.status).toBe(200);
    expect(enrol.body.secret).toBeTruthy();
    expect(enrol.body.otpauthUri).toContain('otpauth://totp/');
    expect(enrol.body.otpauthUri).toContain(enrol.body.secret);
    // Stored pending secret is encrypted, never the plaintext secret.
    const stored = repo.users.get('admin@example.com');
    expect(stored.totpPendingSecretEncrypted).toBeTruthy();
    expect(stored.totpPendingSecretEncrypted).not.toContain(enrol.body.secret);
    expect(stored.totpEnabled).toBe(false);

    const wrong = await request(app)
      .post('/api/admin/auth/2fa/verify')
      .set('Authorization', `Bearer ${login.body.enrolmentToken}`)
      .send({ totpCode: wrongCode(enrol.body.secret) });
    expect(wrong.status).toBe(401);
    expect(repo.users.get('admin@example.com').totpEnabled).toBe(false);

    const verify = await request(app)
      .post('/api/admin/auth/2fa/verify')
      .set('Authorization', `Bearer ${login.body.enrolmentToken}`)
      .send({ totpCode: totp.totpCode(enrol.body.secret) });
    expect(verify.status).toBe(200);
    expect(verify.body.twoFactorEnabled).toBe(true);
    expect(verify.body.accessToken).toBeTruthy();
    expect(verify.body.refreshToken).toBeTruthy();
    expect(verify.body.recoveryCodes).toHaveLength(8);
    expect(stored.totpEnabled).toBe(true);
    expect(stored.totpSecretEncrypted).not.toContain(enrol.body.secret);
    // Recovery codes are stored hashed only.
    for (const code of verify.body.recoveryCodes) {
      expect(stored.recoveryCodeHashes).not.toContain(code);
      expect(stored.recoveryCodeHashes).toContain(totp.hashRecoveryCode(code));
    }

    const me = await request(app)
      .get('/api/admin/me')
      .set('Authorization', `Bearer ${verify.body.accessToken}`);
    expect(me.status).toBe(200);
    expect(me.body.user.role).toBe('super_admin');
    expect(me.body.user.twoFactorEnabled).toBe(true);
  });

  it('also requires enrolment for platform_support', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'support@example.com',
      role: 'platform_support',
      password: 'support-pass-42',
    });
    const login = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'support@example.com', password: 'support-pass-42' });
    expect(login.status).toBe(200);
    expect(login.body.enrolmentRequired).toBe(true);
    expect(login.body.accessToken).toBeUndefined();
  });
});

describe('Admin login with enrolled 2FA (S1-56)', () => {
  it('refuses without a code and with a wrong code, accepts the correct code', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'admin@example.com',
      role: 'super_admin',
      password: 'admin-pass-42x',
    });
    const { secret } = await enrolAdmin(app, 'admin@example.com', 'admin-pass-42x');

    const noCode = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'admin@example.com', password: 'admin-pass-42x' });
    expect(noCode.status).toBe(403);
    expect(noCode.body.error.code).toBe('TWO_FACTOR_REQUIRED');
    expect(noCode.body.accessToken).toBeUndefined();

    const wrong = await request(app)
      .post('/api/admin/auth/login')
      .send({
        email: 'admin@example.com',
        password: 'admin-pass-42x',
        totpCode: wrongCode(secret),
      });
    expect(wrong.status).toBe(401);
    expect(wrong.body.error.code).toBe('INVALID_TOTP');
    expect(wrong.body.accessToken).toBeUndefined();

    const ok = await request(app)
      .post('/api/admin/auth/login')
      .send({
        email: 'admin@example.com',
        password: 'admin-pass-42x',
        totpCode: totp.totpCode(secret),
      });
    expect(ok.status).toBe(200);
    expect(ok.body.accessToken).toBeTruthy();
    expect(ok.body.refreshToken).toBeTruthy();
    expect(ok.body.twoFactorVerified).toBe(true);

    const me = await request(app)
      .get('/api/admin/me')
      .set('Authorization', `Bearer ${ok.body.accessToken}`);
    expect(me.status).toBe(200);

    // Refreshing an admin session keeps the 2FA-verified claim.
    const refreshed = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: ok.body.refreshToken });
    expect(refreshed.status).toBe(200);
    const meAfterRefresh = await request(app)
      .get('/api/admin/me')
      .set('Authorization', `Bearer ${refreshed.body.accessToken}`);
    expect(meAfterRefresh.status).toBe(200);
  });

  it('accepts a recovery code exactly once', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      email: 'admin@example.com',
      role: 'super_admin',
      password: 'admin-pass-42x',
    });
    const { recoveryCodes } = await enrolAdmin(app, 'admin@example.com', 'admin-pass-42x');

    const first = await request(app).post('/api/admin/auth/login').send({
      email: 'admin@example.com',
      password: 'admin-pass-42x',
      recoveryCode: recoveryCodes[0],
    });
    expect(first.status).toBe(200);
    expect(first.body.accessToken).toBeTruthy();

    const reuse = await request(app).post('/api/admin/auth/login').send({
      email: 'admin@example.com',
      password: 'admin-pass-42x',
      recoveryCode: recoveryCodes[0],
    });
    expect(reuse.status).toBe(401);
    expect(reuse.body.accessToken).toBeUndefined();

    const second = await request(app).post('/api/admin/auth/login').send({
      email: 'admin@example.com',
      password: 'admin-pass-42x',
      recoveryCode: recoveryCodes[1],
    });
    expect(second.status).toBe(200);
  });
});

describe('Super-admin bootstrap (S1-55)', () => {
  const quiet = { log: () => {}, warn: () => {}, error: () => {} };

  it('creates the first super admin from env, with 2FA not yet enrolled', async () => {
    const repo = fakeRepository();
    const user = await createSuperAdmin({
      userRepository: repo,
      env: { SUPER_ADMIN_EMAIL: 'Root@Example.com', SUPER_ADMIN_PASSWORD: 'bootstrap-pass-42' },
      hashPassword,
      logger: quiet,
    });
    expect(user.email).toBe('root@example.com');
    expect(user.role).toBe('super_admin');
    expect(user.emailVerified).toBe(true);
    expect(user.totpEnabled).toBe(false);
    expect(repo.users.get('root@example.com').passwordHash).toBe('hash:bootstrap-pass-42');
  });

  it('refuses when a super admin already exists', async () => {
    const repo = fakeRepository();
    const env = {
      SUPER_ADMIN_EMAIL: 'root@example.com',
      SUPER_ADMIN_PASSWORD: 'bootstrap-pass-42',
    };
    await createSuperAdmin({ userRepository: repo, env, hashPassword, logger: quiet });
    await expect(
      createSuperAdmin({
        userRepository: repo,
        env: { SUPER_ADMIN_EMAIL: 'other@example.com', SUPER_ADMIN_PASSWORD: 'bootstrap-pass-99' },
        hashPassword,
        logger: quiet,
      }),
    ).rejects.toMatchObject({ status: 409, code: 'SUPER_ADMIN_EXISTS' });
    expect(repo.users.size).toBe(1);
  });

  it('refuses missing credentials and weak passwords (no defaults)', async () => {
    const repo = fakeRepository();
    await expect(
      createSuperAdmin({ userRepository: repo, env: {}, hashPassword, logger: quiet }),
    ).rejects.toMatchObject({ code: 'BOOTSTRAP_NOT_CONFIGURED' });
    await expect(
      createSuperAdmin({
        userRepository: repo,
        env: { SUPER_ADMIN_EMAIL: 'root@example.com', SUPER_ADMIN_PASSWORD: 'short' },
        hashPassword,
        logger: quiet,
      }),
    ).rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
    await expect(
      createSuperAdmin({
        userRepository: repo,
        env: { SUPER_ADMIN_EMAIL: 'root@example.com', SUPER_ADMIN_PASSWORD: 'password123' },
        hashPassword,
        logger: quiet,
      }),
    ).rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
    expect(repo.users.size).toBe(0);
  });
});
