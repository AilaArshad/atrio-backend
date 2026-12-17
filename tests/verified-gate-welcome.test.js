const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createMailService } = require('../src/services/mail.service');
const { issueAccessToken } = require('../src/services/token.service');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';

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
    async findByVerificationTokenHash(hash) {
      return [...users.values()].find((u) => u.emailVerificationTokenHash === hash) || null;
    },
    async update(id, data) {
      const user = [...users.values()].find((u) => String(u._id) === String(id));
      if (user) Object.assign(user, data);
      return user || null;
    },
    async create(data) {
      const user = { _id: `user-${users.size + 1}`, tokenVersion: 0, ...data };
      users.set(data.email, user);
      const rest = { ...user };
      delete rest.passwordHash;
      return rest;
    },
    seed(data) {
      const user = {
        _id: `seed-${users.size + 1}`,
        role: 'merchant',
        emailVerified: false,
        tokenVersion: 0,
        ...data,
      };
      users.set(user.email, user);
      return user;
    },
  };
}

function testApp(mailService) {
  const repo = fakeRepository();
  const sent = { verification: [], welcome: [] };
  const mail = mailService || {
    async sendVerificationEmail(msg) {
      sent.verification.push(msg);
      return { sent: true };
    },
    async sendWelcomeEmail(msg) {
      sent.welcome.push(msg);
      return { sent: true };
    },
  };
  const logs = { error: [], warn: [] };
  const logger = {
    error: (...args) => logs.error.push(args.join(' ')),
    warn: (...args) => logs.warn.push(args.join(' ')),
  };
  const authService = createAuthService({ userRepository: repo, mailService: mail, logger });
  return { app: createApp({ authService, userRepository: repo }), repo, sent, logs };
}

const valid = {
  name: 'Test Merchant',
  email: 'merchant@example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};

function readiness(app, token) {
  const req = request(app).get('/api/merchant/publish-readiness');
  return token ? req.set('Authorization', `Bearer ${token}`) : req;
}

describe('Verified-email gate (D-09, S1-14..S1-17)', () => {
  it('unverified merchant is refused 403 EMAIL_NOT_VERIFIED with a clear message', async () => {
    const { app, repo } = testApp();
    const user = repo.seed({ name: 'Unverified', email: 'unverified@example.com' });
    const res = await readiness(app, issueAccessToken(user));
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('EMAIL_NOT_VERIFIED');
    expect(res.body.error.message).toMatch(/verify your email address/i);
    expect(res.body.error.message).toMatch(/publishing or using AI/i);
  });

  it('verified merchant passes the gate', async () => {
    const { app, repo } = testApp();
    const user = repo.seed({
      name: 'Verified',
      email: 'verified@example.com',
      emailVerified: true,
    });
    const res = await readiness(app, issueAccessToken(user));
    expect(res.status).toBe(200);
    expect(res.body.publishReady).toBe(true);
    expect(res.body.emailVerified).toBe(true);
    expect(res.body.role).toBe('merchant');
  });

  it('super_admin and platform_support are unaffected, even unverified', async () => {
    const { app, repo } = testApp();
    for (const role of ['super_admin', 'platform_support']) {
      const user = repo.seed({ name: role, email: `${role}@example.com`, role });
      const res = await readiness(app, issueAccessToken(user));
      expect(res.status).toBe(200);
      expect(res.body.publishReady).toBe(true);
      expect(res.body.role).toBe(role);
    }
  });

  it('unauthenticated caller gets 401, not the gate error', async () => {
    const { app } = testApp();
    const res = await readiness(app, null);
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('UNAUTHORIZED');
  });

  it('gate reads the live record: same token passes after verifying', async () => {
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: valid.email, password: valid.password });
    expect(login.status).toBe(200);
    const before = await readiness(app, login.body.accessToken);
    expect(before.status).toBe(403);
    expect(before.body.error.code).toBe('EMAIL_NOT_VERIFIED');
    const verify = await request(app).get(
      `/api/auth/verify-email?token=${sent.verification[0].token}`,
    );
    expect(verify.status).toBe(200);
    const after = await readiness(app, login.body.accessToken);
    expect(after.status).toBe(200);
    expect(after.body.publishReady).toBe(true);
  });
});

describe('Welcome email (S1-14..S1-17)', () => {
  it('is sent after verification succeeds, not at registration', async () => {
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    expect(sent.verification).toHaveLength(1);
    expect(sent.welcome).toHaveLength(0);
    const res = await request(app).get(
      `/api/auth/verify-email?token=${sent.verification[0].token}`,
    );
    expect(res.status).toBe(200);
    expect(sent.welcome).toHaveLength(1);
    expect(sent.welcome[0]).toEqual({ to: valid.email, name: valid.name });
  });

  it('retries once when the first welcome attempt throws, then succeeds', async () => {
    let welcomeAttempts = 0;
    const verification = [];
    const mail = {
      async sendVerificationEmail(msg) {
        verification.push(msg);
        return { sent: true };
      },
      async sendWelcomeEmail() {
        welcomeAttempts += 1;
        if (welcomeAttempts === 1) throw new Error('provider paused');
        return { sent: true };
      },
    };
    const { app, logs } = testApp(mail);
    await request(app).post('/api/auth/register').send(valid);
    const res = await request(app).get(`/api/auth/verify-email?token=${verification[0].token}`);
    expect(res.status).toBe(200);
    expect(res.body.emailVerified).toBe(true);
    expect(welcomeAttempts).toBe(2);
    expect(logs.error.join(' ')).toMatch(/Welcome email attempt 1 failed/);
  });

  it('retries once when the first welcome attempt reports failure', async () => {
    let welcomeAttempts = 0;
    const verification = [];
    const mail = {
      async sendVerificationEmail(msg) {
        verification.push(msg);
        return { sent: true };
      },
      async sendWelcomeEmail() {
        welcomeAttempts += 1;
        return welcomeAttempts === 1 ? { failed: true } : { sent: true };
      },
    };
    const { app } = testApp(mail);
    await request(app).post('/api/auth/register').send(valid);
    const res = await request(app).get(`/api/auth/verify-email?token=${verification[0].token}`);
    expect(res.status).toBe(200);
    expect(welcomeAttempts).toBe(2);
  });

  it('verification still succeeds when both welcome attempts fail', async () => {
    let welcomeAttempts = 0;
    const verification = [];
    const mail = {
      async sendVerificationEmail(msg) {
        verification.push(msg);
        return { sent: true };
      },
      async sendWelcomeEmail() {
        welcomeAttempts += 1;
        throw new Error('provider paused');
      },
    };
    const { app, repo, logs } = testApp(mail);
    await request(app).post('/api/auth/register').send(valid);
    const res = await request(app).get(`/api/auth/verify-email?token=${verification[0].token}`);
    expect(res.status).toBe(200);
    expect(res.body.emailVerified).toBe(true);
    expect(repo.users.get(valid.email).emailVerified).toBe(true);
    expect(welcomeAttempts).toBe(2);
    expect(logs.error.join(' ')).toMatch(/giving up after retry/);
  });

  it('does not retry a skipped (unconfigured) welcome send', async () => {
    let welcomeAttempts = 0;
    const verification = [];
    const mail = {
      async sendVerificationEmail(msg) {
        verification.push(msg);
        return { sent: true };
      },
      async sendWelcomeEmail() {
        welcomeAttempts += 1;
        return { skipped: true };
      },
    };
    const { app } = testApp(mail);
    await request(app).post('/api/auth/register').send(valid);
    const res = await request(app).get(`/api/auth/verify-email?token=${verification[0].token}`);
    expect(res.status).toBe(200);
    expect(welcomeAttempts).toBe(1);
  });

  it('template: subject, publish/AI copy, frontend link, escaped name', async () => {
    const calls = [];
    const mail = createMailService({
      env: {
        BREVO_API_KEY: 'test-key',
        BREVO_SENDER_EMAIL: 'sender@example.com',
        FRONTEND_URL: 'https://app.example.com/',
      },
      logger: { error: () => {}, warn: () => {} },
      fetchImpl: async (url, options) => {
        calls.push({ url, body: JSON.parse(options.body) });
        return { ok: true, status: 201 };
      },
    });
    const result = await mail.sendWelcomeEmail({
      to: 'merchant@example.com',
      name: '<b>Merchant</b>',
    });
    expect(result).toEqual({ sent: true });
    expect(calls).toHaveLength(1);
    expect(calls[0].body.subject).toMatch(/Welcome to Atrio/);
    expect(calls[0].body.to).toEqual([{ email: 'merchant@example.com', name: '<b>Merchant</b>' }]);
    expect(calls[0].body.textContent).toMatch(/publish your store and use AI features/);
    expect(calls[0].body.textContent).toContain('https://app.example.com/');
    expect(calls[0].body.htmlContent).toContain('&lt;b&gt;Merchant&lt;/b&gt;');
    expect(calls[0].body.htmlContent).not.toContain('<b>Merchant</b>');
  });

  it('template: provider failure and unconfigured mail never throw', async () => {
    const failing = createMailService({
      env: { BREVO_API_KEY: 'test-key', BREVO_SENDER_EMAIL: 'sender@example.com' },
      logger: { error: () => {}, warn: () => {} },
      fetchImpl: async () => ({ ok: false, status: 503 }),
    });
    await expect(
      failing.sendWelcomeEmail({ to: 'merchant@example.com', name: 'Merchant' }),
    ).resolves.toEqual({ failed: true });

    const unconfigured = createMailService({
      env: {},
      logger: { error: () => {}, warn: () => {} },
      fetchImpl: async () => {
        throw new Error('must not be called');
      },
    });
    await expect(
      unconfigured.sendWelcomeEmail({ to: 'merchant@example.com', name: 'Merchant' }),
    ).resolves.toEqual({ skipped: true });
  });
});
