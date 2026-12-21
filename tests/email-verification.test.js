const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');

process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || 'test-access-secret';
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'test-refresh-secret';

function fakeRepository() {
  const users = new Map();
  return {
    users,
    async findByEmail(email) {
      return users.get(email) || null;
    },
    async findByVerificationTokenHash(hash) {
      return [...users.values()].find((u) => u.emailVerificationTokenHash === hash) || null;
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

function testApp(mailService) {
  const repo = fakeRepository();
  const sent = [];
  const mail = mailService || {
    async sendVerificationEmail(msg) {
      sent.push(msg);
      return { sent: true };
    },
  };
  const logger = { error: () => {}, warn: () => {} };
  const authService = createAuthService({ userRepository: repo, mailService: mail, logger });
  return { app: createApp({ authService }), repo, sent };
}

const valid = {
  name: 'Test Merchant',
  email: 'merchant@example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};

describe('Email verification (RA-01, S1-13)', () => {
  it('valid token verifies the email; only the hash is stored', async () => {
    const { app, repo, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    expect(sent).toHaveLength(1);
    const stored = repo.users.get(valid.email);
    expect(stored.emailVerificationTokenHash).toBeTruthy();
    expect(stored.emailVerificationTokenHash).not.toBe(sent[0].token);
    const res = await request(app).get(`/api/auth/verify-email?token=${sent[0].token}`);
    expect(res.status).toBe(200);
    expect(res.body.emailVerified).toBe(true);
    expect(repo.users.get(valid.email).emailVerified).toBe(true);
  });

  it('reused token is refused', async () => {
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    await request(app).get(`/api/auth/verify-email?token=${sent[0].token}`);
    const res = await request(app).get(`/api/auth/verify-email?token=${sent[0].token}`);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_VERIFICATION_TOKEN');
  });

  it('expired token is refused', async () => {
    const { app, repo, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    repo.users.get(valid.email).emailVerificationExpiresAt = new Date(Date.now() - 1000);
    const res = await request(app).get(`/api/auth/verify-email?token=${sent[0].token}`);
    expect(res.status).toBe(400);
    expect(repo.users.get(valid.email).emailVerified).toBe(false);
  });

  it('resend invalidates the previous token', async () => {
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const oldToken = sent[0].token;
    const res = await request(app)
      .post('/api/auth/resend-verification')
      .send({ email: valid.email });
    expect(res.status).toBe(200);
    expect(sent).toHaveLength(2);
    expect(sent[1].token).not.toBe(oldToken);
    const oldRes = await request(app).get(`/api/auth/verify-email?token=${oldToken}`);
    expect(oldRes.status).toBe(400);
    const newRes = await request(app).get(`/api/auth/verify-email?token=${sent[1].token}`);
    expect(newRes.status).toBe(200);
  });

  it('resend gives the same generic response for unknown email', async () => {
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const known = await request(app)
      .post('/api/auth/resend-verification')
      .send({ email: valid.email });
    const unknown = await request(app)
      .post('/api/auth/resend-verification')
      .send({ email: 'nobody@example.com' });
    expect(known.status).toBe(200);
    expect(unknown.status).toBe(200);
    expect(unknown.body.message).toBe(known.body.message);
    expect(sent).toHaveLength(2); // register + known resend only
  });

  it('registration still succeeds when mail sending fails', async () => {
    const failingMail = {
      async sendVerificationEmail() {
        throw new Error('provider paused');
      },
    };
    const { app, repo } = testApp(failingMail);
    const res = await request(app).post('/api/auth/register').send(valid);
    expect(res.status).toBe(201);
    expect(repo.users.get(valid.email)).toBeTruthy();
  });

  it('browser click redirects to login?verified=1, bad token ?verified=0, API keeps JSON', async () => {
    process.env.FRONTEND_URL = 'https://app.example.com';
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const browser = await request(app)
      .get(`/api/auth/verify-email?token=${sent[0].token}`)
      .set('Accept', 'text/html');
    expect(browser.status).toBe(302);
    expect(browser.headers.location).toBe('https://app.example.com/login?verified=1');
    const bad = await request(app)
      .get('/api/auth/verify-email?token=nope')
      .set('Accept', 'text/html');
    expect(bad.status).toBe(302);
    expect(bad.headers.location).toBe('https://app.example.com/login?verified=0');
    const api = await request(app)
      .get('/api/auth/verify-email?token=nope')
      .set('Accept', 'application/json');
    expect(api.status).toBe(400);
    expect(api.body.error.code).toBe('INVALID_VERIFICATION_TOKEN');
  });
});
