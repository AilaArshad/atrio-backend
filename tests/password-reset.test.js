const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService, hashToken } = require('../src/services/auth.service');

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
      return [...users.values()].find((u) => u._id === id) || null;
    },
    async findByPasswordResetTokenHash(hash) {
      return [...users.values()].find((u) => u.passwordResetTokenHash === hash) || null;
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
    async sendPasswordResetEmail(msg) {
      sent.push(msg);
      return { sent: true };
    },
  };
  const logger = { error: () => {}, warn: () => {} };
  const authService = createAuthService({ userRepository: repo, mailService: mail, logger });
  return { app: createApp({ authService, userRepository: repo }), repo, sent };
}

const valid = {
  name: 'Test Merchant',
  email: 'merchant@example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};
const newPassword = 'new-correct-horse-99';

async function registerAndRequestReset(app) {
  await request(app).post('/api/auth/register').send(valid);
  return request(app).post('/api/auth/forgot-password').send({ email: valid.email });
}

// bcrypt (cost 12) hashing makes these slower than the 5s default timeout.
describe('Password reset (RA-06, S1-31/S1-32)', { timeout: 30000 }, () => {
  it('forgot-password is generic for an unknown email and sends nothing', async () => {
    const { app, sent } = testApp();
    const unknown = await request(app)
      .post('/api/auth/forgot-password')
      .send({ email: 'nobody@example.com' });
    expect(unknown.status).toBe(200);
    expect(sent).toHaveLength(0);

    await request(app).post('/api/auth/register').send(valid);
    const known = await request(app).post('/api/auth/forgot-password').send({ email: valid.email });
    expect(known.status).toBe(200);
    expect(known.body.message).toBe(unknown.body.message);
  });

  it('forgot-password creates a hashed, expiring token and emails it for a known account', async () => {
    const { app, repo, sent } = testApp();
    const before = Date.now();
    const res = await registerAndRequestReset(app);
    expect(res.status).toBe(200);
    expect(sent).toHaveLength(1);
    expect(sent[0].to).toBe(valid.email);
    const stored = repo.users.get(valid.email);
    // Only the SHA-256 hash is stored, never the raw token.
    expect(stored.passwordResetTokenHash).toBe(hashToken(sent[0].token));
    expect(stored.passwordResetTokenHash).not.toBe(sent[0].token);
    const ttl = new Date(stored.passwordResetExpiresAt).getTime() - before;
    expect(ttl).toBeGreaterThan(59 * 60 * 1000);
    expect(ttl).toBeLessThanOrEqual(60 * 60 * 1000 + 5000);
  });

  it('Google-only accounts are excluded silently (no token, no email)', async () => {
    const { app, repo, sent } = testApp();
    repo.users.set('google@example.com', {
      _id: 'google-1',
      name: 'Google Merchant',
      email: 'google@example.com',
      passwordHash: null,
      role: 'merchant',
      emailVerified: true,
      tokenVersion: 0,
      termsAcceptedAt: new Date(),
      termsVersion: '1.0',
    });
    const res = await request(app)
      .post('/api/auth/forgot-password')
      .send({ email: 'google@example.com' });
    expect(res.status).toBe(200);
    expect(sent).toHaveLength(0);
    expect(repo.users.get('google@example.com').passwordResetTokenHash).toBeUndefined();
    // And a Google-only account cannot password-login.
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'google@example.com', password: 'whatever-12345' });
    expect(login.status).toBe(401);
  });

  it('forgot-password stays generic 200 when mail sending fails', async () => {
    const failingMail = {
      async sendPasswordResetEmail() {
        throw new Error('provider paused');
      },
    };
    const { app, repo } = testApp(failingMail);
    const res = await registerAndRequestReset(app);
    expect(res.status).toBe(200);
    expect(repo.users.get(valid.email).passwordResetTokenHash).toBeTruthy();
  });

  it('reset sets the new password: old refused, new works, token cleared', async () => {
    const { app, repo, sent } = testApp();
    await registerAndRequestReset(app);
    const res = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: sent[0].token, newPassword, confirmPassword: newPassword });
    expect(res.status).toBe(200);
    const stored = repo.users.get(valid.email);
    expect(stored.passwordResetTokenHash).toBeNull();
    expect(stored.passwordResetExpiresAt).toBeNull();
    expect(stored.tokenVersion).toBe(1);

    const oldLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: valid.email, password: valid.password });
    expect(oldLogin.status).toBe(401);
    const newLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: valid.email, password: newPassword });
    expect(newLogin.status).toBe(200);
    expect(newLogin.body.accessToken).toBeTruthy();
  });

  it('reused token is refused', async () => {
    const { app, sent } = testApp();
    await registerAndRequestReset(app);
    const body = { token: sent[0].token, newPassword, confirmPassword: newPassword };
    await request(app).post('/api/auth/reset-password').send(body);
    const res = await request(app).post('/api/auth/reset-password').send(body);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_RESET_TOKEN');
  });

  it('expired and unknown tokens get the same generic refusal', async () => {
    const { app, repo, sent } = testApp();
    await registerAndRequestReset(app);
    repo.users.get(valid.email).passwordResetExpiresAt = new Date(Date.now() - 1000);
    const expired = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: sent[0].token, newPassword, confirmPassword: newPassword });
    const unknown = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: 'not-a-real-token', newPassword, confirmPassword: newPassword });
    expect(expired.status).toBe(400);
    expect(unknown.status).toBe(400);
    expect(expired.body.error.code).toBe('INVALID_RESET_TOKEN');
    expect(unknown.body.error.message).toBe(expired.body.error.message);
    // Password unchanged.
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: valid.email, password: valid.password });
    expect(login.status).toBe(200);
  });

  it('weak, mismatched and common new passwords are refused without consuming the token', async () => {
    const { app, sent } = testApp();
    await registerAndRequestReset(app);
    for (const body of [
      { token: sent[0].token, newPassword: 'short', confirmPassword: 'short' },
      { token: sent[0].token, newPassword, confirmPassword: 'different-99x' },
      { token: sent[0].token, newPassword: 'password123', confirmPassword: 'password123' },
    ]) {
      const res = await request(app).post('/api/auth/reset-password').send(body);
      expect(res.status).toBe(400);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    }
    // Token still usable after the rejected attempts.
    const res = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: sent[0].token, newPassword, confirmPassword: newPassword });
    expect(res.status).toBe(200);
  });

  it('tokens issued before the reset are rejected afterwards; new login works', async () => {
    const { app, sent } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: valid.email, password: valid.password });
    const preResetToken = login.body.accessToken;
    const meBefore = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${preResetToken}`);
    expect(meBefore.status).toBe(200);
    expect(meBefore.body.user.email).toBe(valid.email);

    await request(app).post('/api/auth/forgot-password').send({ email: valid.email });
    await request(app)
      .post('/api/auth/reset-password')
      .send({ token: sent[0].token, newPassword, confirmPassword: newPassword });

    const meAfter = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${preResetToken}`);
    expect(meAfter.status).toBe(401);

    const relogin = await request(app)
      .post('/api/auth/login')
      .send({ email: valid.email, password: newPassword });
    expect(relogin.status).toBe(200);
    const meNew = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${relogin.body.accessToken}`);
    expect(meNew.status).toBe(200);
  });
});
