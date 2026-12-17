const request = require('supertest');
const bcrypt = require('bcryptjs');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';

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

function testApp() {
  const repo = fakeRepository();
  const authService = createAuthService({ userRepository: repo });
  return { app: createApp({ authService }), repo };
}

const valid = {
  name: 'Test Merchant',
  email: 'Merchant@Example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};

describe('POST /api/auth/register (RA-01)', () => {
  it('registers, hashes password, records terms, email unverified', async () => {
    const { app, repo } = testApp();
    const res = await request(app).post('/api/auth/register').send(valid);
    expect(res.status).toBe(201);
    expect(res.body.user.email).toBe('merchant@example.com');
    expect(res.body.user.emailVerified).toBe(false);
    expect(res.body.user.termsVersion).toBe('1.0');
    expect(res.body.user.termsAcceptedAt).toBeTruthy();
    expect(res.body.user.passwordHash).toBeUndefined();
    const stored = repo.users.get('merchant@example.com');
    expect(stored.passwordHash).not.toBe(valid.password);
    expect(await bcrypt.compare(valid.password, stored.passwordHash)).toBe(true);
  });

  it('rejects short, mismatched, common passwords and missing terms', async () => {
    const { app } = testApp();
    for (const body of [
      { ...valid, password: 'short', confirmPassword: 'short' },
      { ...valid, confirmPassword: 'different-42x' },
      { ...valid, password: 'password123', confirmPassword: 'password123' },
      { ...valid, termsAccepted: false },
      { ...valid, email: 'not-an-email' },
    ]) {
      const res = await request(app).post('/api/auth/register').send(body);
      expect(res.status).toBe(400);
    }
  });

  it('refuses duplicate email', async () => {
    const { app } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const res = await request(app).post('/api/auth/register').send(valid);
    expect(res.status).toBe(409);
  });
});

describe('POST /api/auth/login (RA-04)', () => {
  it('logs in and returns access + refresh tokens', async () => {
    const { app } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: valid.password });
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.refreshToken).toBeTruthy();
    expect(res.body.user.email).toBe('merchant@example.com');
  });

  it('generic error for wrong password and unknown email', async () => {
    const { app } = testApp();
    await request(app).post('/api/auth/register').send(valid);
    const wrong = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: 'wrong-password' });
    const unknown = await request(app)
      .post('/api/auth/login')
      .send({ email: 'nobody@example.com', password: valid.password });
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body.error.message).toBe(unknown.body.error.message);
  });
});
