const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createInMemorySessionRepository } = require('../src/repositories/session.repository');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';

function fakeUserRepository() {
  const users = new Map();
  return {
    users,
    async findByEmail(email) {
      return users.get(email) || null;
    },
    async findById(id) {
      return [...users.values()].find((u) => String(u._id) === String(id)) || null;
    },
    async create(data) {
      const user = { _id: `user-${users.size + 1}`, ...data };
      users.set(data.email, user);
      const rest = { ...user };
      delete rest.passwordHash;
      return rest;
    },
    async update(id, data) {
      const user = [...users.values()].find((u) => String(u._id) === String(id));
      if (!user) return null;
      Object.assign(user, data);
      return user;
    },
  };
}

function testApp() {
  const userRepository = fakeUserRepository();
  const sessionRepository = createInMemorySessionRepository();
  // Low bcrypt cost keeps the suite fast; hashing itself is covered by
  // tests/auth.test.js with the production cost.
  const authService = createAuthService({
    userRepository,
    sessionRepository,
    hashPassword: (pw) => bcrypt.hash(pw, 4),
  });
  return { app: createApp({ authService }), userRepository, sessionRepository };
}

const valid = {
  name: 'Test Merchant',
  email: 'merchant@example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};

async function registerAndLogin(app) {
  await request(app).post('/api/auth/register').send(valid);
  const res = await request(app)
    .post('/api/auth/login')
    .set('User-Agent', 'vitest-agent')
    .send({ email: valid.email, password: valid.password });
  expect(res.status).toBe(200);
  return res.body;
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

describe('Sessions, rotating refresh and logout (RA-07, S1-34/S1-37)', () => {
  it('login creates a server-side session storing only the refresh token hash', async () => {
    const { app, sessionRepository } = testApp();
    const body = await registerAndLogin(app);
    expect(body.accessToken).toBeTruthy();
    expect(body.refreshToken).toBeTruthy();
    expect(body.tokenType).toBe('Bearer');
    expect(body.user.email).toBe(valid.email);

    const sessions = [...sessionRepository.sessions.values()];
    expect(sessions).toHaveLength(1);
    const [session] = sessions;
    expect(session.familyId).toBeTruthy();
    expect(session.refreshTokenHash).toBe(sha256(body.refreshToken));
    expect(session.refreshTokenHash).not.toBe(body.refreshToken);
    expect(session.revoked).toBe(false);
    expect(new Date(session.expiresAt).getTime()).toBeGreaterThan(Date.now());
    expect(session.userAgent).toBe('vitest-agent');
    expect(session.lastUsedAt).toBeTruthy();
  });

  it('refresh rotates: new tokens in same family, old token invalidated', async () => {
    const { app, sessionRepository } = testApp();
    const login = await registerAndLogin(app);

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: login.refreshToken });
    expect(res.status).toBe(200);
    expect(res.body.refreshToken).toBeTruthy();
    expect(res.body.refreshToken).not.toBe(login.refreshToken);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.user.email).toBe(valid.email);

    const sessions = [...sessionRepository.sessions.values()];
    expect(sessions).toHaveLength(2);
    expect(sessions[0].familyId).toBe(sessions[1].familyId);
    expect(sessions[0].revoked).toBe(true);
    expect(sessions[0].revokedReason).toBe('rotated');
    expect(sessions[0].replacedBySessionId).toBe(sessions[1]._id);
    expect(sessions[1].revoked).toBe(false);
    expect(sessions[1].refreshTokenHash).toBe(sha256(res.body.refreshToken));
  });

  it('reuse of a rotated token is refused and revokes the whole family', async () => {
    const { app, sessionRepository } = testApp();
    const login = await registerAndLogin(app);
    const rotated = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: login.refreshToken });
    expect(rotated.status).toBe(200);

    const reuse = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: login.refreshToken });
    expect(reuse.status).toBe(401);
    expect(reuse.body.error.code).toBe('INVALID_REFRESH_TOKEN');

    // Theft signal: even the current, never-reused token is now refused.
    const after = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: rotated.body.refreshToken });
    expect(after.status).toBe(401);
    const sessions = [...sessionRepository.sessions.values()];
    expect(sessions.every((s) => s.revoked)).toBe(true);
    expect(sessions.some((s) => s.revokedReason === 'reuse_detected')).toBe(true);
  });

  it('logout revokes the session family; refresh afterwards is refused', async () => {
    const { app, sessionRepository } = testApp();
    const login = await registerAndLogin(app);

    const res = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .send({});
    expect(res.status).toBe(200);
    expect(res.body.message).toBeTruthy();

    const refresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: login.refreshToken });
    expect(refresh.status).toBe(401);
    const [session] = [...sessionRepository.sessions.values()];
    expect(session.revoked).toBe(true);
    expect(session.revokedReason).toBe('logout');
  });

  it('logout requires a valid access token', async () => {
    const { app } = testApp();
    await registerAndLogin(app);
    const missing = await request(app).post('/api/auth/logout').send({});
    expect(missing.status).toBe(401);
    const garbage = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', 'Bearer not-a-token')
      .send({});
    expect(garbage.status).toBe(401);
  });

  it('expired refresh token is refused', async () => {
    const { app, sessionRepository } = testApp();
    const login = await registerAndLogin(app);
    const [session] = [...sessionRepository.sessions.values()];
    session.expiresAt = new Date(Date.now() - 1000);

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: login.refreshToken });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('INVALID_REFRESH_TOKEN');
  });

  it('unknown or missing refresh token is refused generically', async () => {
    const { app } = testApp();
    await registerAndLogin(app);
    for (const body of [{ refreshToken: 'never-issued-token' }, {}]) {
      const res = await request(app).post('/api/auth/refresh').send(body);
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('INVALID_REFRESH_TOKEN');
    }
  });
});
