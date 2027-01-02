const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createInMemorySessionRepository } = require('../src/repositories/session.repository');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';

const PASSWORD = 'Long-Enough-Pass-91';

async function signedIn() {
  const users = [
    {
      _id: 'u1',
      name: 'Session Test',
      email: 's@example.com',
      passwordHash: `hash:${PASSWORD}`,
      role: 'merchant',
      emailVerified: true,
      tokenVersion: 0,
    },
  ];
  const userRepository = {
    findByEmail: async (e) => users.find((u) => u.email === e) || null,
    findById: async (id) => users.find((u) => u._id === String(id)) || null,
  };
  const sessionRepository = createInMemorySessionRepository();
  // Behave like a real database: the lookup takes long enough for two requests to overlap.
  const find = sessionRepository.findByRefreshTokenHash;
  sessionRepository.findByRefreshTokenHash = async (hash) => {
    await new Promise((resolve) => globalThis.setTimeout(resolve, 60));
    return find(hash);
  };
  const authService = createAuthService({
    userRepository,
    sessionRepository,
    comparePassword: async (p, h) => h === `hash:${p}`,
  });
  const app = createApp({ authService, userRepository, sessionRepository });
  const login = await request(app)
    .post('/api/auth/login')
    .send({ email: 's@example.com', password: PASSWORD });
  return { app, tokens: login.body };
}

const me = (app, token) => request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`);
const refresh = (app, refreshToken) =>
  request(app).post('/api/auth/refresh').send({ refreshToken });

describe('RA-07 session revocation', () => {
  it('refuses the access token once the merchant has logged out', async () => {
    const { app, tokens } = await signedIn();
    await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${tokens.accessToken}`)
      .send({});
    expect((await me(app, tokens.accessToken)).status).toBe(401);
  });

  it('keeps an earlier access token working after a normal rotation', async () => {
    const { app, tokens } = await signedIn();
    expect((await refresh(app, tokens.refreshToken)).status).toBe(200);
    expect((await me(app, tokens.accessToken)).status).toBe(200);
  });

  it('does not sign the merchant out when two refreshes arrive together', async () => {
    const { app, tokens } = await signedIn();
    const results = await Promise.all([
      refresh(app, tokens.refreshToken),
      refresh(app, tokens.refreshToken),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
    const winner = results.find((r) => r.status === 200);
    expect((await refresh(app, winner.body.refreshToken)).status).toBe(200);
  });
});
