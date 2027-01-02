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
  const authService = createAuthService({
    userRepository,
    sessionRepository,
    hashPassword: (pw) => bcrypt.hash(pw, 4),
  });
  return { app: createApp({ authService }), userRepository, sessionRepository };
}

const merchant = {
  name: 'Test Merchant',
  email: 'merchant@example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};
const other = { ...merchant, name: 'Other Merchant', email: 'other@example.com' };

async function register(app, user) {
  const res = await request(app).post('/api/auth/register').send(user);
  expect(res.status).toBe(201);
}

async function login(app, user, userAgent) {
  const res = await request(app)
    .post('/api/auth/login')
    .set('User-Agent', userAgent)
    .send({ email: user.email, password: user.password });
  expect(res.status).toBe(200);
  return res.body;
}

function listSessions(app, accessToken) {
  return request(app).get('/api/auth/sessions').set('Authorization', `Bearer ${accessToken}`);
}

describe('Sessions API (RA-07, S1-35/S1-36/S1-38)', () => {
  it('lists the caller active sessions with device metadata, no token hash', async () => {
    const { app } = testApp();
    await register(app, merchant);
    await login(app, merchant, 'phone-agent');
    const laptop = await login(app, merchant, 'laptop-agent');

    const res = await listSessions(app, laptop.accessToken);
    expect(res.status).toBe(200);
    expect(res.body.sessions).toHaveLength(2);
    const agents = res.body.sessions.map((s) => s.userAgent).sort();
    expect(agents).toEqual(['laptop-agent', 'phone-agent']);
    for (const session of res.body.sessions) {
      expect(session.id).toBeTruthy();
      expect(session.createdAt).toBeTruthy();
      expect(session.lastUsedAt).toBeTruthy();
      expect(session.expiresAt).toBeTruthy();
      expect(session).toHaveProperty('ip');
      expect(session).not.toHaveProperty('refreshTokenHash');
      expect(session).not.toHaveProperty('familyId');
    }
  });

  it('flags exactly the current session, also after refresh rotation', async () => {
    const { app } = testApp();
    await register(app, merchant);
    await login(app, merchant, 'phone-agent');
    const laptop = await login(app, merchant, 'laptop-agent');

    const res = await listSessions(app, laptop.accessToken);
    const current = res.body.sessions.filter((s) => s.current);
    expect(current).toHaveLength(1);
    expect(current[0].userAgent).toBe('laptop-agent');

    // Rotation replaces the session record in the same family; the list
    // still shows one entry per family and flags the rotated one current.
    const rotated = await request(app)
      .post('/api/auth/refresh')
      .set('User-Agent', 'laptop-agent')
      .send({ refreshToken: laptop.refreshToken });
    expect(rotated.status).toBe(200);
    const after = await listSessions(app, rotated.body.accessToken);
    expect(after.body.sessions).toHaveLength(2);
    const currentAfter = after.body.sessions.filter((s) => s.current);
    expect(currentAfter).toHaveLength(1);
    expect(currentAfter[0].id).not.toBe(current[0].id);
  });

  it('revoking another session refuses its refresh; current keeps working', async () => {
    const { app, sessionRepository } = testApp();
    await register(app, merchant);
    const phone = await login(app, merchant, 'phone-agent');
    const laptop = await login(app, merchant, 'laptop-agent');

    const list = await listSessions(app, laptop.accessToken);
    const phoneSession = list.body.sessions.find((s) => s.userAgent === 'phone-agent');
    const res = await request(app)
      .delete(`/api/auth/sessions/${phoneSession.id}`)
      .set('Authorization', `Bearer ${laptop.accessToken}`);
    expect(res.status).toBe(200);

    const phoneRefresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: phone.refreshToken });
    expect(phoneRefresh.status).toBe(401);
    expect(phoneRefresh.body.error.code).toBe('INVALID_REFRESH_TOKEN');

    const laptopRefresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: laptop.refreshToken });
    expect(laptopRefresh.status).toBe(200);

    const after = await listSessions(app, laptopRefresh.body.accessToken);
    expect(after.body.sessions).toHaveLength(1);
    expect(after.body.sessions[0].current).toBe(true);
    const revoked = [...sessionRepository.sessions.values()].filter(
      (s) => s.revokedReason === 'session_revoked',
    );
    expect(revoked).toHaveLength(1);
  });

  it('revoking the current session works like logout', async () => {
    const { app } = testApp();
    await register(app, merchant);
    const loginBody = await login(app, merchant, 'phone-agent');

    const list = await listSessions(app, loginBody.accessToken);
    const current = list.body.sessions.find((s) => s.current);
    const res = await request(app)
      .delete(`/api/auth/sessions/${current.id}`)
      .set('Authorization', `Bearer ${loginBody.accessToken}`);
    expect(res.status).toBe(200);

    const refresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: loginBody.refreshToken });
    expect(refresh.status).toBe(401);
    // The revoked family's access token is refused, as after logout.
    const after = await listSessions(app, loginBody.accessToken);
    expect(after.status).toBe(401);
  });

  it("cannot revoke another user's session; generic 404 and it keeps working", async () => {
    const { app } = testApp();
    await register(app, merchant);
    await register(app, other);
    const mine = await login(app, merchant, 'phone-agent');
    const theirs = await login(app, other, 'other-agent');

    const myList = await listSessions(app, mine.accessToken);
    expect(myList.body.sessions).toHaveLength(1);
    const mySessionId = myList.body.sessions[0].id;

    // Cross-account isolation: their list never shows my session, and
    // deleting my id is the same generic 404 as an unknown id.
    const theirList = await listSessions(app, theirs.accessToken);
    expect(theirList.body.sessions.map((s) => s.id)).not.toContain(mySessionId);

    const cross = await request(app)
      .delete(`/api/auth/sessions/${mySessionId}`)
      .set('Authorization', `Bearer ${theirs.accessToken}`);
    expect(cross.status).toBe(404);
    expect(cross.body.error.code).toBe('SESSION_NOT_FOUND');

    const unknown = await request(app)
      .delete('/api/auth/sessions/no-such-session')
      .set('Authorization', `Bearer ${theirs.accessToken}`);
    expect(unknown.status).toBe(404);
    expect(unknown.body.error.code).toBe('SESSION_NOT_FOUND');
    expect(unknown.body.error.message).toBe(cross.body.error.message);

    const refresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: mine.refreshToken });
    expect(refresh.status).toBe(200);
  });

  it('expired sessions are not listed', async () => {
    const { app, sessionRepository } = testApp();
    await register(app, merchant);
    const first = await login(app, merchant, 'phone-agent');
    const second = await login(app, merchant, 'laptop-agent');
    const [expired] = [...sessionRepository.sessions.values()];
    expired.expiresAt = new Date(Date.now() - 1000);
    expect(first.accessToken).toBeTruthy();

    const res = await listSessions(app, second.accessToken);
    expect(res.body.sessions).toHaveLength(1);
    expect(res.body.sessions[0].userAgent).toBe('laptop-agent');
  });

  it('unauthenticated list and revoke are refused', async () => {
    const { app } = testApp();
    await register(app, merchant);
    const loginBody = await login(app, merchant, 'phone-agent');
    const list = await listSessions(app, loginBody.accessToken);
    const id = list.body.sessions[0].id;

    expect((await request(app).get('/api/auth/sessions')).status).toBe(401);
    expect((await request(app).delete(`/api/auth/sessions/${id}`)).status).toBe(401);
    const garbageList = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', 'Bearer not-a-token');
    expect(garbageList.status).toBe(401);
    const garbageDelete = await request(app)
      .delete(`/api/auth/sessions/${id}`)
      .set('Authorization', 'Bearer not-a-token');
    expect(garbageDelete.status).toBe(401);

    // The session was not revoked by the refused calls.
    const refresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: loginBody.refreshToken });
    expect(refresh.status).toBe(200);
  });
});
