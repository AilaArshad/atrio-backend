const bcrypt = require('bcryptjs');
const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createInMemorySessionRepository } = require('../src/repositories/session.repository');
const {
  assertOwnership,
  isOwner,
  ownerIdOf,
  requireOwnership,
} = require('../src/middleware/ownership');

process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || 'test-access-secret';
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'test-refresh-secret';

// S1-5 tenant isolation: account A must never read, list, revoke, or
// otherwise reach account B's data, and probing B's ids must look exactly
// like probing ids that do not exist (generic 404, never 403).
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
    mailService: {
      async sendVerificationEmail() {
        return { skipped: true };
      },
    },
  });
  return { app: createApp({ authService }), userRepository, sessionRepository };
}

const accountA = {
  name: 'Merchant A',
  email: 'a@example.com',
  password: 'correct-horse-42',
  confirmPassword: 'correct-horse-42',
  termsAccepted: true,
};
const accountB = { ...accountA, name: 'Merchant B', email: 'b@example.com' };

async function registerAndLogin(app, account, userAgent) {
  const registered = await request(app).post('/api/auth/register').send(account);
  expect(registered.status).toBe(201);
  const login = await request(app)
    .post('/api/auth/login')
    .set('User-Agent', userAgent)
    .send({ email: account.email, password: account.password });
  expect(login.status).toBe(200);
  return login.body;
}

function bearer(token) {
  return { Authorization: `Bearer ${token}` };
}

describe('Ownership helper (S1-5)', () => {
  it('resolves the owner id from every record shape repositories return', () => {
    expect(ownerIdOf({ _id: 'u1' })).toBe('u1');
    expect(ownerIdOf({ user: 'u1' })).toBe('u1');
    expect(ownerIdOf({ user: { _id: 'u1' } })).toBe('u1');
    expect(ownerIdOf({ owner: 'u1' })).toBe('u1');
    expect(ownerIdOf({ merchant: { id: 'u1' } })).toBe('u1');
    expect(ownerIdOf(null)).toBeNull();
    expect(ownerIdOf({})).toBeNull();
  });

  it('assertOwnership passes the owner and 404s everyone else, missing included', () => {
    const session = { _id: 's1', user: 'u1' };
    expect(assertOwnership('u1', session)).toBe(session);
    expect(isOwner('u1', session)).toBe(true);
    expect(isOwner('u2', session)).toBe(false);
    expect(isOwner(null, session)).toBe(false);

    for (const [caller, resource] of [
      ['u2', session],
      ['u1', null],
      [null, session],
    ]) {
      try {
        assertOwnership(caller, resource, { resourceName: 'Session', code: 'SESSION_NOT_FOUND' });
        throw new Error('should have thrown');
      } catch (err) {
        expect(err.status).toBe(404);
        expect(err.code).toBe('SESSION_NOT_FOUND');
        expect(err.message).toBe('Session not found');
      }
    }
  });

  it('requireOwnership middleware attaches own records and 404s foreign ones', async () => {
    const load = async () => ({ _id: 's1', user: 'u1' });
    const middleware = requireOwnership(load, { resourceName: 'Session' });

    const ownReq = { user: { _id: 'u1' } };
    const ownNext = vi.fn();
    await middleware(ownReq, {}, ownNext);
    expect(ownNext).toHaveBeenCalledWith();
    expect(ownReq.resource._id).toBe('s1');

    const foreignReq = { user: { _id: 'u2' } };
    const foreignNext = vi.fn();
    await middleware(foreignReq, {}, foreignNext);
    expect(foreignNext.mock.calls[0][0].status).toBe(404);
    expect(foreignReq.resource).toBeUndefined();

    const anonNext = vi.fn();
    await middleware({}, {}, anonNext);
    expect(anonNext.mock.calls[0][0].status).toBe(401);
  });
});

describe('Cross-tenant API isolation (S1-5)', () => {
  it("A's /me and session list contain only A, never B", async () => {
    const { app } = testApp();
    const a = await registerAndLogin(app, accountA, 'a-agent');
    const b = await registerAndLogin(app, accountB, 'b-agent');

    const meA = await request(app).get('/api/auth/me').set(bearer(a.accessToken));
    expect(meA.status).toBe(200);
    expect(meA.body.user.email).toBe('a@example.com');
    expect(JSON.stringify(meA.body)).not.toContain('b@example.com');

    const meB = await request(app).get('/api/auth/me').set(bearer(b.accessToken));
    expect(meB.body.user.email).toBe('b@example.com');
    expect(JSON.stringify(meB.body)).not.toContain('a@example.com');

    const sessionsA = await request(app).get('/api/auth/sessions').set(bearer(a.accessToken));
    expect(sessionsA.body.sessions).toHaveLength(1);
    expect(sessionsA.body.sessions[0].userAgent).toBe('a-agent');

    const sessionsB = await request(app).get('/api/auth/sessions').set(bearer(b.accessToken));
    expect(sessionsB.body.sessions).toHaveLength(1);
    expect(sessionsB.body.sessions[0].userAgent).toBe('b-agent');
    expect(sessionsB.body.sessions[0].id).not.toBe(sessionsA.body.sessions[0].id);
  });

  it("A cannot revoke B's session: generic 404, identical to an unknown id, B unaffected", async () => {
    const { app } = testApp();
    const a = await registerAndLogin(app, accountA, 'a-agent');
    const b = await registerAndLogin(app, accountB, 'b-agent');
    const sessionsB = await request(app).get('/api/auth/sessions').set(bearer(b.accessToken));
    const bSessionId = sessionsB.body.sessions[0].id;

    const cross = await request(app)
      .delete(`/api/auth/sessions/${bSessionId}`)
      .set(bearer(a.accessToken));
    expect(cross.status).toBe(404);
    expect(cross.body.error.code).toBe('SESSION_NOT_FOUND');

    const unknown = await request(app)
      .delete('/api/auth/sessions/no-such-session')
      .set(bearer(a.accessToken));
    expect(unknown.status).toBe(404);
    expect(unknown.body).toEqual(cross.body);

    // B's session was not revoked by A's attempt.
    const refreshB = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: b.refreshToken });
    expect(refreshB.status).toBe(200);
  });

  it("B cannot revoke A's session either (isolation is symmetric)", async () => {
    const { app } = testApp();
    const a = await registerAndLogin(app, accountA, 'a-agent');
    const b = await registerAndLogin(app, accountB, 'b-agent');
    const sessionsA = await request(app).get('/api/auth/sessions').set(bearer(a.accessToken));

    const cross = await request(app)
      .delete(`/api/auth/sessions/${sessionsA.body.sessions[0].id}`)
      .set(bearer(b.accessToken));
    expect(cross.status).toBe(404);

    const refreshA = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: a.refreshToken });
    expect(refreshA.status).toBe(200);
  });

  it("A logging out with B's refresh token in the body does not revoke B", async () => {
    const { app } = testApp();
    const a = await registerAndLogin(app, accountA, 'a-agent');
    const b = await registerAndLogin(app, accountB, 'b-agent');

    const logout = await request(app)
      .post('/api/auth/logout')
      .set(bearer(a.accessToken))
      .send({ refreshToken: b.refreshToken });
    expect(logout.status).toBe(200);

    // A's own session is gone, B's still refreshes.
    const refreshA = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: a.refreshToken });
    expect(refreshA.status).toBe(401);
    const refreshB = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: b.refreshToken });
    expect(refreshB.status).toBe(200);
  });

  it("A cannot use B's identity by tampering with ids in the request", async () => {
    const { app, userRepository } = testApp();
    const a = await registerAndLogin(app, accountA, 'a-agent');
    await registerAndLogin(app, accountB, 'b-agent');
    const bId = userRepository.users.get('b@example.com')._id;

    // Owner identity comes from the token only; query/body ids are ignored.
    const me = await request(app)
      .get(`/api/auth/me?userId=${bId}&id=${bId}`)
      .set(bearer(a.accessToken));
    expect(me.body.user.email).toBe('a@example.com');

    const sessions = await request(app)
      .get(`/api/auth/sessions?userId=${bId}`)
      .set(bearer(a.accessToken));
    expect(sessions.body.sessions).toHaveLength(1);
    expect(sessions.body.sessions[0].userAgent).toBe('a-agent');
  });
});
