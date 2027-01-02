const request = require('supertest');
const { URL } = require('url');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createGoogleService } = require('../src/services/google.service');

// Acceptance cases added by S1-21 (Google linking, RA-03), S1-25 (login,
// RA-04) and S1-33 (password reset, RA-06): only the cases the existing
// suites did not already cover (see docs/acceptance-checklist.md for the
// full RA-story -> test mapping). Fast injected hash/compare keeps these
// quick; Google HTTP is mocked, no live calls.

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';
process.env.FRONTEND_URL = 'https://app.example.com';

const PASSWORD = 'correct-horse-42';
const NEW_PASSWORD = 'new-correct-horse-99';

function fakeRepository() {
  const users = new Map();
  const byId = (id) => [...users.values()].find((u) => String(u._id) === String(id)) || null;
  return {
    users,
    async findByEmail(email) {
      return users.get(email) || null;
    },
    async findById(id) {
      return byId(id);
    },
    async findByGoogleId(googleId) {
      return [...users.values()].find((u) => u.googleId === googleId) || null;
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
      const user = { _id: `user-${users.size + 1}`, ...data };
      users.set(data.email, user);
      return user;
    },
  };
}

function testSetup() {
  const repo = fakeRepository();
  const sent = { verification: [], reset: [] };
  // Mutable Google profile so a test can change what Google returns between
  // callbacks (e.g. the Google account's email changed).
  const profile = {
    sub: 'google-sub-1',
    email: 'Merchant@Example.com',
    email_verified: true,
    name: 'Google Merchant',
  };
  const fetchImpl = async (url) => {
    if (String(url).includes('oauth2.googleapis.com/token')) {
      return { ok: true, status: 200, json: async () => ({ access_token: 'google-token' }) };
    }
    return { ok: true, status: 200, json: async () => profile };
  };
  const googleService = createGoogleService({
    fetchImpl,
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    redirectUri: 'http://localhost:5000/api/auth/google/callback',
  });
  const authService = createAuthService({
    userRepository: repo,
    googleService,
    hashPassword: async (pw) => `hash:${pw}`,
    comparePassword: async (pw, hashValue) => hashValue === `hash:${pw}`,
    mailService: {
      async sendVerificationEmail(msg) {
        sent.verification.push(msg);
      },
      async sendPasswordResetEmail(msg) {
        sent.reset.push(msg);
      },
    },
    logger: { error: () => {}, warn: () => {} },
  });
  return { app: createApp({ authService }), repo, sent, profile };
}

function seedUser(repo, overrides = {}) {
  const user = {
    _id: `seed-${repo.users.size + 1}`,
    name: 'Existing Merchant',
    email: 'merchant@example.com',
    passwordHash: `hash:${PASSWORD}`,
    role: 'merchant',
    emailVerified: true,
    authProvider: 'local',
    tokenVersion: 0,
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
    ...overrides,
  };
  repo.users.set(user.email, user);
  return user;
}

const registerBody = {
  name: 'Test Merchant',
  email: 'merchant@example.com',
  password: PASSWORD,
  confirmPassword: PASSWORD,
  termsAccepted: true,
};

// Callback contract (RA-03 secure redirect): 302 to the frontend with a
// one-time ?code= (exchanged for tokens) or ?error=<code>; never JSON/tokens.
// A brand-new registration is sent to the login page (RA-03). This follows that
// redirect and then signs in with Google again, as the merchant would.
async function signedTermsUrl(app, callbackUrl) {
  if (callbackUrl.includes('state=')) return callbackUrl;
  const start = await request(app).get('/api/auth/google?termsAccepted=true');
  const state = new URL(start.headers.location).searchParams.get('state');
  return `${callbackUrl}&state=${state}`;
}

async function googleSignIn(app, callbackUrl) {
  const url_ = await signedTermsUrl(app, callbackUrl);
  let callback = await request(app).get(url_);
  if (String(callback.headers.location).endsWith('/login?registered=google')) {
    callback = await request(app).get(url_);
  }
  expect(callback.status).toBe(302);
  const url = new URL(callback.headers.location);
  expect(url.origin + url.pathname).toBe('https://app.example.com/auth/google/callback');
  expect(callback.headers.location).not.toMatch(/accessToken|refreshToken/);
  const code = url.searchParams.get('code');
  expect(code).toBeTruthy();
  return request(app).post('/api/auth/google/exchange').send({ code });
}

function expectCallbackError(res, code) {
  expect(res.status).toBe(302);
  const url = new URL(res.headers.location);
  expect(url.origin + url.pathname).toBe('https://app.example.com/auth/google/callback');
  expect(url.searchParams.get('error')).toBe(code);
  expect(url.searchParams.get('code')).toBeNull();
  expect(res.body.accessToken).toBeUndefined();
}

describe('Google linking acceptance (RA-03, S1-21)', () => {
  it('refuses a different Google account for an already-linked email, link unchanged', async () => {
    const { app, repo } = testSetup();
    seedUser(repo, { googleId: 'google-sub-other', authProvider: 'local+google' });
    const res = await request(app).get('/api/auth/google/callback?code=auth-code');
    expectCallbackError(res, 'GOOGLE_ACCOUNT_CONFLICT');
    expect(repo.users.get('merchant@example.com').googleId).toBe('google-sub-other');
    expect(repo.users.size).toBe(1);
  });

  it('never links Google to an admin/support account with the same email', async () => {
    for (const role of ['super_admin', 'platform_support']) {
      const { app, repo } = testSetup();
      seedUser(repo, { role });
      const res = await request(app).get('/api/auth/google/callback?code=auth-code');
      expectCallbackError(res, 'ADMIN_LOGIN_REQUIRED');
      expect(repo.users.get('merchant@example.com').googleId).toBeUndefined();
    }
  });

  it('a linked account keeps password login as well as Google login, password untouched', async () => {
    const { app, repo } = testSetup();
    seedUser(repo);
    const linked = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(linked.status).toBe(200);
    expect(linked.body.user.authProvider).toBe('local+google');
    expect(repo.users.get('merchant@example.com').passwordHash).toBe(`hash:${PASSWORD}`);

    const passwordLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    expect(passwordLogin.status).toBe(200);
    expect(passwordLogin.body.user.id).toBe(linked.body.user.id);

    const googleAgain = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(googleAgain.status).toBe(200);
    expect(googleAgain.body.user.id).toBe(linked.body.user.id);
    expect(repo.users.size).toBe(1);
  });

  it('a returning Google account is matched by googleId even if its Google email changed', async () => {
    const { app, repo, profile } = testSetup();
    const created = await googleSignIn(
      app,
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expect(created.status).toBe(200);
    profile.email = 'renamed@example.com';
    const returning = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(returning.status).toBe(200);
    expect(returning.body.user.id).toBe(created.body.user.id);
    expect(returning.body.user.email).toBe('merchant@example.com');
    expect(repo.users.size).toBe(1);
    expect(repo.users.has('renamed@example.com')).toBe(false);
  });

  it('missing code and forged state are refused without creating an account', async () => {
    const { app, repo } = testSetup();
    const noCode = await request(app).get('/api/auth/google/callback?termsAccepted=true');
    expectCallbackError(noCode, 'VALIDATION_ERROR');

    const forged = await request(app).get(
      '/api/auth/google/callback?code=auth-code&state=forged.invalid',
    );
    expectCallbackError(forged, 'INVALID_OAUTH_STATE');
    expect(repo.users.size).toBe(0);
  });
});

describe('Login acceptance (RA-04, S1-25)', () => {
  it('email is trimmed/case-insensitive and an unverified merchant can sign in (flag shown)', async () => {
    const { app } = testSetup();
    await request(app).post('/api/auth/register').send(registerBody);
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: '  Merchant@Example.COM ', password: PASSWORD });
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('merchant@example.com');
    // Verification gates publishing/AI quota (D-09), not sign-in itself.
    expect(res.body.user.emailVerified).toBe(false);
  });

  it('missing or empty credentials get the same generic 401, never a 500 or tokens', async () => {
    const { app } = testSetup();
    await request(app).post('/api/auth/register').send(registerBody);
    const bodies = [
      {},
      { email: 'merchant@example.com' },
      { password: PASSWORD },
      { email: '', password: '' },
      { email: 'merchant@example.com', password: '' },
    ];
    for (const body of bodies) {
      const res = await request(app).post('/api/auth/login').send(body);
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
      expect(res.body.error.message).toBe('Invalid email or password');
      expect(res.body.accessToken).toBeUndefined();
    }
  });

  it('login response leaks no secrets and each login starts its own session', async () => {
    const { app } = testSetup();
    await request(app).post('/api/auth/register').send(registerBody);
    const first = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    const second = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    for (const res of [first, second]) {
      expect(res.status).toBe(200);
      expect(res.body.tokenType).toBe('Bearer');
      expect(res.body.user.passwordHash).toBeUndefined();
      expect(res.body.user.googleId).toBeUndefined();
      expect(res.body.user.totpSecretEncrypted).toBeUndefined();
      expect(JSON.stringify(res.body)).not.toContain('hash:');
    }
    expect(second.body.refreshToken).not.toBe(first.body.refreshToken);
    const sessions = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', `Bearer ${second.body.accessToken}`);
    expect(sessions.status).toBe(200);
    expect(sessions.body.sessions).toHaveLength(2);
  });
});

describe('Password reset acceptance (RA-06, S1-33)', () => {
  it('requesting a second reset link invalidates the first; the second works', async () => {
    const { app, sent } = testSetup();
    await request(app).post('/api/auth/register').send(registerBody);
    await request(app).post('/api/auth/forgot-password').send({ email: registerBody.email });
    await request(app).post('/api/auth/forgot-password').send({ email: registerBody.email });
    expect(sent.reset).toHaveLength(2);
    expect(sent.reset[1].token).not.toBe(sent.reset[0].token);

    const stale = await request(app).post('/api/auth/reset-password').send({
      token: sent.reset[0].token,
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(stale.status).toBe(400);
    expect(stale.body.error.code).toBe('INVALID_RESET_TOKEN');

    const fresh = await request(app).post('/api/auth/reset-password').send({
      token: sent.reset[1].token,
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(fresh.status).toBe(200);
  });

  it('forgot-password normalizes email and stays generic for missing/invalid email', async () => {
    const { app, sent } = testSetup();
    await request(app).post('/api/auth/register').send(registerBody);
    const known = await request(app)
      .post('/api/auth/forgot-password')
      .send({ email: '  Merchant@Example.COM ' });
    expect(known.status).toBe(200);
    expect(sent.reset).toHaveLength(1);
    expect(sent.reset[0].to).toBe('merchant@example.com');

    for (const body of [{}, { email: '' }, { email: 'not-an-email' }]) {
      const res = await request(app).post('/api/auth/forgot-password').send(body);
      expect(res.status).toBe(200);
      expect(res.body.message).toBe(known.body.message);
    }
    expect(sent.reset).toHaveLength(1);
  });

  it('a missing reset token gets the same generic refusal as an unknown token', async () => {
    const { app } = testSetup();
    const missing = await request(app)
      .post('/api/auth/reset-password')
      .send({ newPassword: NEW_PASSWORD, confirmPassword: NEW_PASSWORD });
    const unknown = await request(app).post('/api/auth/reset-password').send({
      token: 'not-a-real-token',
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(missing.status).toBe(400);
    expect(unknown.status).toBe(400);
    expect(missing.body.error.code).toBe('INVALID_RESET_TOKEN');
    expect(missing.body.error.message).toBe(unknown.body.error.message);
  });

  it('reset preserves the Google link: Google and the new password both sign in', async () => {
    const { app, repo, sent } = testSetup();
    seedUser(repo, { googleId: 'google-sub-1', authProvider: 'local+google' });
    await request(app).post('/api/auth/forgot-password').send({ email: 'merchant@example.com' });
    const reset = await request(app).post('/api/auth/reset-password').send({
      token: sent.reset[0].token,
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(reset.status).toBe(200);
    const stored = repo.users.get('merchant@example.com');
    expect(stored.googleId).toBe('google-sub-1');
    expect(stored.authProvider).toBe('local+google');
    expect(stored.emailVerified).toBe(true);

    const google = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(google.status).toBe(200);
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: NEW_PASSWORD });
    expect(login.status).toBe(200);
    expect(repo.users.size).toBe(1);
  });

  it('reset does not verify an unverified email', async () => {
    const { app, repo, sent } = testSetup();
    await request(app).post('/api/auth/register').send(registerBody);
    await request(app).post('/api/auth/forgot-password').send({ email: registerBody.email });
    const reset = await request(app).post('/api/auth/reset-password').send({
      token: sent.reset[0].token,
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(reset.status).toBe(200);
    expect(repo.users.get('merchant@example.com').emailVerified).toBe(false);
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: NEW_PASSWORD });
    expect(login.status).toBe(200);
    expect(login.body.user.emailVerified).toBe(false);
  });

  it('an admin account resets via the same flow and signs in with the new password only', async () => {
    const { app, repo, sent } = testSetup();
    seedUser(repo, { email: 'admin@example.com', role: 'super_admin', totpEnabled: false });
    await request(app).post('/api/auth/forgot-password').send({ email: 'admin@example.com' });
    expect(sent.reset).toHaveLength(1);
    const reset = await request(app).post('/api/auth/reset-password').send({
      token: sent.reset[0].token,
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(reset.status).toBe(200);

    const oldAdminLogin = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'admin@example.com', password: PASSWORD });
    expect(oldAdminLogin.status).toBe(401);
    expect(oldAdminLogin.body.error.code).toBe('INVALID_CREDENTIALS');

    // Correct new password: admin login proceeds to mandatory TOTP enrolment.
    const newAdminLogin = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'admin@example.com', password: NEW_PASSWORD });
    expect(newAdminLogin.status).toBe(200);
    expect(newAdminLogin.body.enrolmentRequired).toBe(true);

    // The merchant login still never issues an admin session.
    const merchantLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'admin@example.com', password: NEW_PASSWORD });
    expect(merchantLogin.status).toBe(403);
    expect(merchantLogin.body.error.code).toBe('ADMIN_LOGIN_REQUIRED');
  });
});
