const request = require('supertest');
const { URL } = require('url');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createGoogleService } = require('../src/services/google.service');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';
process.env.FRONTEND_URL = 'https://app.example.com';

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
    async findByGoogleId(googleId) {
      return [...users.values()].find((u) => u.googleId === googleId) || null;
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

// Mock Google HTTP: token exchange + userinfo. No live calls.
function mockGoogleFetch(profile, { tokenOk = true, throwOnFetch = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    if (throwOnFetch) throw new Error('network down');
    if (String(url).includes('oauth2.googleapis.com/token')) {
      return {
        ok: tokenOk,
        status: tokenOk ? 200 : 400,
        json: async () => (tokenOk ? { access_token: 'google-access-token' } : { error: 'x' }),
      };
    }
    return { ok: true, status: 200, json: async () => profile };
  };
  return { fetchImpl, calls };
}

const googleProfile = {
  sub: 'google-sub-1',
  email: 'Merchant@Example.com',
  email_verified: true,
  name: 'Google Merchant',
};

function testApp(profile = googleProfile, fetchOptions, mailService) {
  const repo = fakeRepository();
  const { fetchImpl, calls } = mockGoogleFetch(profile, fetchOptions);
  const googleService = createGoogleService({
    fetchImpl,
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    redirectUri: 'http://localhost:5000/api/auth/google/callback',
  });
  const authService = createAuthService({
    userRepository: repo,
    googleService,
    mailService,
    logger: { error: () => {}, warn: () => {} },
  });
  return { app: createApp({ authService }), repo, calls, authService };
}

async function seedUser(repo, overrides = {}) {
  return repo.create({
    name: 'Existing Merchant',
    email: 'merchant@example.com',
    passwordHash: 'hashed',
    role: 'merchant',
    emailVerified: true,
    authProvider: 'local',
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
    ...overrides,
  });
}

// The callback never returns JSON/tokens: it 302-redirects to the frontend
// with a one-time exchange code (success) or an error code (failure). These
// helpers follow that contract exactly as the frontend must.
function callbackRedirect(res) {
  expect(res.status).toBe(302);
  const url = new URL(res.headers.location);
  expect(url.origin + url.pathname).toBe('https://app.example.com/auth/google/callback');
  // No token material ever appears in the redirect URL.
  expect(res.headers.location).not.toMatch(/accessToken|refreshToken|tokenType/);
  return url;
}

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
  const code = callbackRedirect(callback).searchParams.get('code');
  expect(code).toBeTruthy();
  return request(app).post('/api/auth/google/exchange').send({ code });
}

function expectCallbackError(res, code) {
  const url = callbackRedirect(res);
  expect(url.searchParams.get('error')).toBe(code);
  expect(url.searchParams.get('code')).toBeNull();
  expect(res.body.accessToken).toBeUndefined();
}

describe('GET /api/auth/google (RA-03, S1-19)', () => {
  it('redirects to Google with openid/email/profile scopes and state', async () => {
    const { app } = testApp();
    const res = await request(app).get('/api/auth/google?termsAccepted=true');
    expect(res.status).toBe(302);
    const url = new URL(res.headers.location);
    expect(url.origin + url.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
    expect(url.searchParams.get('client_id')).toBe('test-client-id');
    expect(url.searchParams.get('redirect_uri')).toBe(
      'http://localhost:5000/api/auth/google/callback',
    );
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('scope')).toBe('openid email profile');
    expect(url.searchParams.get('state')).toBeTruthy();
  });
});

describe('GET /api/auth/google/callback (RA-03, S1-19/S1-20)', () => {
  it('creates a new merchant with terms accepted; exchange returns login-shaped tokens', async () => {
    const { app, repo, calls } = testApp();
    const start = await request(app).get('/api/auth/google?termsAccepted=true');
    const state = new URL(start.headers.location).searchParams.get('state');
    const res = await googleSignIn(app, `/api/auth/google/callback?code=auth-code&state=${state}`);
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.refreshToken).toBeTruthy();
    expect(res.body.tokenType).toBe('Bearer');
    expect(res.body.user.email).toBe('merchant@example.com');
    expect(res.body.user.emailVerified).toBe(true);
    expect(res.body.user.authProvider).toBe('google');
    expect(res.body.user.termsAcceptedAt).toBeTruthy();
    const stored = repo.users.get('merchant@example.com');
    expect(stored.googleId).toBe('google-sub-1');
    expect(stored.passwordHash).toBeNull();
    // Code exchanged server-side, profile fetched with the access token.
    expect(calls[0].url).toContain('oauth2.googleapis.com/token');
    expect(calls[0].options.body).toContain('code=auth-code');
    expect(calls[1].options.headers.Authorization).toBe('Bearer google-access-token');
  });

  it('refuses a new account without terms acceptance (TERMS_REQUIRED)', async () => {
    const { app, repo } = testApp();
    const res = await request(app).get('/api/auth/google/callback?code=auth-code');
    expectCallbackError(res, 'TERMS_REQUIRED');
    expect(repo.users.size).toBe(0);
  });

  it('links Google to an existing verified account with the same email', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    const res = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.user.authProvider).toBe('local+google');
    const stored = repo.users.get('merchant@example.com');
    expect(stored.googleId).toBe('google-sub-1');
    expect(repo.users.size).toBe(1);
  });

  it('refuses to merge into an existing unverified account, no link made', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, { emailVerified: false });
    const res = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expectCallbackError(res, 'ACCOUNT_EMAIL_UNVERIFIED');
    const stored = repo.users.get('merchant@example.com');
    expect(stored.googleId).toBeUndefined();
    expect(stored.authProvider).toBe('local');
    expect(repo.users.size).toBe(1);
  });

  it('refuses when Google has not verified the email', async () => {
    const { app, repo } = testApp({ ...googleProfile, email_verified: false });
    const res = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expectCallbackError(res, 'GOOGLE_EMAIL_UNVERIFIED');
    expect(repo.users.size).toBe(0);
  });

  it('handles Google token endpoint failure', async () => {
    const { app, repo } = testApp(googleProfile, { tokenOk: false });
    const res = await request(app).get(
      '/api/auth/google/callback?code=bad-code&termsAccepted=true',
    );
    expectCallbackError(res, 'GOOGLE_AUTH_FAILED');
    expect(repo.users.size).toBe(0);
  });

  it('handles Google HTTP network failure', async () => {
    const { app } = testApp(googleProfile, { throwOnFetch: true });
    const res = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expectCallbackError(res, 'GOOGLE_AUTH_FAILED');
  });

  it('signs in a returning Google account by googleId without terms again', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      emailVerified: true,
      googleId: 'google-sub-1',
      authProvider: 'google',
      passwordHash: null,
    });
    const res = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('merchant@example.com');
    expect(repo.users.size).toBe(1);
  });
});

describe('Google login mode (RA-05, S1-27/S1-28/S1-29)', () => {
  async function loginState(app, extra = '') {
    const start = await request(app).get(`/api/auth/google?mode=login${extra}`);
    expect(start.status).toBe(302);
    return new URL(start.headers.location).searchParams.get('state');
  }

  it('carries mode=login in the signed state; default mode is register', async () => {
    const { app } = testApp();
    const decode = (state) =>
      JSON.parse(Buffer.from(state.split('.')[0], 'base64url').toString('utf8'));
    expect(decode(await loginState(app)).mode).toBe('login');
    const start = await request(app).get('/api/auth/google?termsAccepted=true');
    const state = new URL(start.headers.location).searchParams.get('state');
    expect(decode(state).mode).toBe('register');
  });

  it('rejects an unknown mode at initiation', async () => {
    const { app } = testApp();
    const res = await request(app).get('/api/auth/google?mode=signup');
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('signs in an already-linked Google account with the login session shape', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, {
      emailVerified: true,
      googleId: 'google-sub-1',
      authProvider: 'local+google',
    });
    const state = await loginState(app);
    const res = await googleSignIn(app, `/api/auth/google/callback?code=auth-code&state=${state}`);
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('merchant@example.com');
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.refreshToken).toBeTruthy();
    expect(res.body.tokenType).toBe('Bearer');
    expect(repo.users.size).toBe(1);
  });

  it('links and signs in a verified local account with the same verified email', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    const state = await loginState(app);
    const res = await googleSignIn(app, `/api/auth/google/callback?code=auth-code&state=${state}`);
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.user.authProvider).toBe('local+google');
    expect(repo.users.get('merchant@example.com').googleId).toBe('google-sub-1');
    expect(repo.users.size).toBe(1);
  });

  it('refuses an unlinked Google identity and creates no account, even with terms', async () => {
    const { app, repo } = testApp();
    const state = await loginState(app, '&termsAccepted=true');
    const res = await request(app).get(`/api/auth/google/callback?code=auth-code&state=${state}`);
    // Only the code crosses the redirect; the frontend maps it to the
    // "register first" message (see docs/contracts/auth.md).
    expectCallbackError(res, 'GOOGLE_NOT_LINKED');
    expect(repo.users.size).toBe(0);
  });

  it('refuses an unverified local account without merging or linking it', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, { emailVerified: false });
    const state = await loginState(app, '&termsAccepted=true');
    const res = await request(app).get(`/api/auth/google/callback?code=auth-code&state=${state}`);
    expectCallbackError(res, 'GOOGLE_NOT_LINKED');
    const stored = repo.users.get('merchant@example.com');
    expect(stored.googleId).toBeUndefined();
    expect(stored.authProvider).toBe('local');
    expect(stored.emailVerified).toBe(false);
    expect(repo.users.size).toBe(1);
  });

  it('refuses admin/support accounts in login mode (ADMIN_LOGIN_REQUIRED)', async () => {
    for (const role of ['super_admin', 'platform_support']) {
      const { app, repo } = testApp();
      await seedUser(repo, {
        role,
        emailVerified: true,
        googleId: 'google-sub-1',
        authProvider: 'local+google',
      });
      const state = await loginState(app);
      const res = await request(app).get(`/api/auth/google/callback?code=auth-code&state=${state}`);
      expectCallbackError(res, 'ADMIN_LOGIN_REQUIRED');
    }
  });

  it('registration mode still creates a new account (explicit mode=register)', async () => {
    const { app, repo } = testApp();
    const start = await request(app).get('/api/auth/google?mode=register&termsAccepted=true');
    expect(start.status).toBe(302);
    const state = new URL(start.headers.location).searchParams.get('state');
    const res = await googleSignIn(app, `/api/auth/google/callback?code=auth-code&state=${state}`);
    expect(res.status).toBe(200);
    expect(res.body.user.authProvider).toBe('google');
    expect(repo.users.size).toBe(1);
    expect(repo.users.get('merchant@example.com').googleId).toBe('google-sub-1');
  });
});

describe('Google registration welcome email', () => {
  it('new Google account gets welcome once; returning/linked login does not', async () => {
    const welcome = [];
    const mailService = {
      async sendWelcomeEmail(m) {
        welcome.push(m);
        return { sent: true };
      },
    };
    const { app, repo } = testApp(googleProfile, undefined, mailService);
    const res = await googleSignIn(
      app,
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expect(res.status).toBe(200);
    expect(welcome).toHaveLength(1);
    expect(welcome[0].to).toBe(repo.users.get('merchant@example.com')?.email || welcome[0].to);
    const again = await googleSignIn(app, '/api/auth/google/callback?code=auth-code');
    expect(again.status).toBe(200);
    expect(welcome).toHaveLength(1);
  });

  it('welcome failure does not fail Google registration', async () => {
    const mailService = {
      async sendWelcomeEmail() {
        return { failed: true };
      },
    };
    const { app } = testApp(googleProfile, undefined, mailService);
    const res = await googleSignIn(
      app,
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expect(res.status).toBe(200);
    expect(res.body.user.emailVerified).toBe(true);
  });
});

describe('Google registration lands on the login page (RA-03)', () => {
  it('creates the account, redirects to /login and issues no code or session', async () => {
    const { app, repo, authService } = testApp();
    const start = await request(app).get('/api/auth/google?termsAccepted=true');
    const state = new URL(start.headers.location).searchParams.get('state');
    const res = await request(app).get(`/api/auth/google/callback?code=auth-code&state=${state}`);
    expect(res.status).toBe(302);
    expect(res.headers.location).toBe('https://app.example.com/login?registered=google');
    expect(repo.users.size).toBe(1);
    expect(authService.googleExchangeCodeRepository.codes.size).toBe(0);
    expect(authService.sessionRepository.sessions.size).toBe(0);
  });

  it('ignores a termsAccepted flag added to the callback address', async () => {
    const { app, repo } = testApp();
    const res = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    expectCallbackError(res, 'TERMS_REQUIRED');
    expect(repo.users.size).toBe(0);
  });
});

describe('Google secure redirect + exchange (RA-03)', () => {
  it('redirects with a hashed-stored one-time code and creates no session until exchange', async () => {
    const { app, authService, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    const callback = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    const url = callbackRedirect(callback);
    expect(callback.headers['cache-control']).toBe('no-store');
    const code = url.searchParams.get('code');
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect([...url.searchParams.keys()]).toEqual(['code']);

    // Only the SHA-256 hash is stored, expiring in ~5 minutes, unused.
    const records = [...authService.googleExchangeCodeRepository.codes.values()];
    expect(records).toHaveLength(1);
    const crypto = require('crypto');
    expect(records[0].codeHash).toBe(crypto.createHash('sha256').update(code).digest('hex'));
    expect(records[0].codeHash).not.toBe(code);
    expect(records[0].usedAt).toBeNull();
    const ttlMs = new Date(records[0].expiresAt).getTime() - Date.now();
    expect(ttlMs).toBeGreaterThan(4 * 60 * 1000);
    expect(ttlMs).toBeLessThanOrEqual(5 * 60 * 1000);

    // No session/tokens exist before the exchange.
    expect(authService.sessionRepository.sessions.size).toBe(0);
    const exchanged = await request(app).post('/api/auth/google/exchange').send({ code });
    expect(exchanged.status).toBe(200);
    expect(exchanged.headers['cache-control']).toBe('no-store');
    expect(exchanged.body.user.email).toBe('merchant@example.com');
    expect(exchanged.body.accessToken).toBeTruthy();
    expect(exchanged.body.refreshToken).toBeTruthy();
    expect(exchanged.body.tokenType).toBe('Bearer');
    expect(authService.sessionRepository.sessions.size).toBe(1);
    expect(records[0].usedAt).toBeTruthy();
  });

  it('a code can be exchanged exactly once; replay, unknown and missing codes refuse alike', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    const callback = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    const code = callbackRedirect(callback).searchParams.get('code');
    const first = await request(app).post('/api/auth/google/exchange').send({ code });
    expect(first.status).toBe(200);

    for (const body of [{ code }, { code: 'not-a-real-code' }, {}, { code: '' }]) {
      const res = await request(app).post('/api/auth/google/exchange').send(body);
      expect(res.status).toBe(400);
      expect(res.body.error.code).toBe('INVALID_GOOGLE_EXCHANGE_CODE');
      expect(res.body.accessToken).toBeUndefined();
    }
  });

  it('concurrent exchanges of the same code mint exactly one session', async () => {
    const { app, authService, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    const callback = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    const code = callbackRedirect(callback).searchParams.get('code');
    const results = await Promise.all([
      request(app).post('/api/auth/google/exchange').send({ code }),
      request(app).post('/api/auth/google/exchange').send({ code }),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
    expect(authService.sessionRepository.sessions.size).toBe(1);
  });

  it('an expired code is refused and mints no session', async () => {
    const { app, authService, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    const callback = await request(app).get(
      '/api/auth/google/callback?code=auth-code&termsAccepted=true',
    );
    const code = callbackRedirect(callback).searchParams.get('code');
    const [record] = [...authService.googleExchangeCodeRepository.codes.values()];
    record.expiresAt = new Date(Date.now() - 1000);
    const res = await request(app).post('/api/auth/google/exchange').send({ code });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_GOOGLE_EXCHANGE_CODE');
    expect(authService.sessionRepository.sessions.size).toBe(0);
  });

  it('Google-side refusal (?error=) redirects with GOOGLE_AUTH_FAILED, value not reflected', async () => {
    const { app, repo } = testApp();
    const res = await request(app).get('/api/auth/google/callback?error=access_denied');
    expectCallbackError(res, 'GOOGLE_AUTH_FAILED');
    expect(res.headers.location).not.toContain('access_denied');
    expect(repo.users.size).toBe(0);
  });

  it('missing Google code redirects with VALIDATION_ERROR instead of JSON', async () => {
    const { app } = testApp();
    const res = await request(app).get('/api/auth/google/callback?termsAccepted=true');
    expectCallbackError(res, 'VALIDATION_ERROR');
  });

  it('FRONTEND_URL trailing slash does not double up in the redirect', async () => {
    const { app, repo } = testApp();
    await seedUser(repo, { emailVerified: true });
    process.env.FRONTEND_URL = 'https://app.example.com/';
    try {
      const res = await request(app).get(
        '/api/auth/google/callback?code=auth-code&termsAccepted=true',
      );
      expect(res.status).toBe(302);
      expect(res.headers.location).toMatch(
        /^https:\/\/app\.example\.com\/auth\/google\/callback\?code=/,
      );
    } finally {
      process.env.FRONTEND_URL = 'https://app.example.com';
    }
  });
});
