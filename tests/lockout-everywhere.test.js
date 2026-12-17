const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService, hashToken } = require('../src/services/auth.service');
const { createLoginAttemptService } = require('../src/services/loginAttempt.service');
const totp = require('../src/services/totp.service');

// Rate limiting / lockout on every credential endpoint (S1-41) and its
// acceptance tests (S1-42, RA-08). Merchant login lockout itself is covered
// exhaustively in login-rate-limit.test.js and support wrong-TOTP lockout in
// support-login.test.js; this suite proves the same tracker now guards admin
// login, support login, registration, forgot-password, resend-verification,
// the verify/reset/invite token endpoints and TOTP enrolment codes.
//
// Design choices under test:
// - forgot-password / resend-verification stay generic 200 even while
//   throttled (a 429 would aid enumeration); throttling is internal: no new
//   token/email, and the last issued link stays valid.
// - Token/code endpoints return a generic 429 RATE_LIMITED on the threshold
//   failure and while locked (before the credential is checked), with
//   Retry-After; login endpoints keep 429 ACCOUNT_LOCKED.
// - Throttle keys are purpose-namespaced, so one endpoint's lockout never
//   locks another (forgot-password spam cannot lock the victim's login).
// A fake clock drives lockout expiry; fast injected hash/compare.

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';
process.env.TOTP_ENCRYPTION_KEY =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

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
  const clock = { nowMs: 1_700_000_000_000 };
  const loginAttempts = createLoginAttemptService({ now: () => clock.nowMs });
  const repo = fakeRepository();
  const sent = { verification: [], reset: [], invite: [] };
  const authService = createAuthService({
    userRepository: repo,
    loginAttempts,
    hashPassword: async (pw) => `hash:${pw}`,
    comparePassword: async (pw, hashValue) => hashValue === `hash:${pw}`,
    mailService: {
      async sendVerificationEmail(msg) {
        sent.verification.push(msg);
      },
      async sendPasswordResetEmail(msg) {
        sent.reset.push(msg);
      },
      async sendSupportInviteEmail(msg) {
        sent.invite.push(msg);
      },
    },
    logger: { error: () => {}, warn: () => {} },
  });
  const app = createApp({ authService, loginAttempts });
  return { app, repo, sent, clock, authService, loginAttempts };
}

function seedUser(repo, { email, role = 'merchant', enrolled = false, ...rest } = {}) {
  const secret = totp.generateTotpSecret();
  const user = {
    _id: `seed-${email}`,
    name: email.split('@')[0],
    email,
    passwordHash: `hash:${PASSWORD}`,
    role,
    emailVerified: true,
    authProvider: 'local',
    tokenVersion: 0,
    totpEnabled: enrolled,
    totpSecretEncrypted: enrolled ? totp.encryptTotpSecret(secret) : null,
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
    ...rest,
  };
  repo.users.set(email, user);
  return { user, secret };
}

function wrongCode(secret) {
  const valid = new Set(
    [-30000, 0, 30000].map((offset) => totp.totpCode(secret, Date.now() + offset)),
  );
  return ['000000', '111111', '222222', '333333'].find((code) => !valid.has(code));
}

async function registerMerchant(app, email = 'merchant@example.com') {
  const res = await request(app).post('/api/auth/register').send({
    name: 'Test Merchant',
    email,
    password: PASSWORD,
    confirmPassword: PASSWORD,
    termsAccepted: true,
  });
  expect(res.status).toBe(201);
  return res;
}

describe('login lockout on every login form (S1-41/S1-42, RA-08)', () => {
  it('merchant login: threshold failure locks, correct password refused while locked', async () => {
    const { app, clock } = testSetup();
    await registerMerchant(app);
    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/auth/login')
        .send({ email: 'merchant@example.com', password: 'wrong-password' });
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    expect(res.headers['retry-after']).toBe('60');

    const correct = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    expect(correct.status).toBe(429);
    expect(correct.body.accessToken).toBeUndefined();

    clock.nowMs += 61_000;
    const after = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    expect(after.status).toBe(200);
  });

  it('admin login: wrong passwords lock, correct password + TOTP refused while locked', async () => {
    const { app, repo, clock } = testSetup();
    const admin = seedUser(repo, {
      email: 'admin@atrio.test',
      role: 'super_admin',
      enrolled: true,
    });
    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/admin/auth/login')
        .send({ email: 'admin@atrio.test', password: 'wrong-password' });
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    expect(res.headers['retry-after']).toBe('60');

    const correct = await request(app)
      .post('/api/admin/auth/login')
      .send({
        email: 'admin@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(admin.secret),
      });
    expect(correct.status).toBe(429);
    expect(correct.body.accessToken).toBeUndefined();

    clock.nowMs += 61_000;
    const after = await request(app)
      .post('/api/admin/auth/login')
      .send({
        email: 'admin@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(admin.secret),
      });
    expect(after.status).toBe(200);
    expect(after.body.accessToken).toBeTruthy();
  });

  it('admin login: wrong TOTP codes count toward lockout like wrong passwords', async () => {
    const { app, repo } = testSetup();
    const admin = seedUser(repo, {
      email: 'admin@atrio.test',
      role: 'super_admin',
      enrolled: true,
    });
    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/admin/auth/login')
        .send({
          email: 'admin@atrio.test',
          password: PASSWORD,
          totpCode: wrongCode(admin.secret),
        });
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');

    const correct = await request(app)
      .post('/api/admin/auth/login')
      .send({
        email: 'admin@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(admin.secret),
      });
    expect(correct.status).toBe(429);
  });

  it('support login: wrong passwords lock, correct password + TOTP refused while locked', async () => {
    const { app, repo, clock } = testSetup();
    const support = seedUser(repo, {
      email: 'support@atrio.test',
      role: 'platform_support',
      enrolled: true,
    });
    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/admin/auth/support-login')
        .send({ email: 'support@atrio.test', password: 'wrong-password' });
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');

    const correct = await request(app)
      .post('/api/admin/auth/support-login')
      .send({
        email: 'support@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(support.secret),
      });
    expect(correct.status).toBe(429);
    expect(correct.body.accessToken).toBeUndefined();

    clock.nowMs += 61_000;
    const after = await request(app)
      .post('/api/admin/auth/support-login')
      .send({
        email: 'support@atrio.test',
        password: PASSWORD,
        totpCode: totp.totpCode(support.secret),
      });
    expect(after.status).toBe(200);
    expect(after.body.accessToken).toBeTruthy();
  });
});

describe('forgot-password / resend-verification throttling (S1-41/S1-42)', () => {
  it('forgot-password stays generic 200, stops issuing tokens while throttled, last link valid, login unaffected', async () => {
    const { app, sent } = testSetup();
    await registerMerchant(app);
    const responses = [];
    for (let i = 0; i < 6; i += 1) {
      responses.push(
        await request(app)
          .post('/api/auth/forgot-password')
          .send({ email: 'merchant@example.com' }),
      );
    }
    for (const res of responses) {
      expect(res.status).toBe(200);
      expect(res.body.message).toBe(responses[0].body.message);
      expect(res.headers['retry-after']).toBeUndefined();
    }
    // First 5 issued a token/email; the 6th was internally throttled.
    expect(sent.reset).toHaveLength(5);

    // Throttling forgot-password must not lock the account's login.
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'merchant@example.com', password: PASSWORD });
    expect(login.status).toBe(200);

    // The last issued reset link was not overwritten by the throttled request.
    const reset = await request(app).post('/api/auth/reset-password').send({
      token: sent.reset[4].token,
      newPassword: NEW_PASSWORD,
      confirmPassword: NEW_PASSWORD,
    });
    expect(reset.status).toBe(200);
  });

  it('forgot-password throttling is identical for unknown emails (no enumeration)', async () => {
    const { app, sent } = testSetup();
    await registerMerchant(app);
    const known = await request(app)
      .post('/api/auth/forgot-password')
      .send({ email: 'merchant@example.com' });
    for (let i = 0; i < 6; i += 1) {
      const res = await request(app)
        .post('/api/auth/forgot-password')
        .send({ email: 'nobody@example.com' });
      expect(res.status).toBe(200);
      expect(res.body.message).toBe(known.body.message);
    }
    expect(sent.reset).toHaveLength(1); // only the known account's email
  });

  it('resend-verification stays generic 200, stops issuing tokens while throttled, last link valid', async () => {
    const { app, sent } = testSetup();
    await registerMerchant(app);
    expect(sent.verification).toHaveLength(1);
    const responses = [];
    for (let i = 0; i < 6; i += 1) {
      responses.push(
        await request(app)
          .post('/api/auth/resend-verification')
          .send({ email: 'merchant@example.com' }),
      );
    }
    for (const res of responses) {
      expect(res.status).toBe(200);
      expect(res.body.message).toBe(responses[0].body.message);
    }
    // Registration email + 5 resends; the 6th resend was throttled.
    expect(sent.verification).toHaveLength(6);

    const verify = await request(app).get(
      `/api/auth/verify-email?token=${sent.verification[5].token}`,
    );
    expect(verify.status).toBe(200);
    expect(verify.body.emailVerified).toBe(true);
  });
});

describe('token/code endpoint lockout (S1-41/S1-42)', () => {
  it('reset-password: token guessing locks per IP, valid token refused while locked, works after', async () => {
    const { app, sent, clock } = testSetup();
    await registerMerchant(app);
    await request(app).post('/api/auth/forgot-password').send({ email: 'merchant@example.com' });
    const validToken = sent.reset[0].token;

    // Password-rule rejections are not counted and do not consume the token.
    for (let i = 0; i < 5; i += 1) {
      const weak = await request(app)
        .post('/api/auth/reset-password')
        .send({ token: validToken, newPassword: 'short', confirmPassword: 'short' });
      expect(weak.status).toBe(400);
      expect(weak.body.error.code).toBe('VALIDATION_ERROR');
    }

    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/auth/reset-password')
        .send({
          token: `guessed-token-${i}`,
          newPassword: NEW_PASSWORD,
          confirmPassword: NEW_PASSWORD,
        });
      if (i < 4) {
        expect(res.status).toBe(400);
        expect(res.body.error.code).toBe('INVALID_RESET_TOKEN');
      }
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMITED');
    expect(res.headers['retry-after']).toBe('60');

    const validWhileLocked = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: validToken, newPassword: NEW_PASSWORD, confirmPassword: NEW_PASSWORD });
    expect(validWhileLocked.status).toBe(429);

    clock.nowMs += 61_000;
    const validAfter = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: validToken, newPassword: NEW_PASSWORD, confirmPassword: NEW_PASSWORD });
    expect(validAfter.status).toBe(200);
  });

  it('verify-email: token guessing locks per IP, valid token refused while locked, works after', async () => {
    const { app, sent, clock } = testSetup();
    await registerMerchant(app);
    const validToken = sent.verification[0].token;

    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app).get(`/api/auth/verify-email?token=guessed-token-${i}`);
      if (i < 4) {
        expect(res.status).toBe(400);
        expect(res.body.error.code).toBe('INVALID_VERIFICATION_TOKEN');
      }
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMITED');
    expect(res.headers['retry-after']).toBe('60');

    const validWhileLocked = await request(app).get(`/api/auth/verify-email?token=${validToken}`);
    expect(validWhileLocked.status).toBe(429);

    clock.nowMs += 61_000;
    const validAfter = await request(app).get(`/api/auth/verify-email?token=${validToken}`);
    expect(validAfter.status).toBe(200);
    expect(validAfter.body.emailVerified).toBe(true);
  });

  it('support accept-invite: token guessing locks per IP, valid invite refused while locked, works after', async () => {
    const { app, clock, authService } = testSetup();
    const token = 'invite-token-for-lockout-test';
    await authService.supportInviteRepository.create({
      email: 'invited-support@atrio.test',
      role: 'platform_support',
      tokenHash: hashToken(token),
      expiresAt: new Date(Date.now() + 48 * 60 * 60 * 1000),
      invitedBy: null,
    });
    const body = (presented) => ({
      token: presented,
      name: 'Invited Support',
      password: PASSWORD,
      confirmPassword: PASSWORD,
    });

    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/auth/support/accept-invite')
        .send(body(`guessed-token-${i}`));
      if (i < 4) {
        expect(res.status).toBe(400);
        expect(res.body.error.code).toBe('INVALID_INVITE_TOKEN');
      }
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMITED');

    const validWhileLocked = await request(app)
      .post('/api/auth/support/accept-invite')
      .send(body(token));
    expect(validWhileLocked.status).toBe(429);

    clock.nowMs += 61_000;
    const validAfter = await request(app).post('/api/auth/support/accept-invite').send(body(token));
    expect(validAfter.status).toBe(201);
    expect(validAfter.body.user.role).toBe('platform_support');
    expect(validAfter.body.totpEnrolmentRequired).toBe(true);
  });

  it('register: repeated duplicate-email attempts throttle per email+IP, other emails unaffected', async () => {
    const { app } = testSetup();
    await registerMerchant(app);
    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app).post('/api/auth/register').send({
        name: 'Test Merchant',
        email: 'merchant@example.com',
        password: PASSWORD,
        confirmPassword: PASSWORD,
        termsAccepted: true,
      });
      if (i < 4) expect(res.status).toBe(409);
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMITED');
    expect(res.headers['retry-after']).toBe('60');

    const other = await registerMerchant(app, 'other@example.com');
    expect(other.body.user.email).toBe('other@example.com');
  });

  it('TOTP enrolment verify: wrong codes lock, correct code refused while locked, works after', async () => {
    const { app, repo, clock } = testSetup();
    seedUser(repo, { email: 'admin@atrio.test', role: 'super_admin', enrolled: false });
    const login = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: 'admin@atrio.test', password: PASSWORD });
    expect(login.status).toBe(200);
    expect(login.body.enrolmentRequired).toBe(true);
    const enrolmentToken = login.body.enrolmentToken;

    const enrol = await request(app)
      .post('/api/admin/auth/2fa/enrol')
      .set('Authorization', `Bearer ${enrolmentToken}`)
      .send({});
    expect(enrol.status).toBe(200);
    const secret = enrol.body.secret;

    let res;
    for (let i = 0; i < 5; i += 1) {
      res = await request(app)
        .post('/api/admin/auth/2fa/verify')
        .set('Authorization', `Bearer ${enrolmentToken}`)
        .send({ totpCode: wrongCode(secret) });
      if (i < 4) {
        expect(res.status).toBe(401);
        expect(res.body.error.code).toBe('INVALID_TOTP');
      }
    }
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMITED');

    const correctWhileLocked = await request(app)
      .post('/api/admin/auth/2fa/verify')
      .set('Authorization', `Bearer ${enrolmentToken}`)
      .send({ totpCode: totp.totpCode(secret) });
    expect(correctWhileLocked.status).toBe(429);

    clock.nowMs += 61_000;
    const correctAfter = await request(app)
      .post('/api/admin/auth/2fa/verify')
      .set('Authorization', `Bearer ${enrolmentToken}`)
      .send({ totpCode: totp.totpCode(secret) });
    expect(correctAfter.status).toBe(200);
    expect(correctAfter.body.totpEnabled).toBe(true);
    expect(correctAfter.body.accessToken).toBeTruthy();
  });
});
