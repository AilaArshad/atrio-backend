const request = require('supertest');
const bcrypt = require('bcryptjs');
const { Buffer } = require('buffer');
const { createApp } = require('../src/app');
const { createAuthService, hashToken } = require('../src/services/auth.service');
const {
  createInMemorySupportInviteRepository,
} = require('../src/repositories/supportInvite.repository');
const {
  generateTotpSecret,
  encryptTotpSecret,
  decryptTotpSecret,
  verifyTotpCode,
  totpCode,
  otpauthUri,
} = require('../src/services/totp.service');
const { issueAccessToken } = require('../src/services/token.service');

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';
// Deterministic 32-byte test key (never a real secret).
process.env.TOTP_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');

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
    async listByRole(role) {
      return [...users.values()].filter((u) => u.role === role);
    },
    async update(id, data) {
      const user = [...users.values()].find((u) => String(u._id) === String(id));
      if (user) Object.assign(user, data);
      return user || null;
    },
    async create(data) {
      const user = { _id: `user-${users.size + 1}`, ...data };
      users.set(data.email, user);
      const rest = { ...user };
      delete rest.passwordHash;
      delete rest.totpSecretEncrypted;
      return rest;
    },
  };
}

function seedUser(repo, { id, email, role, password = 'correct-horse-42', ...rest }) {
  const user = {
    _id: id,
    name: email.split('@')[0],
    email,
    passwordHash: bcrypt.hashSync(password, 4),
    role,
    emailVerified: true,
    authProvider: 'local',
    totpEnabled: false,
    tokenVersion: 0,
    termsAcceptedAt: new Date(),
    termsVersion: '1.0',
    ...rest,
  };
  repo.users.set(email, user);
  return user;
}

function testApp() {
  const repo = fakeRepository();
  const invites = createInMemorySupportInviteRepository();
  const sent = [];
  const mail = {
    async sendSupportInviteEmail(msg) {
      sent.push(msg);
      return { sent: true };
    },
    async sendVerificationEmail() {
      return { sent: true };
    },
    async sendPasswordResetEmail() {
      return { sent: true };
    },
  };
  const logger = { error: () => {}, warn: () => {} };
  const authService = createAuthService({
    userRepository: repo,
    mailService: mail,
    logger,
    supportInviteRepository: invites,
  });
  const admin = seedUser(repo, { id: 'admin-1', email: 'admin@example.com', role: 'super_admin' });
  const merchant = seedUser(repo, {
    id: 'merchant-1',
    email: 'merchant@example.com',
    role: 'merchant',
  });
  const support = seedUser(repo, {
    id: 'support-1',
    email: 'support@example.com',
    role: 'platform_support',
  });
  return {
    app: createApp({ authService, userRepository: repo }),
    authService,
    support,
    repo,
    invites,
    sent,
    tokens: {
      // Invite creation requires a 2FA-verified super_admin session.
      admin: issueAccessToken(admin, null, { twoFactorVerified: true }),
      merchant: issueAccessToken(merchant),
      support: issueAccessToken(support),
    },
  };
}

const inviteEmail = 'new-support@example.com';
const strongPassword = 'support-strong-99';

async function invite(app, tokens, email = inviteEmail) {
  return request(app)
    .post('/api/admin/support/invites')
    .set('Authorization', `Bearer ${tokens.admin}`)
    .send({ email });
}

describe('Support invite + mandatory TOTP (S1-44..S1-47)', { timeout: 30000 }, () => {
  it('refuses invite creation for merchant, support and anonymous callers', async () => {
    const { app, tokens, sent } = testApp();
    for (const token of [tokens.merchant, tokens.support]) {
      const res = await request(app)
        .post('/api/admin/support/invites')
        .set('Authorization', `Bearer ${token}`)
        .send({ email: inviteEmail });
      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('FORBIDDEN');
    }
    const anon = await request(app).post('/api/admin/support/invites').send({ email: inviteEmail });
    expect(anon.status).toBe(401);
    expect(sent).toHaveLength(0);
  });

  it('super_admin invite stores only the token hash, expires in 48h and emails the link', async () => {
    const { app, tokens, sent, invites } = testApp();
    const before = Date.now();
    const res = await invite(app, tokens);
    expect(res.status).toBe(201);
    expect(res.body.email).toBe(inviteEmail);
    expect(res.body.role).toBe('platform_support');
    expect(sent).toHaveLength(1);
    expect(sent[0].to).toBe(inviteEmail);
    const stored = [...invites.invites.values()][0];
    expect(stored.tokenHash).toBe(hashToken(sent[0].token));
    expect(stored.tokenHash).not.toBe(sent[0].token);
    const ttl = new Date(stored.expiresAt).getTime() - before;
    expect(ttl).toBeGreaterThan(47 * 60 * 60 * 1000);
    expect(ttl).toBeLessThanOrEqual(48 * 60 * 60 * 1000 + 5000);
  });

  it('refuses to invite an email that already has an account', async () => {
    const { app, tokens } = testApp();
    const res = await invite(app, tokens, 'merchant@example.com');
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('EMAIL_EXISTS');
  });

  it('accept creates a verified platform_support account and requires TOTP enrolment', async () => {
    const { app, tokens, sent, repo } = testApp();
    await invite(app, tokens);
    const res = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    });
    expect(res.status).toBe(201);
    expect(res.body.user.role).toBe('platform_support');
    expect(res.body.user.emailVerified).toBe(true);
    expect(res.body.user.totpEnabled).toBe(false);
    expect(res.body.totpEnrolmentRequired).toBe(true);
    expect(res.body.enrolmentToken).toBeTruthy();
    // No full sign-in before enrolment: no session tokens.
    expect(res.body.accessToken).toBeUndefined();
    expect(res.body.refreshToken).toBeUndefined();
    expect(repo.users.get(inviteEmail).passwordHash).toBeTruthy();
    expect(repo.users.get(inviteEmail).passwordHash).not.toBe(strongPassword);
  });

  it('reused, expired, revoked and unknown invite tokens get distinct codes', async () => {
    const { app, tokens, sent, invites } = testApp();
    await invite(app, tokens);
    const body = {
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    };
    const ok = await request(app)
      .post('/api/auth/support/accept-invite')
      .send({ token: sent[0].token, ...body });
    expect(ok.status).toBe(201);
    const reused = await request(app)
      .post('/api/auth/support/accept-invite')
      .send({ token: sent[0].token, ...body });
    expect(reused.status).toBe(400);
    expect(reused.body.error.code).toBe('INVITE_ALREADY_USED');

    // Fresh invite, then force it expired.
    await invite(app, tokens, 'late@example.com');
    const late = [...invites.invites.values()].find((i) => i.email === 'late@example.com');
    late.expiresAt = new Date(Date.now() - 1000);
    const expired = await request(app)
      .post('/api/auth/support/accept-invite')
      .send({ token: sent[1].token, ...body });
    expect(expired.status).toBe(400);
    expect(expired.body.error.code).toBe('INVITE_EXPIRED');

    // Superseded (revoked) invite.
    await invite(app, tokens, 'revoked@example.com');
    await invite(app, tokens, 'revoked@example.com');
    const revoked = await request(app)
      .post('/api/auth/support/accept-invite')
      .send({ token: sent[2].token, ...body });
    expect(revoked.status).toBe(400);
    expect(revoked.body.error.code).toBe('INVITE_REVOKED');

    const unknown = await request(app)
      .post('/api/auth/support/accept-invite')
      .send({ token: 'not-a-real-token', ...body });
    expect(unknown.status).toBe(400);
    expect(unknown.body.error.code).toBe('INVALID_INVITE_TOKEN');
  });

  it('weak password is refused without consuming the token', async () => {
    const { app, tokens, sent } = testApp();
    await invite(app, tokens);
    const weak = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: 'short',
      confirmPassword: 'short',
    });
    expect(weak.status).toBe(400);
    expect(weak.body.error.code).toBe('VALIDATION_ERROR');
    const common = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: 'password123',
      confirmPassword: 'password123',
    });
    expect(common.status).toBe(400);
    const ok = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    });
    expect(ok.status).toBe(201);
  });

  it('accept is refused when the email was registered after the invite', async () => {
    const { app, tokens, sent, repo } = testApp();
    await invite(app, tokens);
    seedUser(repo, { id: 'late-merchant', email: inviteEmail, role: 'merchant' });
    const res = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    });
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('EMAIL_EXISTS');
    expect(repo.users.get(inviteEmail).role).toBe('merchant');
  });

  it('no public support registration endpoint exists', async () => {
    const { app } = testApp();
    const res = await request(app).post('/api/auth/support/register').send({
      name: 'Sneaky',
      email: 'sneaky@example.com',
      password: strongPassword,
      confirmPassword: strongPassword,
    });
    expect(res.status).toBe(404);
  });

  it('login before enrolment returns an enrolment token, enrol+verify enables code login', async () => {
    const { app, tokens, sent, repo } = testApp();
    await invite(app, tokens);
    await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    });

    // Merchant login refuses support accounts (no 2FA bypass).
    const merchantLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: inviteEmail, password: strongPassword });
    expect(merchantLogin.status).toBe(403);
    expect(merchantLogin.body.error.code).toBe('ADMIN_LOGIN_REQUIRED');

    // Correct password alone is not a full sign-in yet (admin login).
    const preEnrol = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: inviteEmail, password: strongPassword });
    expect(preEnrol.status).toBe(200);
    expect(preEnrol.body.totpEnrolmentRequired).toBe(true);
    expect(preEnrol.body.refreshToken).toBeUndefined();
    const enrolmentToken = preEnrol.body.enrolmentToken;

    // The enrolment token is not an access token.
    const me = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${enrolmentToken}`);
    expect(me.status).toBe(401);

    const enrol = await request(app)
      .post('/api/auth/support/2fa/enrol')
      .set('Authorization', `Bearer ${enrolmentToken}`)
      .send({});
    expect(enrol.status).toBe(200);
    expect(enrol.body.otpauthUrl).toContain('otpauth://totp/');
    expect(enrol.body.secret).toBeTruthy();
    // Secret is stored encrypted, never in plain text.
    const stored = repo.users.get(inviteEmail);
    expect(stored.totpPendingSecretEncrypted).toBeTruthy();
    expect(stored.totpPendingSecretEncrypted).not.toContain(enrol.body.secret);
    expect(stored.totpEnabled).toBe(false);

    const wrong = await request(app)
      .post('/api/auth/support/2fa/verify')
      .set('Authorization', `Bearer ${enrolmentToken}`)
      .send({ code: '000000' });
    // 000000 could theoretically be the live code; only assert refusal shape
    // when it is not.
    if (totpCode(enrol.body.secret) !== '000000') {
      expect(wrong.status).toBe(401);
      expect(repo.users.get(inviteEmail).totpEnabled).toBe(false);
    }

    const verify = await request(app)
      .post('/api/auth/support/2fa/verify')
      .set('Authorization', `Bearer ${enrolmentToken}`)
      .send({ code: totpCode(enrol.body.secret) });
    expect(verify.status).toBe(200);
    expect(verify.body.totpEnabled).toBe(true);
    // Same as Super Admin: 8 recovery codes once + full session.
    expect(verify.body.recoveryCodes).toHaveLength(8);
    expect(verify.body.accessToken).toBeTruthy();
    expect(verify.body.refreshToken).toBeTruthy();
    expect(verify.body.twoFactorVerified).toBe(true);
    expect(repo.users.get(inviteEmail).totpEnabled).toBe(true);

    // Now a code is mandatory at login.
    const noCode = await request(app)
      .post('/api/admin/auth/login')
      .send({ email: inviteEmail, password: strongPassword });
    expect(noCode.status).toBe(403);
    expect(noCode.body.error.code).toBe('TWO_FACTOR_REQUIRED');

    const full = await request(app)
      .post('/api/admin/auth/login')
      .send({
        email: inviteEmail,
        password: strongPassword,
        totpCode: totpCode(enrol.body.secret),
      });
    expect(full.status).toBe(200);
    expect(full.body.accessToken).toBeTruthy();
    expect(full.body.refreshToken).toBeTruthy();
    expect(full.body.user.role).toBe('platform_support');
  });

  it('pending list, resend and revoke work for super_admin only', async () => {
    const { app, tokens, sent } = testApp();
    const created = await invite(app, tokens);
    expect(created.status).toBe(201);
    expect(created.body.id).toBeTruthy();
    await invite(app, tokens, 'second@example.com');

    for (const token of [tokens.merchant, tokens.support]) {
      const denied = await request(app)
        .get('/api/admin/support/invites')
        .set('Authorization', `Bearer ${token}`);
      expect(denied.status).toBe(403);
    }
    const anon = await request(app).get('/api/admin/support/invites');
    expect(anon.status).toBe(401);

    const list = await request(app)
      .get('/api/admin/support/invites')
      .set('Authorization', `Bearer ${tokens.admin}`);
    expect(list.status).toBe(200);
    expect(list.body.invites).toHaveLength(2);
    const first = list.body.invites.find((i) => i.email === inviteEmail);
    expect(first.id).toBe(created.body.id);
    expect(first.status).toBe('pending');
    expect(first.sentAt).toBeTruthy();
    expect(first.expiresAt).toBeTruthy();
    expect(first.tokenHash).toBeUndefined();

    // Resend: new id/token, old link revoked, still one pending row.
    const resent = await request(app)
      .post(`/api/admin/support/invites/${first.id}/resend`)
      .set('Authorization', `Bearer ${tokens.admin}`)
      .send({});
    expect(resent.status).toBe(201);
    expect(resent.body.id).not.toBe(first.id);
    expect(sent).toHaveLength(3);
    const oldLink = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[0].token,
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    });
    expect(oldLink.status).toBe(400);
    expect(oldLink.body.error.code).toBe('INVITE_REVOKED');

    const listAfter = await request(app)
      .get('/api/admin/support/invites')
      .set('Authorization', `Bearer ${tokens.admin}`);
    expect(listAfter.body.invites).toHaveLength(2);
    expect(listAfter.body.invites.some((i) => i.id === resent.body.id)).toBe(true);

    // Revoke via DELETE; link dies, row leaves pending list.
    const revoked = await request(app)
      .delete(`/api/admin/support/invites/${resent.body.id}`)
      .set('Authorization', `Bearer ${tokens.admin}`);
    expect(revoked.status).toBe(200);
    expect(revoked.body.status).toBe('revoked');
    const deadLink = await request(app).post('/api/auth/support/accept-invite').send({
      token: sent[2].token,
      name: 'New Support',
      password: strongPassword,
      confirmPassword: strongPassword,
    });
    expect(deadLink.body.error.code).toBe('INVITE_REVOKED');

    // Revoke again / resend revoked / unknown id: distinct refusals.
    const again = await request(app)
      .post(`/api/admin/support/invites/${resent.body.id}/revoke`)
      .set('Authorization', `Bearer ${tokens.admin}`)
      .send({});
    expect(again.status).toBe(409);
    expect(again.body.error.code).toBe('INVITE_REVOKED');
    const resendRevoked = await request(app)
      .post(`/api/admin/support/invites/${resent.body.id}/resend`)
      .set('Authorization', `Bearer ${tokens.admin}`)
      .send({});
    expect(resendRevoked.status).toBe(409);
    const missing = await request(app)
      .delete('/api/admin/support/invites/invite-999')
      .set('Authorization', `Bearer ${tokens.admin}`);
    expect(missing.status).toBe(404);
    expect(missing.body.error.code).toBe('INVITE_NOT_FOUND');

    const finalList = await request(app)
      .get('/api/admin/support/invites')
      .set('Authorization', `Bearer ${tokens.admin}`);
    expect(finalList.body.invites).toHaveLength(1);
    expect(finalList.body.invites[0].email).toBe('second@example.com');
  });

  it('TOTP service round-trips encryption and verifies RFC 6238 codes', () => {
    const secret = generateTotpSecret();
    const encrypted = encryptTotpSecret(secret);
    expect(encrypted).not.toContain(secret);
    expect(decryptTotpSecret(encrypted)).toBe(secret);
    expect(verifyTotpCode(secret, totpCode(secret))).toBe(true);
    expect(verifyTotpCode(secret, '12345')).toBe(false);
    expect(otpauthUri({ secret, account: 'a@b.com', issuer: 'Atrio' })).toContain(
      `secret=${secret}`,
    );
  });
});

describe('Support account deactivation (RA-09)', { timeout: 30000 }, () => {
  const bearer = (token) => ({ Authorization: `Bearer ${token}` });
  const deactivate = (app, token, id) =>
    request(app).post(`/api/admin/support/accounts/${id}/deactivate`).set(bearer(token));

  it('lists support accounts for the super admin only, without secrets', async () => {
    const { app, tokens } = testApp();
    const res = await request(app).get('/api/admin/support/accounts').set(bearer(tokens.admin));
    expect(res.status).toBe(200);
    expect(res.body.accounts.map((a) => a.email)).toEqual(['support@example.com']);
    expect(JSON.stringify(res.body)).not.toContain('passwordHash');
    for (const token of [tokens.merchant, tokens.support]) {
      const refused = await request(app).get('/api/admin/support/accounts').set(bearer(token));
      expect(refused.status).toBe(403);
    }
  });

  it('ends the sessions at once and refuses later sign-ins', async () => {
    const { app, tokens, authService, support } = testApp();
    const session = await authService.signIn(support, {}, { twoFactorVerified: true });
    const status = () => request(app).get('/api/admin/status').set(bearer(session.accessToken));
    expect((await status()).status).toBe(200);

    const res = await deactivate(app, tokens.admin, 'support-1');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('deactivated');
    expect((await status()).status).toBe(401);
    const refreshed = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: session.refreshToken });
    expect(refreshed.status).toBe(401);
    for (const path of ['/api/admin/auth/login', '/api/admin/auth/support-login']) {
      const login = await request(app)
        .post(path)
        .send({ email: 'support@example.com', password: 'correct-horse-42' });
      expect(login.status).toBe(403);
      expect(login.body.error.code).toBe('ACCOUNT_DEACTIVATED');
    }
  });

  it('refuses other roles, unknown ids, repeats and non-super-admins', async () => {
    const { app, tokens } = testApp();
    expect((await deactivate(app, tokens.admin, 'merchant-1')).status).toBe(404);
    expect((await deactivate(app, tokens.admin, 'nobody')).status).toBe(404);
    expect((await deactivate(app, tokens.support, 'support-1')).status).toBe(403);
    expect((await deactivate(app, tokens.admin, 'support-1')).status).toBe(200);
    expect((await deactivate(app, tokens.admin, 'support-1')).status).toBe(409);
  });
});
