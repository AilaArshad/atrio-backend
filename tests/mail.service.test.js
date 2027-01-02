const { createMailService } = require('../src/services/mail.service');

// S1-7 mail interface: every outcome (skipped / sent / failed) for every
// message type, with the Brevo HTTP call mocked. No network, no real key.
const CONFIGURED = {
  BREVO_API_KEY: 'test-key-not-real',
  BREVO_SENDER_EMAIL: 'no-reply@example.com',
  FRONTEND_URL: 'https://app.example.com/',
  ADMIN_URL: 'https://admin.example.com/',
};

function fakeLogger() {
  return { warn: vi.fn(), error: vi.fn(), log: vi.fn() };
}

function okFetch() {
  return vi.fn(async () => ({ ok: true, status: 201 }));
}

function statusFetch(status) {
  return vi.fn(async () => ({ ok: false, status }));
}

function throwingFetch() {
  return vi.fn(async () => {
    throw new Error('network down');
  });
}

const MESSAGES = [
  ['sendVerificationEmail', { to: 'a@example.com', name: 'A', token: 'tok-verify' }],
  ['sendPasswordResetEmail', { to: 'a@example.com', name: 'A', token: 'tok-reset' }],
  ['sendSupportInviteEmail', { to: 'a@example.com', name: 'A', token: 'tok-invite' }],
];

describe('Mail service interface (S1-7)', () => {
  it.each(MESSAGES)('%s skips without calling Brevo when unconfigured', async (method, args) => {
    for (const env of [{}, { BREVO_API_KEY: 'k' }, { BREVO_SENDER_EMAIL: 's@example.com' }]) {
      const fetchImpl = okFetch();
      const logger = fakeLogger();
      const mail = createMailService({ fetchImpl, env, logger });
      await expect(mail[method](args)).resolves.toEqual({ skipped: true });
      expect(fetchImpl).not.toHaveBeenCalled();
      expect(logger.warn).toHaveBeenCalledOnce();
    }
  });

  it.each(MESSAGES)('%s reports sent on a Brevo 2xx', async (method, args) => {
    const fetchImpl = okFetch();
    const mail = createMailService({ fetchImpl, env: CONFIGURED, logger: fakeLogger() });
    await expect(mail[method](args)).resolves.toEqual({ sent: true });
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it('posts the Brevo payload shape with the api-key header', async () => {
    const fetchImpl = okFetch();
    const mail = createMailService({ fetchImpl, env: CONFIGURED, logger: fakeLogger() });
    await mail.sendVerificationEmail({ to: 'a@example.com', name: 'A', token: 'tok-verify' });

    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe('https://api.brevo.com/v3/smtp/email');
    expect(init.method).toBe('POST');
    expect(init.headers['api-key']).toBe('test-key-not-real');
    expect(init.headers['content-type']).toBe('application/json');
    const body = JSON.parse(init.body);
    expect(body.sender).toEqual({ name: 'Atrio', email: 'no-reply@example.com' });
    expect(body.to).toEqual([{ email: 'a@example.com', name: 'A' }]);
    expect(body.subject).toMatch(/verify/i);
    // No BACKEND_URL/GOOGLE_REDIRECT_URI configured: falls back to FRONTEND_URL host; trailing slash must not double up.
    expect(body.textContent).toContain(
      'https://app.example.com/api/auth/verify-email?token=tok-verify',
    );
    expect(body.htmlContent).toContain(
      'https://app.example.com/api/auth/verify-email?token=tok-verify',
    );
  });

  it('builds reset and invite links on the right base URL', async () => {
    const fetchImpl = okFetch();
    const mail = createMailService({ fetchImpl, env: CONFIGURED, logger: fakeLogger() });
    await mail.sendPasswordResetEmail({ to: 'a@example.com', token: 'tok-reset' });
    await mail.sendSupportInviteEmail({ to: 'a@example.com', token: 'tok-invite' });

    const resetBody = JSON.parse(fetchImpl.mock.calls[0][1].body);
    expect(resetBody.textContent).toContain(
      'https://app.example.com/reset-password?token=tok-reset',
    );
    const inviteBody = JSON.parse(fetchImpl.mock.calls[1][1].body);
    // Invites land on the admin app, not the merchant frontend.
    expect(inviteBody.textContent).toContain(
      'https://admin.example.com/support/accept-invite?token=tok-invite',
    );
    expect(inviteBody.subject).toMatch(/invited/i);
  });

  it('falls back to EMAIL_FROM and to FRONTEND_URL for invites', async () => {
    const fetchImpl = okFetch();
    const env = {
      BREVO_API_KEY: 'k',
      EMAIL_FROM: 'fallback@example.com',
      FRONTEND_URL: 'https://app.example.com',
    };
    const mail = createMailService({ fetchImpl, env, logger: fakeLogger() });
    await expect(mail.sendSupportInviteEmail({ to: 'a@example.com', token: 't' })).resolves.toEqual(
      { sent: true },
    );
    const body = JSON.parse(fetchImpl.mock.calls[0][1].body);
    expect(body.sender.email).toBe('fallback@example.com');
    expect(body.textContent).toContain('https://app.example.com/support/accept-invite?token=t');
  });

  it('verification throws on a Brevo error status so the caller can log/resend', async () => {
    const mail = createMailService({
      fetchImpl: statusFetch(401),
      env: CONFIGURED,
      logger: fakeLogger(),
    });
    await expect(mail.sendVerificationEmail({ to: 'a@example.com', token: 't' })).rejects.toThrow(
      'Brevo send failed with status 401',
    );
  });

  it('verification throws on a network failure', async () => {
    const mail = createMailService({
      fetchImpl: throwingFetch(),
      env: CONFIGURED,
      logger: fakeLogger(),
    });
    await expect(mail.sendVerificationEmail({ to: 'a@example.com', token: 't' })).rejects.toThrow(
      'network down',
    );
  });

  it.each([
    ['sendPasswordResetEmail', { to: 'a@example.com', token: 't' }],
    ['sendSupportInviteEmail', { to: 'a@example.com', token: 't' }],
  ])('%s swallows a Brevo error status as { failed: true }', async (method, args) => {
    const logger = fakeLogger();
    const mail = createMailService({ fetchImpl: statusFetch(503), env: CONFIGURED, logger });
    await expect(mail[method](args)).resolves.toEqual({ failed: true });
    expect(logger.error).toHaveBeenCalledOnce();
  });

  it.each([
    ['sendPasswordResetEmail', { to: 'a@example.com', token: 't' }],
    ['sendSupportInviteEmail', { to: 'a@example.com', token: 't' }],
  ])('%s swallows a network failure as { failed: true }', async (method, args) => {
    const logger = fakeLogger();
    const mail = createMailService({ fetchImpl: throwingFetch(), env: CONFIGURED, logger });
    await expect(mail[method](args)).resolves.toEqual({ failed: true });
    expect(logger.error).toHaveBeenCalledOnce();
  });

  it('verification link uses BACKEND_URL, else GOOGLE_REDIRECT_URI origin', async () => {
    const fetchImpl = okFetch();
    const mail = createMailService({
      fetchImpl,
      env: { ...CONFIGURED, BACKEND_URL: 'https://api.example.com/' },
      logger: fakeLogger(),
    });
    await mail.sendVerificationEmail({ to: 'a@example.com', name: 'A', token: 'tok' });
    expect(JSON.parse(fetchImpl.mock.calls[0][1].body).textContent).toContain(
      'https://api.example.com/api/auth/verify-email?token=tok',
    );
    const fetch2 = okFetch();
    const mail2 = createMailService({
      fetchImpl: fetch2,
      env: {
        ...CONFIGURED,
        GOOGLE_REDIRECT_URI: 'https://api2.example.com/api/auth/google/callback',
      },
      logger: fakeLogger(),
    });
    await mail2.sendVerificationEmail({ to: 'a@example.com', name: 'A', token: 'tok' });
    expect(JSON.parse(fetch2.mock.calls[0][1].body).textContent).toContain(
      'https://api2.example.com/api/auth/verify-email?token=tok',
    );
  });

  it('all templates are branded, signed, and escape the name', async () => {
    const fetchImpl = okFetch();
    const mail = createMailService({ fetchImpl, env: CONFIGURED, logger: fakeLogger() });
    const evil = '<script>alert(1)</script>';
    await mail.sendVerificationEmail({ to: 'a@example.com', name: evil, token: 't' });
    await mail.sendPasswordResetEmail({ to: 'a@example.com', name: evil, token: 't' });
    await mail.sendSupportInviteEmail({ to: 'a@example.com', name: evil, token: 't' });
    await mail.sendWelcomeEmail({ to: 'a@example.com', name: evil });
    expect(fetchImpl).toHaveBeenCalledTimes(4);
    for (const call of fetchImpl.mock.calls) {
      const body = JSON.parse(call[1].body);
      expect(body.htmlContent).toContain(
        '<img src="https://app.example.com/assets/atrio-logo.png" width="160" alt="Atrio"',
      );
      expect(body.htmlContent).not.toContain('<svg');
      expect(body.htmlContent).toContain('#5f7d63');
      expect(body.htmlContent).not.toContain('#9E2A2B');
      expect(body.htmlContent).toContain('prefers-color-scheme:dark');
      expect(body.htmlContent).toContain('Team Atrio');
      expect(body.htmlContent).toContain('AI E-Commerce Store Builder');
      expect(body.htmlContent).not.toContain('<script>alert(1)</script>');
      expect(body.htmlContent).toContain('&lt;script&gt;');
      expect(body.textContent).toContain('Team Atrio');
      expect(body.textContent).toContain('Warm regards');
    }
  });
});
