const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createInMemorySessionRepository } = require('../src/repositories/session.repository');
const { createBreachedPasswordService } = require('../src/services/breachedPassword.service');
const crypto = require('crypto');

function memoryUsers({ createError } = {}) {
  const users = [];
  return {
    async findByEmail(email) {
      return users.find((u) => u.email === email) || null;
    },
    async findById(id) {
      return users.find((u) => u._id === id) || null;
    },
    async create(data) {
      if (createError) throw createError;
      const user = { _id: `u${users.length + 1}`, ...data };
      users.push(user);
      return user;
    },
    async update() {
      return null;
    },
  };
}

function appWith(options = {}) {
  const userRepository = options.userRepository || memoryUsers();
  const sessionRepository = createInMemorySessionRepository();
  const authService = createAuthService({
    userRepository,
    sessionRepository,
    hashPassword: async (p) => `hash:${p}`,
    mailService: { sendVerificationEmail: async () => {} },
    breachChecker: options.breachChecker,
  });
  authService.userRepository = userRepository;
  return createApp({ authService, userRepository, sessionRepository });
}

const body = (over = {}) => ({
  name: 'Rule Test',
  email: 'rules@example.com',
  password: 'Long-Enough-Pass-91',
  confirmPassword: over.password || 'Long-Enough-Pass-91',
  termsAccepted: true,
  ...over,
});
const register = (app, over) => request(app).post('/api/auth/register').send(body(over));

describe('RA-01 registration rules', () => {
  it('refuses a name over 100 characters with a plain 400', async () => {
    const res = await register(appWith(), { name: 'x'.repeat(101) });
    expect(res.status).toBe(400);
    expect(res.body.error.message).toBe('Name must be at most 100 characters');
  });

  it('refuses a password over 72 bytes instead of truncating it', async () => {
    const res = await register(appWith(), { password: 'a1'.repeat(37) });
    expect(res.status).toBe(400);
    expect(res.body.error.message).toContain('at most 72');
  });

  it('refuses a breached password', async () => {
    const res = await register(appWith({ breachChecker: { isBreached: async () => true } }));
    expect(res.status).toBe(400);
    expect(res.body.error.message).toContain('data breach');
  });

  it('answers 409 when the unique email index rejects a simultaneous registration', async () => {
    const duplicate = Object.assign(new Error('E11000 duplicate key'), { code: 11000 });
    const res = await register(
      appWith({ userRepository: memoryUsers({ createError: duplicate }) }),
    );
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('EMAIL_EXISTS');
  });
});

describe('breached-password lookup', () => {
  const password = 'password12345';
  const digest = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();

  it('sends only the 5-character hash prefix and matches the suffix', async () => {
    const urls = [];
    const service = createBreachedPasswordService({
      fetchImpl: async (url) => {
        urls.push(url);
        return { ok: true, text: async () => `${digest.slice(5)}:42\r\nABC:1` };
      },
    });
    expect(await service.isBreached(password)).toBe(true);
    expect(urls[0].endsWith(`/range/${digest.slice(0, 5)}`)).toBe(true);
    expect(urls[0]).not.toContain(digest.slice(5));
  });

  it('fails open when the service is unreachable', async () => {
    const service = createBreachedPasswordService({
      fetchImpl: async () => {
        throw new Error('offline');
      },
      logger: { warn: () => {} },
    });
    expect(await service.isBreached(password)).toBe(false);
  });
});
