const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');

function setup(sendVerificationEmail) {
  const users = [];
  const errors = [];
  const userRepository = {
    findByEmail: async (email) => users.find((u) => u.email === email) || null,
    findById: async (id) => users.find((u) => u._id === id) || null,
    create: async (data) => {
      const user = { _id: 'u1', ...data };
      users.push(user);
      return user;
    },
    update: async () => null,
  };
  const authService = createAuthService({
    userRepository,
    hashPassword: async () => 'hash',
    mailService: { sendVerificationEmail },
    logger: { error: (...args) => errors.push(args.join(' ')), warn: () => {} },
  });
  const register = () =>
    request(createApp({ authService, userRepository })).post('/api/auth/register').send({
      name: 'Retry Test',
      email: 'retry@example.com',
      password: 'Long-Enough-Pass-91',
      confirmPassword: 'Long-Enough-Pass-91',
      termsAccepted: true,
    });
  return { register, users, errors };
}

describe('RA-02 verification email retry', () => {
  it('retries once and succeeds on the second attempt', async () => {
    let calls = 0;
    const { register, errors } = setup(async () => {
      calls += 1;
      if (calls === 1) throw new Error('Brevo send failed with status 500');
      return { sent: true };
    });
    expect((await register()).status).toBe(201);
    expect(calls).toBe(2);
    expect(errors).toHaveLength(1);
  });

  it('gives up after two attempts, logs it and keeps the account', async () => {
    let calls = 0;
    const { register, users, errors } = setup(async () => {
      calls += 1;
      throw new Error('Brevo send failed with status 500');
    });
    expect((await register()).status).toBe(201);
    expect(calls).toBe(2);
    expect(users).toHaveLength(1);
    expect(errors.join(' ')).toContain('giving up after retry');
  });

  it('does not retry when mail is not configured', async () => {
    let calls = 0;
    const { register } = setup(async () => {
      calls += 1;
      return { skipped: true };
    });
    await register();
    expect(calls).toBe(1);
  });
});
