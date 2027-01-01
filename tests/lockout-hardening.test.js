const request = require('supertest');
const { createApp } = require('../src/app');
const { createAuthService } = require('../src/services/auth.service');
const { createLoginAttemptService } = require('../src/services/loginAttempt.service');
const { createPersistentAttemptStore } = require('../src/repositories/loginAttempt.store');

function fakeModel() {
  const docs = new Map();
  return {
    docs,
    updateOne: async ({ key }, { $set }) => docs.set(key, { key, ...$set }),
    deleteOne: async ({ key }) => docs.delete(key),
    find: () => ({ lean: async () => [...docs.values()] }),
  };
}

describe('RA-08 lockout hardening', () => {
  it('keeps a lockout after a restart', async () => {
    const model = fakeModel();
    const before = createLoginAttemptService({ store: createPersistentAttemptStore({ model }) });
    for (let i = 0; i < 5; i += 1) before.recordFailure('a@example.com', '1.1.1.1');

    const store = createPersistentAttemptStore({ model });
    await store.load();
    const after = createLoginAttemptService({ store });
    expect(after.check('a@example.com', '1.1.1.1').locked).toBe(true);
    after.recordSuccess('a@example.com', '1.1.1.1');
    expect(model.docs.size).toBe(0);
  });

  it('does a password comparison for unknown emails too', async () => {
    let compared = 0;
    const authService = createAuthService({
      userRepository: { findByEmail: async () => null },
      hashPassword: async () => 'dummy',
      comparePassword: async () => {
        compared += 1;
        return true;
      },
    });
    const res = await request(createApp({ authService }))
      .post('/api/auth/login')
      .send({ email: 'nobody@example.com', password: 'whatever-123' });
    expect(res.status).toBe(401);
    expect(compared).toBe(1);
  });

  it('ignores X-Forwarded-For when reached directly in development', async () => {
    const original = process.env.NODE_ENV;
    process.env.NODE_ENV = 'development';
    try {
      const authService = createAuthService({
        userRepository: { findByEmail: async () => null },
        comparePassword: async () => false,
        hashPassword: async () => 'dummy',
      });
      const app = createApp({ authService });
      let last;
      for (let i = 0; i < 5; i += 1) {
        last = await request(app)
          .post('/api/auth/login')
          .set('X-Forwarded-For', `10.0.0.${i}`)
          .send({ email: 'x@example.com', password: 'whatever-123' });
      }
      expect(last.status).toBe(429);
    } finally {
      process.env.NODE_ENV = original;
    }
  });
});
