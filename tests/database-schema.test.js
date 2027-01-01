const User = require('../src/models/User');
const Session = require('../src/models/Session');
const SupportInvite = require('../src/models/SupportInvite');
const GoogleExchangeCode = require('../src/models/GoogleExchangeCode');

// S1-4 schema audit guard: the indexes docs/database-schema.md promises
// must actually be declared on the models, and no redundant duplicate
// index (e.g. unique + index:true on the same field) may creep back in.
// This inspects the Mongoose schema only; it needs no database.
function indexMap(model) {
  return model.schema.indexes().map(([keys, options]) => ({ keys, options }));
}

function findIndex(model, keys) {
  return indexMap(model).find((entry) => JSON.stringify(entry.keys) === JSON.stringify(keys));
}

describe('Database schema indexes (S1-4)', () => {
  it('users: email and googleId are unique, role and token hashes indexed', () => {
    expect(findIndex(User, { email: 1 }).options.unique).toBe(true);
    const google = findIndex(User, { googleId: 1 });
    expect(google.options.unique).toBe(true);
    // Sparse: local-only accounts have no googleId and must not collide.
    expect(google.options.sparse).toBe(true);
    expect(findIndex(User, { role: 1 })).toBeTruthy();
    for (const field of ['emailVerificationTokenHash', 'passwordResetTokenHash']) {
      const entry = findIndex(User, { [field]: 1 });
      expect(entry).toBeTruthy();
      // Partial: only live tokens are indexed, nulls cost nothing.
      expect(entry.options.partialFilterExpression).toEqual({ [field]: { $type: 'string' } });
    }
  });

  it('sessions: refresh hash unique, owner/family compounds, expiry indexed', () => {
    expect(findIndex(Session, { refreshTokenHash: 1 }).options.unique).toBe(true);
    expect(findIndex(Session, { user: 1, revoked: 1, lastUsedAt: -1 })).toBeTruthy();
    expect(findIndex(Session, { familyId: 1, revoked: 1 })).toBeTruthy();
    const expiry = findIndex(Session, { expiresAt: 1 });
    expect(expiry).toBeTruthy();
    // Never TTL: rotated records must survive for reuse detection.
    expect(expiry.options.expireAfterSeconds).toBeUndefined();
  });

  it('support invites: token hash unique, pending-by-email compound, expiry indexed', () => {
    expect(findIndex(SupportInvite, { tokenHash: 1 }).options.unique).toBe(true);
    expect(findIndex(SupportInvite, { email: 1, usedAt: 1, revokedAt: 1 })).toBeTruthy();
    const expiry = findIndex(SupportInvite, { expiresAt: 1 });
    expect(expiry).toBeTruthy();
    expect(expiry.options.expireAfterSeconds).toBeUndefined();
  });

  it('google exchange codes: code hash unique, expiry is a TTL index', () => {
    expect(findIndex(GoogleExchangeCode, { codeHash: 1 }).options.unique).toBe(true);
    expect(findIndex(GoogleExchangeCode, { user: 1 })).toBeTruthy();
    const expiry = findIndex(GoogleExchangeCode, { expiresAt: 1 });
    expect(expiry).toBeTruthy();
    // TTL (unlike sessions/invites): a dead 5-minute code has no audit or
    // reuse-detection value, so MongoDB deletes it at expiry.
    expect(expiry.options.expireAfterSeconds).toBe(0);
  });

  it('no model declares the same index twice', () => {
    for (const model of [User, Session, SupportInvite, GoogleExchangeCode]) {
      const seen = indexMap(model).map((entry) => JSON.stringify(entry.keys));
      expect(new Set(seen).size).toBe(seen.length);
    }
  });

  it('secret fields stay select:false so queries never load them by default', () => {
    for (const field of [
      'passwordHash',
      'emailVerificationTokenHash',
      'passwordResetTokenHash',
      'totpSecretEncrypted',
      'totpPendingSecretEncrypted',
      'recoveryCodeHashes',
    ]) {
      expect(User.schema.path(field).options.select).toBe(false);
    }
    expect(Session.schema.path('refreshTokenHash').options.select).toBe(false);
    expect(SupportInvite.schema.path('tokenHash').options.select).toBe(false);
    expect(GoogleExchangeCode.schema.path('codeHash').options.select).toBe(false);
  });

  it('roles are the closed Sprint 1 set with merchant as the only default', () => {
    expect(User.schema.path('role').enumValues).toEqual([
      'merchant',
      'super_admin',
      'platform_support',
    ]);
    expect(User.schema.path('role').defaultValue).toBe('merchant');
    expect(SupportInvite.schema.path('role').enumValues).toEqual(['platform_support']);
  });
});
