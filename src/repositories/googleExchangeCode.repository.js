const GoogleExchangeCode = require('../models/GoogleExchangeCode');

// Repository layer for Google exchange codes (RA-03): the auth service
// depends on this interface, tests inject the in-memory implementation.
// claimByCodeHash() is the single-use guard: it succeeds for exactly one
// caller, only while the code is unused and unexpired, so concurrent or
// replayed exchanges of the same code cannot both mint tokens.
function createMongooseGoogleExchangeCodeRepository(model = GoogleExchangeCode) {
  return {
    async create(data) {
      const doc = await model.create(data);
      const obj = doc.toObject();
      delete obj.codeHash;
      return obj;
    },
    async claimByCodeHash(hash, now) {
      return model
        .findOneAndUpdate(
          { codeHash: hash, usedAt: null, expiresAt: { $gt: now } },
          { $set: { usedAt: now } },
          { new: true },
        )
        .lean();
    },
  };
}

// Standalone fallback (tests, no-DB dev), same pattern as the in-memory
// session/support-invite repositories. Production wiring injects the
// Mongoose repository.
function createInMemoryGoogleExchangeCodeRepository() {
  const codes = new Map();
  let sequence = 0;
  return {
    codes,
    async create(data) {
      sequence += 1;
      const record = {
        _id: `google-exchange-${sequence}`,
        usedAt: null,
        createdAt: new Date(),
        updatedAt: new Date(),
        ...data,
      };
      codes.set(record._id, record);
      const rest = { ...record };
      delete rest.codeHash;
      return rest;
    },
    async claimByCodeHash(hash, now) {
      const record = [...codes.values()].find((entry) => entry.codeHash === hash) || null;
      if (!record || record.usedAt) return null;
      if (new Date(record.expiresAt).getTime() <= now.getTime()) return null;
      record.usedAt = now;
      record.updatedAt = now;
      return record;
    },
  };
}

module.exports = {
  createMongooseGoogleExchangeCodeRepository,
  createInMemoryGoogleExchangeCodeRepository,
};
