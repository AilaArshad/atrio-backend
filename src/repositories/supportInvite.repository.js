const SupportInvite = require('../models/SupportInvite');

// Repository layer for support invites (S1-44..S1-47): the auth service
// depends on this interface, tests inject the in-memory implementation.
// claim() is the single-use guard: it succeeds for exactly one caller,
// only while the invite is unused, unrevoked and unexpired.
function createMongooseSupportInviteRepository(model = SupportInvite) {
  return {
    async create(data) {
      const doc = await model.create(data);
      const obj = doc.toObject();
      delete obj.tokenHash;
      return obj;
    },
    async findByTokenHash(hash) {
      return model.findOne({ tokenHash: hash }).select('+tokenHash').lean();
    },
    async findById(id) {
      try {
        return await model.findById(id).lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    // Pending = unused, unrevoked and not yet expired (newest first).
    async listPending(now) {
      return model
        .find({ usedAt: null, revokedAt: null, expiresAt: { $gt: now } })
        .sort({ createdAt: -1 })
        .lean();
    },
    // Atomic revoke: only an unused, unrevoked invite can be revoked.
    async revokeById(id, now) {
      try {
        return await model
          .findOneAndUpdate(
            { _id: id, usedAt: null, revokedAt: null },
            { $set: { revokedAt: now } },
            { new: true },
          )
          .lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    // A fresh invite for an email supersedes any still-pending one.
    async revokePendingForEmail(email, now) {
      await model.updateMany(
        { email, usedAt: null, revokedAt: null },
        { $set: { revokedAt: now } },
      );
    },
    async claim(id, now) {
      try {
        return await model
          .findOneAndUpdate(
            { _id: id, usedAt: null, revokedAt: null, expiresAt: { $gt: now } },
            { $set: { usedAt: now } },
            { new: true },
          )
          .lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
  };
}

// Standalone fallback (tests, no-DB dev), same pattern as the in-memory
// session repository. Production wiring injects the Mongoose repository.
function createInMemorySupportInviteRepository() {
  const invites = new Map();
  let sequence = 0;
  return {
    invites,
    async create(data) {
      sequence += 1;
      const invite = {
        _id: `invite-${sequence}`,
        usedAt: null,
        revokedAt: null,
        createdAt: new Date(),
        updatedAt: new Date(),
        ...data,
      };
      invites.set(invite._id, invite);
      const rest = { ...invite };
      delete rest.tokenHash;
      return rest;
    },
    async findByTokenHash(hash) {
      return [...invites.values()].find((invite) => invite.tokenHash === hash) || null;
    },
    async findById(id) {
      return invites.get(String(id)) || null;
    },
    async listPending(now) {
      return [...invites.values()]
        .filter(
          (invite) =>
            !invite.usedAt &&
            !invite.revokedAt &&
            new Date(invite.expiresAt).getTime() > now.getTime(),
        )
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    },
    async revokeById(id, now) {
      const invite = invites.get(String(id));
      if (!invite || invite.usedAt || invite.revokedAt) return null;
      invite.revokedAt = now;
      invite.updatedAt = now;
      return invite;
    },
    async revokePendingForEmail(email, now) {
      for (const invite of invites.values()) {
        if (invite.email === email && !invite.usedAt && !invite.revokedAt) {
          invite.revokedAt = now;
        }
      }
    },
    async claim(id, now) {
      const invite = invites.get(id);
      if (!invite || invite.usedAt || invite.revokedAt) return null;
      if (new Date(invite.expiresAt).getTime() <= now.getTime()) return null;
      invite.usedAt = now;
      return invite;
    },
  };
}

module.exports = {
  createMongooseSupportInviteRepository,
  createInMemorySupportInviteRepository,
};
