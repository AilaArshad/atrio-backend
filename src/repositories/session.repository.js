const Session = require('../models/Session');

// Repository layer: services depend on this interface, tests inject a fake
// (createInMemorySessionRepository below follows the same interface).
//
// Interface:
//   create(data)                          -> session
//   findByRefreshTokenHash(hash)          -> session | null
//   findById(id)                          -> session | null
//   update(id, data)                      -> session | null
//   revokeIfActive(id, data)              -> session | null (null if already revoked)
//   revokeFamily(familyId, data)          -> number of sessions newly revoked
//   revokeAllForUser(userId, data)        -> number of sessions newly revoked
//   listActiveForUser(userId, now)        -> active (not revoked, not expired)
//                                            sessions, most recently used first
// A family ends when it is logged out or revoked. Rotation does not end it.
const ENDED_REASONS = ['logout', 'session_revoked', 'reuse_detected', 'password_reset'];

function createMongooseSessionRepository(model = Session) {
  return {
    async isFamilyEnded(familyId) {
      return Boolean(await model.exists({ familyId, revokedReason: { $in: ENDED_REASONS } }));
    },
    async create(data) {
      const doc = await model.create(data);
      return doc.toObject();
    },
    async findByRefreshTokenHash(hash) {
      return model.findOne({ refreshTokenHash: hash }).select('+refreshTokenHash').lean();
    },
    async findById(id) {
      try {
        return await model.findById(id).select('+refreshTokenHash').lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    async update(id, data) {
      try {
        return await model
          .findByIdAndUpdate(id, data, { new: true })
          .select('+refreshTokenHash')
          .lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    // Atomic claim used by rotation: only the first caller to rotate a
    // still-active session succeeds, so concurrent refreshes of the same
    // token cannot both mint new tokens.
    async revokeIfActive(id, data) {
      try {
        return await model
          .findOneAndUpdate({ _id: id, revoked: false }, data, { new: true })
          .select('+refreshTokenHash')
          .lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    async revokeFamily(familyId, data) {
      const result = await model.updateMany({ familyId, revoked: false }, { $set: data });
      return result.modifiedCount || 0;
    },
    // Sign out everywhere (password reset, RA-06): revoke every still-active
    // session belonging to the user, across all families/devices.
    async revokeAllForUser(userId, data) {
      const result = await model.updateMany({ user: userId, revoked: false }, { $set: data });
      return result.modifiedCount || 0;
    },
    // Active sessions for the sessions list (S1-35): one record per session
    // family, because rotation revokes the previous record in the family.
    // refreshTokenHash stays hidden (select: false on the schema).
    async listActiveForUser(userId, now = new Date()) {
      return model
        .find({ user: userId, revoked: false, expiresAt: { $gt: now } })
        .sort({ lastUsedAt: -1, createdAt: -1 })
        .lean();
    },
  };
}

// In-memory implementation of the same interface. Used by tests, and as the
// auth service fallback when no session repository is injected (the routes
// always inject the Mongoose repository in production).
function createInMemorySessionRepository() {
  const sessions = new Map();
  let counter = 0;
  return {
    sessions,
    async isFamilyEnded(familyId) {
      return [...sessions.values()].some(
        (s) => s.familyId === familyId && ENDED_REASONS.includes(s.revokedReason),
      );
    },
    async create(data) {
      counter += 1;
      const now = new Date();
      const session = {
        _id: `session-${counter}`,
        revoked: false,
        revokedAt: null,
        revokedReason: null,
        replacedBySessionId: null,
        userAgent: null,
        ip: null,
        createdAt: now,
        updatedAt: now,
        ...data,
      };
      sessions.set(session._id, session);
      return session;
    },
    async findByRefreshTokenHash(hash) {
      return [...sessions.values()].find((s) => s.refreshTokenHash === hash) || null;
    },
    async findById(id) {
      return sessions.get(String(id)) || null;
    },
    async update(id, data) {
      const session = sessions.get(String(id));
      if (!session) return null;
      Object.assign(session, data, { updatedAt: new Date() });
      return session;
    },
    async revokeIfActive(id, data) {
      const session = sessions.get(String(id));
      if (!session || session.revoked) return null;
      Object.assign(session, data, { updatedAt: new Date() });
      return session;
    },
    async revokeFamily(familyId, data) {
      let count = 0;
      for (const session of sessions.values()) {
        if (session.familyId === familyId && !session.revoked) {
          Object.assign(session, data, { updatedAt: new Date() });
          count += 1;
        }
      }
      return count;
    },
    async revokeAllForUser(userId, data) {
      let count = 0;
      for (const session of sessions.values()) {
        if (String(session.user) === String(userId) && !session.revoked) {
          Object.assign(session, data, { updatedAt: new Date() });
          count += 1;
        }
      }
      return count;
    },
    async listActiveForUser(userId, now = new Date()) {
      return [...sessions.values()]
        .filter(
          (s) =>
            String(s.user) === String(userId) &&
            !s.revoked &&
            new Date(s.expiresAt).getTime() > now.getTime(),
        )
        .sort(
          (a, b) => new Date(b.lastUsedAt || b.createdAt) - new Date(a.lastUsedAt || a.createdAt),
        );
    },
  };
}

module.exports = { createMongooseSessionRepository, createInMemorySessionRepository };
