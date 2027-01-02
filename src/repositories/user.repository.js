const User = require('../models/User');

// Fields hidden by select:false that internal flows need explicitly.
// TOTP secret fields are encrypted at rest and recovery codes hashed, but
// they still never leave the service layer (update/create strip them).
const SECRET_FIELDS =
  '+passwordHash +emailVerificationTokenHash +passwordResetTokenHash ' +
  '+totpSecretEncrypted +totpPendingSecretEncrypted +recoveryCodeHashes';

function stripSecrets(doc) {
  if (!doc) return doc;
  delete doc.passwordHash;
  delete doc.emailVerificationTokenHash;
  delete doc.passwordResetTokenHash;
  delete doc.totpSecretEncrypted;
  delete doc.totpPendingSecretEncrypted;
  delete doc.recoveryCodeHashes;
  return doc;
}

// Repository layer: services depend on this interface, tests inject a fake.
function createMongooseUserRepository(model = User) {
  return {
    async findByEmail(email) {
      return model.findOne({ email }).select(SECRET_FIELDS).lean();
    },
    async findById(id) {
      try {
        return await model.findById(id).lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    // Like findById but including the encrypted TOTP fields, for the admin
    // 2FA enrolment flow. Normal request handling uses findById, which
    // never loads secrets.
    async findByIdWithTotp(id) {
      try {
        return await model.findById(id).select(SECRET_FIELDS).lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
    },
    async findByRole(role) {
      return model.findOne({ role }).lean();
    },
    async listByRole(role) {
      return model.find({ role }).sort({ createdAt: -1 }).lean();
    },
    async findByGoogleId(googleId) {
      return model.findOne({ googleId }).lean();
    },
    async findByVerificationTokenHash(hash) {
      return model
        .findOne({ emailVerificationTokenHash: hash })
        .select('+emailVerificationTokenHash')
        .lean();
    },
    async findByPasswordResetTokenHash(hash) {
      return model
        .findOne({ passwordResetTokenHash: hash })
        .select('+passwordResetTokenHash')
        .lean();
    },
    async update(id, data) {
      let doc;
      try {
        doc = await model.findByIdAndUpdate(id, data, { new: true }).lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
      return stripSecrets(doc);
    },
    async create(data) {
      const doc = await model.create(data);
      return stripSecrets(doc.toObject());
    },
  };
}

module.exports = { createMongooseUserRepository };
