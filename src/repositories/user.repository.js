const User = require('../models/User');

// Repository layer: services depend on this interface, tests inject a fake.
function createMongooseUserRepository(model = User) {
  return {
    async findByEmail(email) {
      return model
        .findOne({ email })
        .select(
          '+passwordHash +emailVerificationTokenHash +passwordResetTokenHash +totpSecretEncrypted',
        )
        .lean();
    },
    async findById(id) {
      try {
        return await model.findById(id).select('+totpSecretEncrypted').lean();
      } catch (err) {
        if (err.name === 'CastError') return null;
        throw err;
      }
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
      if (doc) {
        delete doc.passwordHash;
        delete doc.emailVerificationTokenHash;
        delete doc.passwordResetTokenHash;
        delete doc.totpSecretEncrypted;
      }
      return doc;
    },
    async create(data) {
      const doc = await model.create(data);
      const obj = doc.toObject();
      delete obj.passwordHash;
      delete obj.emailVerificationTokenHash;
      delete obj.passwordResetTokenHash;
      delete obj.totpSecretEncrypted;
      return obj;
    },
  };
}

module.exports = { createMongooseUserRepository };
