const User = require('../models/User');

// Repository layer: services depend on this interface, tests inject a fake.
function createMongooseUserRepository(model = User) {
  return {
    async findByEmail(email) {
      return model.findOne({ email }).select('+passwordHash +emailVerificationTokenHash').lean();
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
    async update(id, data) {
      const doc = await model.findByIdAndUpdate(id, data, { new: true }).lean();
      if (doc) delete doc.passwordHash;
      return doc;
    },
    async create(data) {
      const doc = await model.create(data);
      const obj = doc.toObject();
      delete obj.passwordHash;
      return obj;
    },
  };
}

module.exports = { createMongooseUserRepository };
