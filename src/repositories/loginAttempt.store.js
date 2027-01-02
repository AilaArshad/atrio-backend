// A Map that mirrors the lockout counters into MongoDB. Reads stay in memory, so
// the limiter keeps its synchronous interface; writes are sent in the background.
const LoginAttempt = require('../models/LoginAttempt');

function createPersistentAttemptStore({ model = LoginAttempt, logger = console } = {}) {
  const store = new Map();
  const remove = store.delete.bind(store);
  const report = (err) => logger.error('Login-attempt persistence failed:', err.message);

  store.save = (key, entry) => {
    const { failures, lockoutLevel, lockedUntil } = entry;
    return Promise.resolve(
      model.updateOne(
        { key },
        { $set: { failures, lockoutLevel, lockedUntil, updatedAt: new Date() } },
        { upsert: true },
      ),
    ).catch(report);
  };

  store.delete = (key) => {
    const existed = remove(key);
    if (existed) Promise.resolve(model.deleteOne({ key })).catch(report);
    return existed;
  };

  // Called once the database is connected.
  store.load = async () => {
    for (const doc of await model.find().lean()) {
      store.set(doc.key, {
        failures: doc.failures,
        lockoutLevel: doc.lockoutLevel,
        lockedUntil: doc.lockedUntil,
      });
    }
  };

  return store;
}

module.exports = { createPersistentAttemptStore };
