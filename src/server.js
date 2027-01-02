require('dotenv').config();
const mongoose = require('mongoose');
const app = require('./app');
const connectDb = require('./config/db');

const port = process.env.PORT || 5000;
const RETRY_MS = 10000;

if (process.env.MONGODB_URI) {
  app.locals.isDatabaseReady = () => mongoose.connection.readyState === 1;
}

// Keep serving while the database is unreachable, so /health can report it and
// requests get a clean error instead of a refused connection.
async function connectWithRetry() {
  try {
    await connectDb();
    const store = app.locals.attemptStore;
    if (store && store.load && process.env.MONGODB_URI) await store.load();
  } catch (err) {
    console.error('MongoDB connection failed, retrying:', err.message);
    globalThis.setTimeout(connectWithRetry, RETRY_MS);
  }
}

app.listen(port, () => console.log(`Accounts service listening on ${port}`));
connectWithRetry();
