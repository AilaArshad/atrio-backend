const mongoose = require('mongoose');
async function connectDb() {
  if (!process.env.MONGODB_URI) {
    console.warn('MONGODB_URI not set; starting without database');
    return;
  }
  await mongoose.connect(process.env.MONGODB_URI);
  console.log('MongoDB connected');
}
module.exports = connectDb;
