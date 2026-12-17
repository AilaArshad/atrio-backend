const jwt = require('jsonwebtoken');

function issueTokens(user) {
  const accessSecret = process.env.JWT_ACCESS_SECRET;
  const refreshSecret = process.env.JWT_REFRESH_SECRET;
  if (!accessSecret || !refreshSecret) {
    const err = new Error('JWT secrets are not configured');
    err.status = 500;
    throw err;
  }
  const payload = { sub: String(user._id || user.id), role: user.role || 'merchant' };
  const accessToken = jwt.sign(payload, accessSecret, {
    expiresIn: process.env.ACCESS_TOKEN_TTL || '15m',
  });
  const refreshToken = jwt.sign(payload, refreshSecret, {
    expiresIn: process.env.REFRESH_TOKEN_TTL || '7d',
  });
  return { accessToken, refreshToken, tokenType: 'Bearer' };
}

module.exports = { issueTokens };
