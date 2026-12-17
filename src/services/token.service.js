const jwt = require('jsonwebtoken');

function issueTokens(user) {
  const accessSecret = process.env.JWT_ACCESS_SECRET;
  const refreshSecret = process.env.JWT_REFRESH_SECRET;
  if (!accessSecret || !refreshSecret) {
    const err = new Error('JWT secrets are not configured');
    err.status = 500;
    throw err;
  }
  const payload = {
    sub: String(user._id || user.id),
    role: user.role || 'merchant',
    // Checked against the user record by the auth middleware; a password
    // reset increments the stored version, invalidating older tokens.
    tokenVersion: user.tokenVersion || 0,
  };
  const accessToken = jwt.sign(payload, accessSecret, {
    expiresIn: process.env.ACCESS_TOKEN_TTL || '15m',
  });
  const refreshToken = jwt.sign(payload, refreshSecret, {
    expiresIn: process.env.REFRESH_TOKEN_TTL || '7d',
  });
  return { accessToken, refreshToken, tokenType: 'Bearer' };
}

function verifyAccessToken(token) {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET);
}

function verifyRefreshToken(token) {
  return jwt.verify(token, process.env.JWT_REFRESH_SECRET);
}

// A token is current only if it was issued at the user's present
// tokenVersion. Refresh-token validation must apply the same check when the
// refresh endpoint lands, so pre-reset refresh tokens cannot mint sessions.
function isTokenVersionCurrent(payload, user) {
  return Boolean(payload && user) && (payload.tokenVersion || 0) === (user.tokenVersion || 0);
}

module.exports = { issueTokens, verifyAccessToken, verifyRefreshToken, isTokenVersionCurrent };
