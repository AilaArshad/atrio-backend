const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Access tokens are short-lived JWTs. Refresh tokens are opaque random
// strings bound to a server-side Session record (S1-34/S1-37, RA-07); only
// their SHA-256 hash is stored, so no refresh signing secret is needed.
// Access tokens also carry the user's tokenVersion: a password reset
// increments the stored version, invalidating tokens issued before it
// (RA-06), which the auth middleware checks against the user record.
function accessSecret() {
  const secret = process.env.JWT_ACCESS_SECRET;
  if (!secret) {
    const err = new Error('JWT secrets are not configured');
    err.status = 500;
    throw err;
  }
  return secret;
}

function issueAccessToken(user, session) {
  const payload = {
    sub: String(user._id || user.id),
    role: user.role || 'merchant',
    type: 'access',
    tokenVersion: user.tokenVersion || 0,
  };
  if (session) {
    payload.sid = String(session._id || session.id);
    payload.familyId = session.familyId;
  }
  return jwt.sign(payload, accessSecret(), {
    expiresIn: process.env.ACCESS_TOKEN_TTL || '15m',
  });
}

function verifyAccessToken(token) {
  const payload = jwt.verify(token, accessSecret());
  if (payload.type && payload.type !== 'access') {
    throw new Error('Not an access token');
  }
  return payload;
}

// Short-lived, single-purpose token handed to a platform-support account
// that has accepted its invite (or signed in) but not yet enrolled TOTP
// 2FA (S1-44..S1-47). It is NOT an access token: verifyAccessToken rejects
// it, and it only authorizes the 2FA enrolment endpoints, so there is no
// full sign-in before enrolment.
function issueEnrolmentToken(user) {
  return jwt.sign(
    {
      sub: String(user._id || user.id),
      role: user.role || 'merchant',
      type: 'totp_enrolment',
      tokenVersion: user.tokenVersion || 0,
    },
    accessSecret(),
    { expiresIn: process.env.TOTP_ENROLMENT_TOKEN_TTL || '30m' },
  );
}

function verifyEnrolmentToken(token) {
  const payload = jwt.verify(token, accessSecret());
  if (payload.type !== 'totp_enrolment') {
    throw new Error('Not an enrolment token');
  }
  return payload;
}

function generateRefreshToken() {
  return crypto.randomBytes(48).toString('base64url');
}

function hashRefreshToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

const TTL_UNITS_MS = { s: 1000, m: 60 * 1000, h: 60 * 60 * 1000, d: 24 * 60 * 60 * 1000 };

// REFRESH_TOKEN_TTL accepts e.g. '7d', '12h', '30m', or a number of seconds.
function refreshTokenTtlMs() {
  const raw = String(process.env.REFRESH_TOKEN_TTL || '7d').trim();
  const match = /^(\d+)([smhd])?$/.exec(raw);
  if (!match) return 7 * TTL_UNITS_MS.d;
  const value = Number(match[1]);
  return match[2] ? value * TTL_UNITS_MS[match[2]] : value * 1000;
}

// Backwards-compatible helper: issues a token pair without a session record.
// Login/Google/refresh in auth.service use the session-bound flow instead,
// so a refresh token from here has no session and cannot be refreshed.
function issueTokens(user, session) {
  return {
    accessToken: issueAccessToken(user, session),
    refreshToken: generateRefreshToken(),
    tokenType: 'Bearer',
  };
}

// A token is current only if it was issued at the user's present
// tokenVersion. Refresh applies the same check via the session record, so
// pre-reset refresh tokens cannot mint sessions.
function isTokenVersionCurrent(payload, user) {
  return Boolean(payload && user) && (payload.tokenVersion || 0) === (user.tokenVersion || 0);
}

module.exports = {
  issueTokens,
  issueAccessToken,
  verifyAccessToken,
  issueEnrolmentToken,
  verifyEnrolmentToken,
  generateRefreshToken,
  hashRefreshToken,
  refreshTokenTtlMs,
  isTokenVersionCurrent,
};
