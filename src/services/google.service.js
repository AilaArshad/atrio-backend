const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');
const { Buffer } = require('buffer');
const AppError = require('../utils/AppError');

const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URL = 'https://openidconnect.googleapis.com/v1/userinfo';
const GOOGLE_SCOPES = 'openid email profile';

// Google OAuth (RA-03 registration S1-19/S1-20, RA-05 login S1-27..S1-29).
// HTTP goes through an injectable fetch
// implementation so tests mock Google; no live calls in tests.
function createGoogleService({ fetchImpl, clientId, clientSecret, redirectUri } = {}) {
  const doFetch = fetchImpl || ((...args) => globalThis.fetch(...args));
  const config = () => ({
    clientId: clientId || process.env.GOOGLE_CLIENT_ID,
    clientSecret: clientSecret || process.env.GOOGLE_CLIENT_SECRET,
    redirectUri: redirectUri || process.env.GOOGLE_REDIRECT_URI,
  });

  function requireConfig({ needSecret = false } = {}) {
    const cfg = config();
    if (!cfg.clientId || !cfg.redirectUri || (needSecret && !cfg.clientSecret)) {
      throw new AppError(500, 'Google sign-in is not configured', 'GOOGLE_NOT_CONFIGURED');
    }
    return cfg;
  }

  // State carries the terms-acceptance flag and the sign-in mode
  // ('register' | 'login', RA-03/RA-05) from initiation to callback and
  // is HMAC-signed when a secret is available, so neither can be forged
  // or swapped on the callback.
  function signingSecret(cfg) {
    return process.env.JWT_ACCESS_SECRET || cfg.clientSecret || null;
  }

  function encodeState(termsAccepted, cfg, mode) {
    const payload = Buffer.from(
      JSON.stringify({
        termsAccepted: Boolean(termsAccepted),
        mode: mode === 'login' ? 'login' : 'register',
        nonce: crypto.randomUUID(),
      }),
    ).toString('base64url');
    const secret = signingSecret(cfg);
    if (!secret) return payload;
    const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  function decodeState(state) {
    if (!state) return {};
    const [payload, sig] = String(state).split('.');
    const secret = signingSecret(config());
    if (secret) {
      const expected = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
      const valid =
        sig &&
        sig.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
      if (!valid) throw new AppError(400, 'Invalid OAuth state', 'INVALID_OAUTH_STATE');
    }
    try {
      return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch {
      throw new AppError(400, 'Invalid OAuth state', 'INVALID_OAUTH_STATE');
    }
  }

  function getAuthorizationUrl({ termsAccepted, mode } = {}) {
    const cfg = requireConfig();
    const url = new URL(GOOGLE_AUTH_URL);
    url.searchParams.set('client_id', cfg.clientId);
    url.searchParams.set('redirect_uri', cfg.redirectUri);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', GOOGLE_SCOPES);
    url.searchParams.set('state', encodeState(termsAccepted, cfg, mode));
    return url.toString();
  }

  async function googleFetch(url, options) {
    let res;
    try {
      res = await doFetch(url, options);
    } catch {
      throw new AppError(502, 'Google sign-in failed', 'GOOGLE_AUTH_FAILED');
    }
    if (!res || !res.ok) {
      throw new AppError(502, 'Google sign-in failed', 'GOOGLE_AUTH_FAILED');
    }
    try {
      return await res.json();
    } catch {
      throw new AppError(502, 'Google sign-in failed', 'GOOGLE_AUTH_FAILED');
    }
  }

  // Exchange the authorization code for tokens, then fetch the profile.
  // Returns { googleId, email, emailVerified, name }.
  async function fetchProfile(code) {
    const cfg = requireConfig({ needSecret: true });
    const tokenData = await googleFetch(GOOGLE_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: String(code),
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        redirect_uri: cfg.redirectUri,
        grant_type: 'authorization_code',
      }).toString(),
    });
    if (!tokenData.access_token) {
      throw new AppError(502, 'Google sign-in failed', 'GOOGLE_AUTH_FAILED');
    }
    const profile = await googleFetch(GOOGLE_USERINFO_URL, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    if (!profile.sub || !profile.email) {
      throw new AppError(502, 'Google sign-in failed', 'GOOGLE_AUTH_FAILED');
    }
    return {
      googleId: String(profile.sub),
      email: String(profile.email).trim().toLowerCase(),
      emailVerified: profile.email_verified === true || profile.email_verified === 'true',
      name: profile.name ? String(profile.name).trim() : null,
    };
  }

  return { getAuthorizationUrl, fetchProfile, decodeState };
}

module.exports = { createGoogleService, GOOGLE_SCOPES };
