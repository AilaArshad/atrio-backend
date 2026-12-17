const crypto = require('crypto');
const { Buffer } = require('buffer');
const { URLSearchParams } = require('url');
const AppError = require('../utils/AppError');

// TOTP two-factor authentication (RFC 6238, HMAC-SHA1, 30s step, 6 digits),
// mandatory for super_admin / platform_support accounts (D-09, S1-49..S1-51).
// Implemented on Node's built-in crypto only — no extra dependency.
//
// The per-user TOTP secret is stored encrypted with AES-256-GCM under the
// TOTP_ENCRYPTION_KEY environment variable (never in code or the database in
// plaintext). Accepted key forms: 64 hex chars, base64/base64url decoding to
// 32 bytes, or any other passphrase (derived with SHA-256). Encrypted values
// are stored as `v1:<iv>:<authTag>:<ciphertext>` (base64url parts).

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP_SECONDS = 30;
const DIGITS = 6;

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(secret) {
  const clean = String(secret || '')
    .toUpperCase()
    .replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of clean) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) throw new Error('Invalid base32 TOTP secret');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

// 160-bit secret, base32 — the form authenticator apps expect.
function generateSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

function hotp(secret, counter, digits = DIGITS) {
  const key = Buffer.isBuffer(secret) ? secret : base32Decode(secret);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, '0');
}

function counterFor(nowMs, stepSeconds = STEP_SECONDS) {
  return Math.floor(nowMs / 1000 / stepSeconds);
}

function generateCode(
  secret,
  { now = Date.now(), stepSeconds = STEP_SECONDS, digits = DIGITS } = {},
) {
  return hotp(secret, counterFor(now, stepSeconds), digits);
}

// Accepts the current step plus/minus `window` steps for clock drift.
// Comparison is constant-time; malformed codes never match.
function verifyCode(
  secret,
  code,
  { now = Date.now(), stepSeconds = STEP_SECONDS, digits = DIGITS, window = 1 } = {},
) {
  const presented = String(code || '').trim();
  if (!new RegExp(`^\\d{${digits}}$`).test(presented)) return false;
  let key;
  try {
    key = Buffer.isBuffer(secret) ? secret : base32Decode(secret);
  } catch {
    return false;
  }
  const counter = counterFor(now, stepSeconds);
  let matched = false;
  for (let drift = -window; drift <= window; drift += 1) {
    const expected = hotp(key, counter + drift, digits);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(presented))) matched = true;
  }
  return matched;
}

function encryptionKey(rawKey = process.env.TOTP_ENCRYPTION_KEY) {
  const raw = String(rawKey || '').trim();
  if (!raw) {
    throw new AppError(500, 'Two-factor authentication is not configured', 'TOTP_NOT_CONFIGURED');
  }
  if (/^[0-9a-fA-F]{64}$/.test(raw)) return Buffer.from(raw, 'hex');
  const decoded = Buffer.from(raw, 'base64');
  if (
    decoded.length === 32 &&
    decoded.toString('base64').replace(/=+$/, '') === raw.replace(/=+$/, '')
  ) {
    return decoded;
  }
  const decodedUrl = Buffer.from(raw, 'base64url');
  if (decodedUrl.length === 32) return decodedUrl;
  return crypto.createHash('sha256').update(raw).digest();
}

function encryptSecret(secret, rawKey) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(rawKey), iv);
  const ciphertext = Buffer.concat([cipher.update(String(secret), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [
    'v1',
    iv.toString('base64url'),
    tag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join(':');
}

function decryptSecret(encrypted, rawKey) {
  const parts = String(encrypted || '').split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new AppError(500, 'Two-factor authentication is not configured', 'TOTP_NOT_CONFIGURED');
  }
  const [, iv, tag, ciphertext] = parts;
  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      encryptionKey(rawKey),
      Buffer.from(iv, 'base64url'),
    );
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError(500, 'Two-factor authentication is not configured', 'TOTP_NOT_CONFIGURED');
  }
}

function otpauthUrl({ secret, account, issuer = 'Atrio' }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(DIGITS),
    period: String(STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

// Injectable wrapper so services/tests can supply a fixed key or clock.
function createTotpService({ encryptionKey: rawKey, now } = {}) {
  const nowMs = () => (now ? new Date(now()).getTime() : Date.now());
  return {
    generateSecret,
    generateCode: (secret) => generateCode(secret, { now: nowMs() }),
    verifyCode: (secret, code) => verifyCode(secret, code, { now: nowMs() }),
    encryptSecret: (secret) => encryptSecret(secret, rawKey),
    decryptSecret: (encrypted) => decryptSecret(encrypted, rawKey),
    otpauthUrl,
  };
}

module.exports = {
  createTotpService,
  generateSecret,
  generateCode,
  verifyCode,
  encryptSecret,
  decryptSecret,
  otpauthUrl,
  base32Encode,
  base32Decode,
};
