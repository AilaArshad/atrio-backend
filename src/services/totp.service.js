const crypto = require('crypto');
const { Buffer } = require('buffer');
const { URLSearchParams } = require('url');
const AppError = require('../utils/AppError');

// Shared TOTP 2FA service (S1-44..S1-47, D-09): RFC 6238 time-based
// one-time passwords (HMAC-SHA1, 30s step, 6 digits) implemented on Node
// crypto so admin (Super Admin) and platform-support enrolment share one
// implementation with no extra dependency. The per-user secret is never
// stored in plain text: it is encrypted with AES-256-GCM under the
// TOTP_ENCRYPTION_KEY env var (32 bytes, base64 or hex) before it reaches
// the user record, and only decrypted in memory to verify a code.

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
    if (index === -1) throw new Error('Invalid base32 secret');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

// RFC 4226 HOTP / RFC 6238 TOTP for one time step.
function hotp(secretBase32, counter) {
  const key = base32Decode(secretBase32);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 10 ** DIGITS).padStart(DIGITS, '0');
}

function counterFor(timeMs) {
  return Math.floor(timeMs / 1000 / STEP_SECONDS);
}

function generateTotp(secretBase32, timeMs = Date.now()) {
  return hotp(secretBase32, counterFor(timeMs));
}

function createTotpService({ env = process.env, now = () => new Date(), issuer = 'Atrio' } = {}) {
  function encryptionKey() {
    const raw = String(env.TOTP_ENCRYPTION_KEY || '').trim();
    let key = null;
    if (/^[0-9a-fA-F]{64}$/.test(raw)) key = Buffer.from(raw, 'hex');
    else if (raw) {
      const decoded = Buffer.from(raw, 'base64');
      if (decoded.length === 32) key = decoded;
    }
    if (!key) {
      throw new AppError(
        500,
        'TOTP_ENCRYPTION_KEY is not configured (32 bytes, base64 or hex)',
        'TOTP_NOT_CONFIGURED',
      );
    }
    return key;
  }

  // 160-bit secret, the size authenticator apps expect.
  function generateSecret() {
    return base32Encode(crypto.randomBytes(20));
  }

  function buildOtpauthUrl({ secret, accountName }) {
    const label = encodeURIComponent(`${issuer}:${accountName}`);
    const params = new URLSearchParams({
      secret,
      issuer,
      algorithm: 'SHA1',
      digits: String(DIGITS),
      period: String(STEP_SECONDS),
    });
    return `otpauth://totp/${label}?${params.toString()}`;
  }

  // AES-256-GCM; stored format v1:<iv>:<authTag>:<ciphertext> (base64).
  function encryptSecret(secretBase32) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(), iv);
    const ciphertext = Buffer.concat([cipher.update(secretBase32, 'utf8'), cipher.final()]);
    return [
      'v1',
      iv.toString('base64'),
      cipher.getAuthTag().toString('base64'),
      ciphertext.toString('base64'),
    ].join(':');
  }

  function decryptSecret(encrypted) {
    const [version, iv, tag, ciphertext] = String(encrypted || '').split(':');
    if (version !== 'v1' || !iv || !tag || !ciphertext) {
      throw new AppError(500, 'Stored TOTP secret is unreadable', 'TOTP_SECRET_INVALID');
    }
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      encryptionKey(),
      Buffer.from(iv, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
  }

  // Accepts the current step plus one step either side for clock drift.
  // Comparison is constant-time; malformed codes simply fail.
  function verifyCode(secretBase32, code, timeMs = now().getTime()) {
    const presented = String(code || '').trim();
    if (!/^\d{6}$/.test(presented)) return false;
    const counter = counterFor(timeMs);
    for (const drift of [-1, 0, 1]) {
      const expected = hotp(secretBase32, counter + drift);
      if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(presented))) return true;
    }
    return false;
  }

  return { generateSecret, buildOtpauthUrl, encryptSecret, decryptSecret, verifyCode };
}

module.exports = {
  createTotpService,
  generateTotp,
  base32Encode,
  base32Decode,
  TOTP_STEP_SECONDS: STEP_SECONDS,
  TOTP_DIGITS: DIGITS,
};
