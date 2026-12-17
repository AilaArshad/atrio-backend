const crypto = require('crypto');

// TOTP two-factor authentication (S1-54): RFC 6238 time-based one-time
// passwords implemented with Node's built-in crypto (HMAC-SHA1, 30-second
// step, 6 digits) — no extra dependency. Secrets are base32 (RFC 4648) so
// authenticator apps can enrol from the otpauth:// URI, and are stored only
// encrypted with AES-256-GCM under TOTP_ENCRYPTION_KEY. Recovery codes are
// stored only as SHA-256 hashes and are single-use.

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const TOTP_WINDOW = 1; // accept the previous/next step for clock drift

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
    .replace(/[\s=-]+/g, '');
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

// 160-bit secret, the size authenticator apps expect.
function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function hotp(secret, counter) {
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
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
}

function totpCode(secret, atMs = Date.now()) {
  return hotp(secret, Math.floor(atMs / 1000 / TOTP_STEP_SECONDS));
}

function verifyTotpCode(secret, code, { atMs = Date.now(), window = TOTP_WINDOW } = {}) {
  const presented = String(code || '').trim();
  if (!/^\d{6}$/.test(presented)) return false;
  const counter = Math.floor(atMs / 1000 / TOTP_STEP_SECONDS);
  for (let drift = -window; drift <= window; drift += 1) {
    const expected = hotp(secret, counter + drift);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(presented))) return true;
  }
  return false;
}

function otpauthUri({ secret, account, issuer = process.env.TOTP_ISSUER || 'Atrio' }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

// TOTP_ENCRYPTION_KEY must be a 32-byte key as 64 hex chars or base64.
// In production a missing/invalid key is a hard error: silently encrypting
// admin secrets under a guessable key would be worse than refusing. Outside
// production a key is derived from JWT_ACCESS_SECRET (or a fixed dev string)
// with a loud warning so local enrolment works without extra setup; secrets
// enrolled under the fallback cannot be decrypted once a real key is set, so
// set TOTP_ENCRYPTION_KEY before enrolling any real admin.
let warnedAboutFallbackKey = false;

function encryptionKey(env = process.env, logger = console) {
  const raw = String(env.TOTP_ENCRYPTION_KEY || '').trim();
  if (raw) {
    const key = /^[0-9a-fA-F]{64}$/.test(raw)
      ? Buffer.from(raw, 'hex')
      : Buffer.from(raw, 'base64');
    if (key.length !== 32) {
      throw new Error('TOTP_ENCRYPTION_KEY must be 32 bytes (64 hex chars or base64)');
    }
    return key;
  }
  if (env.NODE_ENV === 'production') {
    throw new Error('TOTP_ENCRYPTION_KEY is not configured');
  }
  if (!warnedAboutFallbackKey) {
    warnedAboutFallbackKey = true;
    logger.warn(
      'WARNING: TOTP_ENCRYPTION_KEY is not set; deriving a development-only ' +
        'key for TOTP secret encryption. Set TOTP_ENCRYPTION_KEY before ' +
        'enrolling a real super admin.',
    );
  }
  return crypto
    .createHash('sha256')
    .update(`atrio-dev-totp-key:${env.JWT_ACCESS_SECRET || 'development-only'}`)
    .digest();
}

// Stored format: v1:<iv base64>:<auth tag base64>:<ciphertext base64>
function encryptTotpSecret(secret, { env, logger } = {}) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(env, logger), iv);
  const ciphertext = Buffer.concat([cipher.update(String(secret), 'utf8'), cipher.final()]);
  return [
    'v1',
    iv.toString('base64'),
    cipher.getAuthTag().toString('base64'),
    ciphertext.toString('base64'),
  ].join(':');
}

function decryptTotpSecret(encrypted, { env, logger } = {}) {
  const parts = String(encrypted || '').split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Invalid encrypted TOTP secret');
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    encryptionKey(env, logger),
    Buffer.from(parts[1], 'base64'),
  );
  decipher.setAuthTag(Buffer.from(parts[2], 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(parts[3], 'base64')),
    decipher.final(),
  ]).toString('utf8');
}

// Recovery codes: shown once at enrolment, stored only as SHA-256 hashes of
// the normalized code (uppercase, dashes/spaces ignored when presented).
function normalizeRecoveryCode(code) {
  return String(code || '')
    .toUpperCase()
    .replace(/[\s-]+/g, '');
}

function hashRecoveryCode(code) {
  return crypto.createHash('sha256').update(normalizeRecoveryCode(code)).digest('hex');
}

function generateRecoveryCodes(count = 8) {
  return Array.from({ length: count }, () => {
    const raw = base32Encode(crypto.randomBytes(10)); // 16 chars
    return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
  });
}

module.exports = {
  base32Encode,
  base32Decode,
  generateTotpSecret,
  hotp,
  totpCode,
  verifyTotpCode,
  otpauthUri,
  encryptTotpSecret,
  decryptTotpSecret,
  generateRecoveryCodes,
  hashRecoveryCode,
  normalizeRecoveryCode,
  TOTP_STEP_SECONDS,
  TOTP_DIGITS,
};
