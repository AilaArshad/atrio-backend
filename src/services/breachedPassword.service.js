// RA-01: refuse passwords that appear in known breaches. Uses the Have I Been
// Pwned range API with k-anonymity: only the first 5 characters of the SHA-1
// hash leave this server, never the password or its full hash.
const crypto = require('crypto');

const RANGE_URL = 'https://api.pwnedpasswords.com/range/';

function createBreachedPasswordService({ fetchImpl, timeoutMs = 3000, logger = console } = {}) {
  const doFetch = fetchImpl || ((...args) => globalThis.fetch(...args));

  // Fails open: if the service cannot be reached, registration still works and
  // the local common-password list remains in force.
  async function isBreached(password) {
    const digest = crypto.createHash('sha1').update(String(password)).digest('hex').toUpperCase();
    const prefix = digest.slice(0, 5);
    const suffix = digest.slice(5);
    try {
      const res = await doFetch(`${RANGE_URL}${prefix}`, {
        headers: { 'Add-Padding': 'true' },
        signal: globalThis.AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`status ${res.status}`);
      const body = await res.text();
      return body.split('\n').some((line) => {
        const [hashSuffix, count] = line.trim().split(':');
        return hashSuffix === suffix && Number(count) > 0;
      });
    } catch (err) {
      logger.warn('Breached-password check skipped:', err.message);
      return false;
    }
  }

  return { isBreached };
}

module.exports = { createBreachedPasswordService };
