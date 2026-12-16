// Small built-in blocklist of very common passwords (D-09).
// Breached-password API check is a later hardening task; never log passwords.
const COMMON = new Set([
  'password123',
  'password1234',
  '1234567890',
  '123456789a',
  'qwerty1234',
  'qwertyuiop',
  'letmein123',
  'welcome123',
  'admin12345',
  'iloveyou12',
  'football12',
  'baseball12',
  'sunshine12',
  'princess12',
  'superman12',
  'trustno123',
  'starwars12',
  'whatever12',
  'freedom123',
  'hello12345',
  'world12345',
  'pakistan123',
  'karachi123',
  'lahore1234',
  'atrio12345',
  'merchant123',
  'changeme123',
  'secret1234',
  'abcd123456',
  'aaaa111111',
]);

function isCommonPassword(password) {
  return COMMON.has(String(password).toLowerCase());
}

module.exports = { isCommonPassword };
