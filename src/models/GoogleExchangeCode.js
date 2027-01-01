const mongoose = require('mongoose');

// One-time Google sign-in exchange code (RA-03): after a successful Google
// callback the browser is redirected to the frontend with this code in the
// query string — never with access/refresh tokens, which must not appear in
// URLs (browser history, logs, referrers). The frontend immediately POSTs
// the code to /api/auth/google/exchange, which claims it exactly once and
// only then mints the session/tokens. Only the SHA-256 hash of the code is
// stored, mirroring verification/reset/invite tokens; the code itself
// expires after 5 minutes (see GOOGLE_EXCHANGE_CODE_TTL_MS in
// auth.service.js) and a claimed or expired code is dead.
const googleExchangeCodeSchema = new mongoose.Schema(
  {
    // Merchant this code will sign in once exchanged.
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    // unique creates the exchange-by-hash lookup index; no duplicate index.
    codeHash: { type: String, required: true, unique: true, select: false },
    // TTL index: records are worthless 5 minutes after issue (used or not),
    // so MongoDB removes them at expiry instead of keeping a growing pile
    // of dead codes. Unlike sessions there is no reuse-detection record to
    // preserve: a replayed code simply finds nothing and is refused.
    expiresAt: { type: Date, required: true, expires: 0 },
    // Set by the atomic claim on exchange (single-use guard).
    usedAt: { type: Date, default: null },
  },
  { timestamps: true },
);

module.exports =
  mongoose.models.GoogleExchangeCode ||
  mongoose.model('GoogleExchangeCode', googleExchangeCodeSchema);
