// Provider-agnostic mail interface (S1-7 groundwork).
// Brevo is the current provider; swapping providers means replacing this file,
// not the callers. Sending may be paused by the provider (compliance review),
// so callers must treat send failure as non-fatal.
function createMailService({ fetchImpl, env = process.env, logger = console } = {}) {
  const doFetch = fetchImpl || globalThis.fetch;

  async function sendVerificationEmail({ to, name, token }) {
    const apiKey = env.BREVO_API_KEY;
    const senderEmail = env.BREVO_SENDER_EMAIL || env.EMAIL_FROM;
    if (!apiKey || !senderEmail) {
      logger.warn(
        'Verification email skipped: BREVO_API_KEY/BREVO_SENDER_EMAIL not configured (dev mode)',
      );
      return { skipped: true };
    }
    const base = (env.FRONTEND_URL || 'http://localhost:5173').replace(/\/$/, '');
    const link = `${base}/verify-email?token=${encodeURIComponent(token)}`;
    const res = await doFetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': apiKey,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify({
        sender: { name: 'Atrio', email: senderEmail },
        to: [{ email: to, name: name || undefined }],
        subject: 'Verify your Atrio email address',
        textContent:
          `Welcome to Atrio. Verify your email address by opening this link ` +
          `(valid for 24 hours, single use): ${link}\n` +
          'If you did not create an Atrio account, ignore this email.',
        htmlContent:
          `<p>Welcome to Atrio.</p>` +
          `<p><a href="${link}">Verify your email address</a> ` +
          `(valid for 24 hours, single use).</p>` +
          '<p>If you did not create an Atrio account, ignore this email.</p>',
      }),
    });
    if (!res.ok) {
      throw new Error(`Brevo send failed with status ${res.status}`);
    }
    return { sent: true };
  }

  return { sendVerificationEmail };
}

module.exports = { createMailService };
