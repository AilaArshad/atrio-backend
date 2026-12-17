// Provider-agnostic mail interface (S1-7 groundwork).
// Brevo is the current provider; swapping providers means replacing this file,
// not the callers. Sending may be paused by the provider (compliance review),
// so callers must treat send failure as non-fatal. One unified service sends
// both the email-verification (S1-13) and password-reset (S1-31/S1-32) mail.
function createMailService({ fetchImpl, env = process.env, logger = console } = {}) {
  const doFetch = fetchImpl || globalThis.fetch;

  // Returns { skipped: true } when Brevo is not configured, otherwise the
  // fetch response; throws only on network-level fetch failure.
  async function send({ to, name, subject, textContent, htmlContent, skipLabel }) {
    const apiKey = env.BREVO_API_KEY;
    const senderEmail = env.BREVO_SENDER_EMAIL || env.EMAIL_FROM;
    if (!apiKey || !senderEmail) {
      logger.warn(
        `${skipLabel} email skipped: BREVO_API_KEY/BREVO_SENDER_EMAIL not configured (dev mode)`,
      );
      return { skipped: true };
    }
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
        subject,
        textContent,
        htmlContent,
      }),
    });
    return { res };
  }

  function frontendBase() {
    return (env.FRONTEND_URL || 'http://localhost:5173').replace(/\/$/, '');
  }

  async function sendVerificationEmail({ to, name, token }) {
    const link = `${frontendBase()}/verify-email?token=${encodeURIComponent(token)}`;
    const { skipped, res } = await send({
      to,
      name,
      skipLabel: 'Verification',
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
    });
    if (skipped) return { skipped: true };
    if (!res.ok) {
      throw new Error(`Brevo send failed with status ${res.status}`);
    }
    return { sent: true };
  }

  // Never crashes the caller: send failures are logged and swallowed, and
  // forgot-password always returns its generic response either way.
  async function sendPasswordResetEmail({ to, name, token }) {
    const link = `${frontendBase()}/reset-password?token=${encodeURIComponent(token)}`;
    try {
      const { skipped, res } = await send({
        to,
        name,
        skipLabel: 'Password reset',
        subject: 'Reset your Atrio password',
        textContent:
          'A password reset was requested for your Atrio account. ' +
          `Reset your password by opening this link (valid for 1 hour, single use): ${link}\n` +
          'If you did not request this, ignore this email; your password will not change.',
        htmlContent:
          '<p>A password reset was requested for your Atrio account.</p>' +
          `<p><a href="${link}">Reset your password</a> ` +
          '(valid for 1 hour, single use).</p>' +
          '<p>If you did not request this, ignore this email; your password will not change.</p>',
      });
      if (skipped) return { skipped: true };
      if (!res.ok) {
        logger.error(`Password reset email failed: Brevo responded ${res.status}`);
        return { failed: true };
      }
      return { sent: true };
    } catch (err) {
      logger.error('Password reset email failed:', err.message);
      return { failed: true };
    }
  }

  return { sendVerificationEmail, sendPasswordResetEmail };
}

module.exports = { createMailService };
