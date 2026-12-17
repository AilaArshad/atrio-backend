// Provider-agnostic mail interface (S1-7 groundwork).
// Brevo is the current provider; swapping providers means replacing this file,
// not the callers. Sending may be paused by the provider (compliance review),
// so callers must treat send failure as non-fatal. One unified service sends
// the email-verification (S1-13), welcome (S1-14..S1-17), password-reset
// (S1-31/S1-32) and support-invite (S1-44..S1-47) mail.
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

  // The merchant's display name is user-controlled; escape it before it
  // goes into an HTML email body.
  function escapeHtml(value) {
    return String(value || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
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

  // Platform-support invite (S1-44..S1-47). Like password reset, failure is
  // logged and swallowed: Brevo sending may be paused, and the invite
  // record (single-use, 48h) stands either way so it can be re-issued.
  async function sendSupportInviteEmail({ to, name, token }) {
    const adminBase = (env.ADMIN_URL || frontendBase()).replace(/\/$/, '');
    const link = `${adminBase}/support/accept-invite?token=${encodeURIComponent(token)}`;
    try {
      const { skipped, res } = await send({
        to,
        name,
        skipLabel: 'Support invite',
        subject: 'You have been invited to Atrio platform support',
        textContent:
          'A Super Admin has invited you to join Atrio as platform support. ' +
          `Set your password by opening this link (valid for 48 hours, single use): ${link}\n` +
          'After setting your password you must enrol two-factor authentication ' +
          'before you can sign in. If you were not expecting this invite, ignore this email.',
        htmlContent:
          '<p>A Super Admin has invited you to join Atrio as platform support.</p>' +
          `<p><a href="${link}">Accept the invite and set your password</a> ` +
          '(valid for 48 hours, single use).</p>' +
          '<p>After setting your password you must enrol two-factor authentication ' +
          'before you can sign in. If you were not expecting this invite, ignore this email.</p>',
      });
      if (skipped) return { skipped: true };
      if (!res.ok) {
        logger.error(`Support invite email failed: Brevo responded ${res.status}`);
        return { failed: true };
      }
      return { sent: true };
    } catch (err) {
      logger.error('Support invite email failed:', err.message);
      return { failed: true };
    }
  }

  // Welcome email (S1-14..S1-17), sent after email verification succeeds
  // (see auth.service verifyEmail for why not at registration). Like
  // password reset, failure is logged and swallowed as { failed: true } —
  // the caller retries once and verification itself never fails because
  // of this email. Reuses the existing Brevo/FRONTEND_URL env names; no
  // new configuration.
  async function sendWelcomeEmail({ to, name }) {
    const link = `${frontendBase()}/`;
    const greeting = name ? `Hi ${name},` : 'Hi,';
    try {
      const { skipped, res } = await send({
        to,
        name,
        skipLabel: 'Welcome',
        subject: 'Welcome to Atrio — your email is verified',
        textContent:
          `${greeting}\n\n` +
          'Welcome to Atrio. Your email address is verified, so you can now ' +
          'publish your store and use AI features.\n' +
          `Open Atrio to get started: ${link}\n` +
          'If you did not create an Atrio account, ignore this email.',
        htmlContent:
          `<p>${escapeHtml(greeting)}</p>` +
          '<p>Welcome to Atrio. Your email address is verified, so you can ' +
          'now publish your store and use AI features.</p>' +
          `<p><a href="${link}">Open Atrio to get started</a></p>` +
          '<p>If you did not create an Atrio account, ignore this email.</p>',
      });
      if (skipped) return { skipped: true };
      if (!res.ok) {
        logger.error(`Welcome email failed: Brevo responded ${res.status}`);
        return { failed: true };
      }
      return { sent: true };
    } catch (err) {
      logger.error('Welcome email failed:', err.message);
      return { failed: true };
    }
  }

  return {
    sendVerificationEmail,
    sendPasswordResetEmail,
    sendSupportInviteEmail,
    sendWelcomeEmail,
  };
}

module.exports = { createMailService };
