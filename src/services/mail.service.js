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

  // Branded, email-safe template: table layout + inline CSS only (no
  // external assets). The logo mark is inline SVG (Atrio brand colour
  // #9E2A2B); some clients (Gmail) strip SVG, so the ATRIO wordmark text
  // next to it must - and does - stand alone.
  const LOGO_SVG =
    '<svg width="29" height="24" viewBox="0 0 29 24" fill="none" ' +
    'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Atrio logo">' +
    '<path d="M11.0957 1.91304C11.6 1.03044 12.3565 0.652174 13.3652 0.652174H16.5174C17.5261 0.652174 18.0304 1.53478 17.5261 2.41739L6.93478 21.7087C6.43044 22.5913 5.67391 22.9696 4.66522 22.9696H1.51304C0.504349 22.9696 7.15256e-07 22.087 0.504349 21.2043L11.0957 1.91304Z" fill="#9E2A2B"/>' +
    '<path d="M17.1478 6.57826C17.6522 5.69565 18.6609 5.69565 19.1652 6.57826L27.2348 21.2043C27.7391 22.087 27.2348 22.9696 26.2261 22.9696H23.0739C22.0652 22.9696 21.3087 22.5913 20.8043 21.7087L15.6348 12.8826C15.1304 12 15.1304 10.8652 15.6348 9.98261L17.1478 6.57826Z" fill="#9E2A2B"/>' +
    '<path d="M13.9957 13.387C14.6261 13.387 16.8957 16.5391 16.8957 18.5565C16.8957 20.1957 15.6348 21.2043 13.9957 21.2043C12.3565 21.2043 11.0957 20.1957 11.0957 18.5565C11.0957 16.5391 13.3652 13.387 13.9957 13.387Z" fill="#9E2A2B"/></svg>';

  function renderEmail({ name, heading, paragraphs, ctaLabel, ctaLink, expiryNote, ignoreNote }) {
    const greeting = name ? `Hi ${name},` : 'Hi,';
    const textContent =
      `${greeting}\n\n${heading}\n\n` +
      paragraphs.join('\n\n') +
      (ctaLink ? `\n\n${ctaLabel}: ${ctaLink}` : '') +
      (expiryNote ? `\n\n${expiryNote}` : '') +
      `\n\nWarm regards,\nTeam Atrio\nAtrio \u2014 AI E-Commerce Store Builder` +
      (ignoreNote ? `\n\n${ignoreNote}` : '');
    const bodyHtml = paragraphs
      .map(
        (t) =>
          `<p style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#333333;">${escapeHtml(t)}</p>`,
      )
      .join('');
    const ctaHtml = ctaLink
      ? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0 16px;"><tr>` +
        `<td style="border-radius:6px;background:#9E2A2B;">` +
        `<a href="${escapeHtml(ctaLink)}" style="display:inline-block;padding:12px 28px;font-size:15px;font-weight:bold;color:#ffffff;text-decoration:none;">${escapeHtml(ctaLabel)}</a>` +
        `</td></tr></table>` +
        `<p style="margin:0 0 16px;font-size:13px;line-height:1.6;color:#666666;">If the button does not work, copy this link into your browser:<br><a href="${escapeHtml(ctaLink)}" style="color:#9E2A2B;">${escapeHtml(ctaLink)}</a></p>`
      : '';
    const htmlContent =
      `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f4;padding:24px 0;font-family:Arial,Helvetica,sans-serif;">` +
      `<tr><td align="center"><table role="presentation" width="560" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;">` +
      `<tr><td style="padding:24px 32px;border-bottom:3px solid #9E2A2B;">${LOGO_SVG}` +
      `<span style="font-size:22px;font-weight:bold;letter-spacing:2px;color:#9E2A2B;vertical-align:middle;"> ATRIO</span></td></tr>` +
      `<tr><td style="padding:32px;">` +
      `<p style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#333333;">${escapeHtml(greeting)}</p>` +
      `<h1 style="margin:0 0 16px;font-size:20px;color:#1a1a1a;">${escapeHtml(heading)}</h1>` +
      bodyHtml +
      ctaHtml +
      (expiryNote
        ? `<p style="margin:0 0 16px;font-size:13px;line-height:1.6;color:#666666;">${escapeHtml(expiryNote)}</p>`
        : '') +
      `<p style="margin:24px 0 0;font-size:15px;line-height:1.6;color:#333333;">Warm regards,<br><strong>Team Atrio</strong><br>Atrio \u2014 AI E-Commerce Store Builder</p>` +
      `</td></tr>` +
      (ignoreNote
        ? `<tr><td style="padding:16px 32px;background:#fafafa;border-top:1px solid #eeeeee;"><p style="margin:0;font-size:12px;line-height:1.6;color:#888888;">${escapeHtml(ignoreNote)}</p></td></tr>`
        : '') +
      `</table></td></tr></table>`;
    return { textContent, htmlContent };
  }

  function backendBase() {
    if (env.BACKEND_URL) return env.BACKEND_URL.replace(/\/$/, '');
    if (env.GOOGLE_REDIRECT_URI) {
      try {
        return new (require('url').URL)(env.GOOGLE_REDIRECT_URI).origin;
      } catch {
        /* fall through */
      }
    }
    return frontendBase();
  }

  async function sendVerificationEmail({ to, name, token }) {
    const link = `${backendBase()}/api/auth/verify-email?token=${encodeURIComponent(token)}`;
    const { textContent, htmlContent } = renderEmail({
      name,
      heading: 'Verify your email address',
      paragraphs: [
        'Welcome to Atrio, and thank you for creating your account. ' +
          'Please confirm this email address so we can secure your account ' +
          'and unlock publishing and AI features for your store.',
        'Click the button below to verify your email address.',
      ],
      ctaLabel: 'Verify my email address',
      ctaLink: link,
      expiryNote: 'This link is valid for 24 hours and can be used only once.',
      ignoreNote: 'If you did not create an Atrio account, you can safely ignore this email.',
    });
    const { skipped, res } = await send({
      to,
      name,
      skipLabel: 'Verification',
      subject: 'Verify your Atrio email address',
      textContent,
      htmlContent,
    });
    if (skipped) return { skipped: true };
    if (!res.ok) throw new Error(`Brevo send failed with status ${res.status}`);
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
        ...renderEmail({
          name,
          heading: 'Reset your password',
          paragraphs: [
            'We received a request to reset the password for your Atrio account.',
            'Click the button below to choose a new password.',
          ],
          ctaLabel: 'Reset my password',
          ctaLink: link,
          expiryNote: 'This link is valid for 1 hour and can be used only once.',
          ignoreNote:
            'If you did not request a password reset, ignore this email; your password will not change.',
        }),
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
        ...renderEmail({
          name,
          heading: 'You have been invited to Atrio platform support',
          paragraphs: [
            'A Super Admin has invited you to join Atrio as platform support.',
            'Click the button below to accept the invite and set your password. ' +
              'After setting your password you must enrol two-factor authentication before you can sign in.',
          ],
          ctaLabel: 'Accept invite and set password',
          ctaLink: link,
          expiryNote: 'This link is valid for 48 hours and can be used only once.',
          ignoreNote: 'If you were not expecting this invite, you can safely ignore this email.',
        }),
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
    try {
      const { skipped, res } = await send({
        to,
        name,
        skipLabel: 'Welcome',
        subject: 'Welcome to Atrio \u2014 your email is verified',
        ...renderEmail({
          name,
          heading: 'Welcome to Atrio',
          paragraphs: [
            'Your email address is verified, so your account is ready. ' +
              'You can now publish your store and use AI features to build it.',
            'We are glad to have you with us. Click below to open Atrio and get started.',
          ],
          ctaLabel: 'Open Atrio',
          ctaLink: link,
          ignoreNote: 'If you did not create an Atrio account, you can safely ignore this email.',
        }),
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
