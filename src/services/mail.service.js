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

  // Branded template; logo is exact Atrio PNG served at /assets/atrio-logo.png
  // (Gmail strips inline SVG, so reference hosted PNG by absolute URL).

  // Colours of the Figma email frames. Inline styles carry the light design;
  // mail apps that honour the phone's dark theme apply these on top.
  const DARK_STYLE =
    '<meta name="color-scheme" content="light dark">' +
    '<meta name="supported-color-schemes" content="light dark">' +
    '<style>:root{color-scheme:light dark;}@media (prefers-color-scheme:dark){' +
    '.a-page{background:#101010 !important;}.a-card{background:#1a1a1a !important;}' +
    '.a-head{color:#f1f4ee !important;}.a-text{color:#d9ded6 !important;}' +
    '.a-muted{color:#9aa396 !important;}.a-link{color:#8aab8e !important;}' +
    '.a-foot{background:#1a1a1a !important;border-top-color:#2e2e2e !important;}}</style>';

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
          `<p class="a-text" style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#333333;">${escapeHtml(t)}</p>`,
      )
      .join('');
    const ctaHtml = ctaLink
      ? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0 16px;"><tr>` +
        `<td style="border-radius:6px;background:#5f7d63;">` +
        `<a href="${escapeHtml(ctaLink)}" style="display:inline-block;padding:12px 28px;font-size:15px;font-weight:bold;color:#ffffff;text-decoration:none;">${escapeHtml(ctaLabel)}</a>` +
        `</td></tr></table>` +
        `<p class="a-muted" style="margin:0 0 16px;font-size:13px;line-height:1.6;color:#666666;">If the button does not work, copy this link into your browser:<br><a class="a-link" href="${escapeHtml(ctaLink)}" style="color:#5f7d63;">${escapeHtml(ctaLink)}</a></p>`
      : '';
    const htmlContent =
      `${DARK_STYLE}<table role="presentation" class="a-page" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f4;padding:24px 0;font-family:Arial,Helvetica,sans-serif;">` +
      `<tr><td align="center"><table role="presentation" width="560" class="a-card" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;">` +
      `<tr><td style="padding:24px 32px;border-bottom:3px solid #5f7d63;">` +
      `<img src="${backendBase()}/assets/atrio-logo.png" width="160" alt="Atrio" style="display:block;width:160px;height:auto;border:0;"></td></tr>` +
      `<tr><td style="padding:32px;">` +
      `<p class="a-text" style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#333333;">${escapeHtml(greeting)}</p>` +
      `<h1 class="a-head" style="margin:0 0 16px;font-size:20px;color:#1a1a1a;">${escapeHtml(heading)}</h1>` +
      bodyHtml +
      ctaHtml +
      (expiryNote
        ? `<p class="a-muted" style="margin:0 0 16px;font-size:13px;line-height:1.6;color:#666666;">${escapeHtml(expiryNote)}</p>`
        : '') +
      `<p class="a-text" style="margin:24px 0 0;font-size:15px;line-height:1.6;color:#333333;">Warm regards,<br><strong>Team Atrio</strong><br>Atrio \u2014 AI E-Commerce Store Builder</p>` +
      `</td></tr>` +
      (ignoreNote
        ? `<tr><td class="a-foot" style="padding:16px 32px;background:#fafafa;border-top:1px solid #eeeeee;"><p class="a-muted" style="margin:0;font-size:12px;line-height:1.6;color:#888888;">${escapeHtml(ignoreNote)}</p></td></tr>`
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
