const AppError = require('../utils/AppError');
const { ADMIN_ROLES } = require('./requireRole');

// Verified-email gate (D-09, S1-14..S1-17): a merchant must verify their
// email address before publishing a store or consuming AI quota. Mount
// AFTER requireAuth (which loads the current user record as req.user, so
// the check reads the live emailVerified flag, not a stale token claim)
// and, on merchant-only routes, after requireRole('merchant'):
//
//   router.post('/publish', requireAuth, requireRole('merchant'),
//     requireVerifiedEmail, handler)
//
// Later publish/AI-quota endpoints (later sprints) reuse this guard as-is;
// GET /api/merchant/publish-readiness is the Sprint 1 placeholder route
// that demonstrates it. super_admin / platform_support accounts are
// unaffected: the gate exists to prove a merchant owns their mailbox, and
// admin/support accounts are created through bootstrap/invite flows with
// mandatory 2FA instead. An unverified merchant is refused
// 403 EMAIL_NOT_VERIFIED with a message telling them how to fix it, so
// the frontend can show the resend-verification prompt.
function requireVerifiedEmail(req, res, next) {
  if (!req.user) {
    return next(new AppError(401, 'Authentication required', 'UNAUTHORIZED'));
  }
  // Prefer the role on the loaded user record over the token claim, like
  // requireRole, so a role change takes effect without token expiry.
  const role = req.user.role || (req.auth && req.auth.role) || 'merchant';
  if (ADMIN_ROLES.includes(role)) return next();
  if (req.user.emailVerified === true) return next();
  return next(
    new AppError(
      403,
      'Please verify your email address before publishing or using AI features. ' +
        'Check your inbox for the verification link, or request a new one.',
      'EMAIL_NOT_VERIFIED',
    ),
  );
}

module.exports = { requireVerifiedEmail };
