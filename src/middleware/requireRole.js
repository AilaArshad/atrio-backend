const AppError = require('../utils/AppError');

// Role restriction guard (S1-50/S1-51). Mount AFTER requireAuth, which
// attaches req.user (loaded from the user record when a repository is wired,
// so the role checked here is the stored role, not just the token claim).
// Roles: merchant | super_admin | platform_support.
//
//   router.get('/status', requireAuth, requireRole('platform_support', 'super_admin'), handler)
//   router.post('/stores/:id/suspend', requireAuth, requireRole('super_admin'), handler)
function requireRole(...roles) {
  return function roleGuard(req, res, next) {
    const role = req.user && req.user.role;
    if (!role) return next(new AppError(401, 'Authentication required', 'UNAUTHORIZED'));
    if (!roles.includes(role)) {
      return next(
        new AppError(403, 'You do not have permission to perform this action', 'FORBIDDEN'),
      );
    }
    return next();
  };
}

module.exports = { requireRole, createRequireRole: requireRole };
