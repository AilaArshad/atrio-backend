const AppError = require('../utils/AppError');

// Role-based authorization (S1-53). Roles: 'merchant' (default for
// self-registered accounts), 'super_admin' and 'platform_support' (created
// only through the bootstrap script / admin tooling, never self-registered).
// Mount after requireAuth: requireAuth proves who the caller is, requireRole
// decides whether that role may use the route. A merchant token on an admin
// route is refused 403 FORBIDDEN.
const ROLES = ['merchant', 'super_admin', 'platform_support'];
const ADMIN_ROLES = ['super_admin', 'platform_support'];

function requireRole(...allowedRoles) {
  return function requireRoleMiddleware(req, res, next) {
    if (!req.user) {
      return next(new AppError(401, 'Authentication required', 'UNAUTHORIZED'));
    }
    // Prefer the role on the loaded user record over the token claim, so a
    // role change takes effect without waiting for the token to expire.
    const role = req.user.role || (req.auth && req.auth.role) || 'merchant';
    if (!allowedRoles.includes(role)) {
      return next(new AppError(403, 'You do not have access to this resource', 'FORBIDDEN'));
    }
    return next();
  };
}

// Admin routes additionally require a session that actually passed TOTP 2FA
// (S1-54/S1-56): a token minted without the second factor — e.g. an old
// merchant-login token for an admin account — carries no
// twoFactorVerified claim and is refused here even though its role matches.
function requireTwoFactorVerified(req, res, next) {
  if (!req.auth || req.auth.twoFactorVerified !== true) {
    return next(new AppError(403, 'Two-factor authentication is required', 'TWO_FACTOR_REQUIRED'));
  }
  return next();
}

module.exports = { requireRole, requireTwoFactorVerified, ROLES, ADMIN_ROLES };
