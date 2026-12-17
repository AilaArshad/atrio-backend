const { publicUser } = require('../services/auth.service');

function requestMeta(req) {
  return {
    userAgent: req.get ? req.get('user-agent') : undefined,
    ip: req.ip,
  };
}

function createAdminController(adminService, authService) {
  async function login(req, res, next) {
    try {
      const result = await adminService.adminLogin(req.body || {}, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function enrolTotp(req, res, next) {
    try {
      const result = await adminService.enrolTotp(req.user);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function verifyTotp(req, res, next) {
    try {
      const result = await adminService.verifyTotpEnrolment(
        req.user,
        req.body || {},
        requestMeta(req),
      );
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  // Super Admin only (requireRole + 2FA in routes); service re-checks role.
  async function createSupportInvite(req, res, next) {
    try {
      const result = await authService.createSupportInvite(req.body || {}, req.user);
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  }

  // Behind requireAuth + requireRole(admin) + requireTwoFactorVerified;
  // proves merchant tokens and non-2FA tokens are refused on admin routes.
  async function me(req, res) {
    res.status(200).json({ user: publicUser(req.user) });
  }

  return { login, enrolTotp, verifyTotp, createSupportInvite, me };
}

module.exports = { createAdminController };
