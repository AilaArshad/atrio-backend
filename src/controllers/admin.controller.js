const { publicUser } = require('../services/auth.service');
const AppError = require('../utils/AppError');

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

  // Support sign-in (S1-49): platform_support only, password + mandatory
  // TOTP. Unenrolled: 403 limited state with enrolment token, no session.
  async function supportLogin(req, res, next) {
    try {
      const result = await adminService.supportLogin(req.body || {}, requestMeta(req));
      if (result.enrolmentRequired) {
        return res.status(403).json({
          ...result,
          error: {
            message: 'Two-factor enrolment is required before signing in',
            code: 'TOTP_ENROLMENT_REQUIRED',
          },
        });
      }
      return res.status(200).json(result);
    } catch (err) {
      return next(err);
    }
  }

  // platform_support + super_admin (read-only status visibility for support).
  async function status(req, res) {
    res.status(200).json({
      status: 'ok',
      service: 'atrio-backend',
      deployment: { status: 'unknown', note: 'Deployment status arrives with the AD epic' },
      audit: { status: 'unknown', note: 'Audit status arrives with the AD epic' },
    });
  }

  // super_admin only; operation itself is AD-epic work (guard is S1-50/51).
  async function suspendStore(req, res, next) {
    next(new AppError(501, 'Store suspension is not implemented yet', 'NOT_IMPLEMENTED'));
  }

  async function updatePlan(req, res, next) {
    next(new AppError(501, 'Plan changes are not implemented yet', 'NOT_IMPLEMENTED'));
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

  async function listPendingSupportInvites(req, res, next) {
    try {
      const result = await authService.listPendingSupportInvites(req.user);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function resendSupportInvite(req, res, next) {
    try {
      const result = await authService.resendSupportInvite(req.params.id, req.user);
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function revokeSupportInvite(req, res, next) {
    try {
      const result = await authService.revokeSupportInvite(req.params.id, req.user);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function listSupportAccounts(req, res, next) {
    try {
      res.status(200).json(await adminService.listSupportAccounts());
    } catch (err) {
      next(err);
    }
  }

  async function deactivateSupportAccount(req, res, next) {
    try {
      res.status(200).json(await adminService.deactivateSupportAccount(req.params.id, req.user));
    } catch (err) {
      next(err);
    }
  }

  // Behind requireAuth + requireRole(admin) + requireTwoFactorVerified;
  // proves merchant tokens and non-2FA tokens are refused on admin routes.
  async function me(req, res) {
    res.status(200).json({ user: publicUser(req.user) });
  }

  return {
    login,
    supportLogin,
    enrolTotp,
    verifyTotp,
    createSupportInvite,
    listPendingSupportInvites,
    resendSupportInvite,
    revokeSupportInvite,
    listSupportAccounts,
    deactivateSupportAccount,
    status,
    suspendStore,
    updatePlan,
    me,
  };
}

module.exports = { createAdminController };
