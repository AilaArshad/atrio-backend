const AppError = require('../utils/AppError');

function requestMeta(req) {
  return {
    userAgent: req.get ? req.get('user-agent') : undefined,
    ip: req.ip,
  };
}

// Admin/support surface (S1-49..S1-51). Support sign-in is password + TOTP
// only — there is deliberately no Google sign-in endpoint for support/admin
// accounts (D-09). The status/suspend/plan handlers below are guard
// demonstrations: the role matrix is enforced now, the real deployment,
// audit, store-suspension and plan operations land with the AD epic.
function createAdminController(authService) {
  async function supportLogin(req, res, next) {
    try {
      const result = await authService.supportLogin(req.body || {}, requestMeta(req));
      if (result.enrolmentRequired) {
        // Password verified but TOTP not yet enrolled: limited state, NO
        // session/tokens are issued until enrolment completes.
        return res.status(403).json({
          enrolmentRequired: true,
          twoFactorEnrolmentRequired: true,
          user: result.user,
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

  // super_admin only. Support (and merchants) are refused 403 by the guard
  // before this runs; the operation itself is AD-epic work.
  async function suspendStore(req, res, next) {
    next(new AppError(501, 'Store suspension is not implemented yet', 'NOT_IMPLEMENTED'));
  }

  async function updatePlan(req, res, next) {
    next(new AppError(501, 'Plan changes are not implemented yet', 'NOT_IMPLEMENTED'));
  }

  return { supportLogin, status, suspendStore, updatePlan };
}

module.exports = { createAdminController };
