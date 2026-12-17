const { publicUser } = require('../services/auth.service');

function parseTermsAccepted(value) {
  return value === true || value === 'true';
}

function requestMeta(req) {
  return {
    userAgent: req.get ? req.get('user-agent') : undefined,
    ip: req.ip,
  };
}

function createAuthController(authService, adminService) {
  async function register(req, res, next) {
    try {
      const user = await authService.register(req.body || {}, requestMeta(req));
      res.status(201).json({ user });
    } catch (err) {
      next(err);
    }
  }

  async function login(req, res, next) {
    try {
      const result = await authService.login(req.body || {}, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function refresh(req, res, next) {
    try {
      const result = await authService.refresh(req.body || {}, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function logout(req, res, next) {
    try {
      const result = await authService.logout({
        userId: req.user && (req.user._id || req.user.id),
        sessionId: (req.auth && req.auth.sid) || (req.user && req.user.sessionId),
        familyId: (req.auth && req.auth.familyId) || (req.user && req.user.familyId),
        refreshToken: req.body && req.body.refreshToken,
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function listSessions(req, res, next) {
    try {
      const result = await authService.listSessions({
        userId: req.user && (req.user._id || req.user.id),
        sessionId: (req.auth && req.auth.sid) || (req.user && req.user.sessionId),
        familyId: (req.auth && req.auth.familyId) || (req.user && req.user.familyId),
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function revokeSession(req, res, next) {
    try {
      const result = await authService.revokeSession({
        userId: req.user && (req.user._id || req.user.id),
        targetSessionId: req.params.id,
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function verifyEmail(req, res, next) {
    try {
      const result = await authService.verifyEmail(req.query.token, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function resendVerification(req, res, next) {
    try {
      const result = await authService.resendVerification(req.body || {}, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function google(req, res, next) {
    try {
      const url = authService.getGoogleAuthUrl({
        termsAccepted: parseTermsAccepted(req.query.termsAccepted),
        mode: req.query.mode,
      });
      res.redirect(url);
    } catch (err) {
      next(err);
    }
  }

  async function googleCallback(req, res, next) {
    try {
      const result = await authService.googleCallback(
        {
          code: req.query.code,
          state: req.query.state,
          termsAccepted: parseTermsAccepted(req.query.termsAccepted),
        },
        requestMeta(req),
      );
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function forgotPassword(req, res, next) {
    try {
      const result = await authService.forgotPassword(req.body || {}, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function resetPassword(req, res, next) {
    try {
      const result = await authService.resetPassword(req.body || {}, requestMeta(req));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  // Platform-support invite accept (S1-44..S1-47). No public support
  // registration exists; this is reachable only with an invite token.
  async function acceptSupportInvite(req, res, next) {
    try {
      const result = await authService.acceptSupportInvite(req.body || {}, requestMeta(req));
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  }

  // Support TOTP enrolment aliases: same enrolment-token flow and shared
  // admin service as /api/admin/auth/2fa/* (one TOTP implementation).
  async function enrolSupportTotp(req, res, next) {
    try {
      const result = await adminService.enrolTotp(req.user);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function verifySupportTotp(req, res, next) {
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

  // Behind requireAuth; also proves pre-reset tokens are rejected.
  async function me(req, res) {
    res.status(200).json({ user: publicUser(req.user) });
  }

  return {
    register,
    login,
    refresh,
    logout,
    listSessions,
    revokeSession,
    verifyEmail,
    resendVerification,
    google,
    googleCallback,
    forgotPassword,
    resetPassword,
    acceptSupportInvite,
    enrolSupportTotp,
    verifySupportTotp,
    me,
  };
}

module.exports = { createAuthController };
