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

function createAuthController(authService) {
  async function register(req, res, next) {
    try {
      const user = await authService.register(req.body || {});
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

  async function verifyEmail(req, res, next) {
    try {
      const result = await authService.verifyEmail(req.query.token);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function resendVerification(req, res, next) {
    try {
      const result = await authService.resendVerification(req.body || {});
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function google(req, res, next) {
    try {
      const url = authService.getGoogleAuthUrl({
        termsAccepted: parseTermsAccepted(req.query.termsAccepted),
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
      const result = await authService.forgotPassword(req.body || {});
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function resetPassword(req, res, next) {
    try {
      const result = await authService.resetPassword(req.body || {});
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  // Platform-support invite accept (S1-44..S1-47). No public support
  // registration exists; this is reachable only with an invite token.
  async function acceptSupportInvite(req, res, next) {
    try {
      const result = await authService.acceptSupportInvite(req.body || {});
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  }

  // TOTP enrolment (mandatory for platform support before full sign-in).
  // Behind the enrolment-token guard in auth.routes.js.
  async function enrolTotp(req, res, next) {
    try {
      const result = await authService.enrolTotp(req.user._id || req.user.id);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  async function verifyTotpEnrolment(req, res, next) {
    try {
      const result = await authService.verifyTotpEnrolment(
        req.user._id || req.user.id,
        req.body || {},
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
    verifyEmail,
    resendVerification,
    google,
    googleCallback,
    forgotPassword,
    resetPassword,
    acceptSupportInvite,
    enrolTotp,
    verifyTotpEnrolment,
    me,
  };
}

module.exports = { createAuthController };
