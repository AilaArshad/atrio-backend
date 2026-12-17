function parseTermsAccepted(value) {
  return value === true || value === 'true';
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
      const result = await authService.login(req.body || {});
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
      const result = await authService.googleCallback({
        code: req.query.code,
        state: req.query.state,
        termsAccepted: parseTermsAccepted(req.query.termsAccepted),
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  }

  return { register, login, verifyEmail, resendVerification, google, googleCallback };
}

module.exports = { createAuthController };
