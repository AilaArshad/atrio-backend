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

  return { register, login, verifyEmail, resendVerification };
}

module.exports = { createAuthController };
