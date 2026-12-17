// Admin endpoints (S1-44..S1-47). Mounted behind requireAuth +
// requireRole('super_admin') in routes/admin.routes.js; the service
// re-checks the actor role as defence in depth.
function createAdminController(authService) {
  async function createSupportInvite(req, res, next) {
    try {
      const result = await authService.createSupportInvite(req.body || {}, req.user);
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  }

  return { createSupportInvite };
}

module.exports = { createAdminController };
