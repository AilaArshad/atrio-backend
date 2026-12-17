// Merchant-facing placeholder endpoints (S1-14..S1-17). The real publish
// and AI-quota endpoints arrive in later sprints; publish-readiness exists
// now so the verified-email gate (requireVerifiedEmail) is exercised by a
// real route and the frontend can check readiness before showing publish
// or AI actions. It changes no state.
function createMerchantController() {
  // Behind requireAuth + requireVerifiedEmail: reaching this handler means
  // the caller passed the gate (verified merchant, or an exempt
  // admin/support account).
  async function publishReadiness(req, res) {
    res.status(200).json({
      publishReady: true,
      emailVerified: Boolean(req.user && req.user.emailVerified),
      role: (req.user && req.user.role) || 'merchant',
    });
  }

  return { publishReadiness };
}

module.exports = { createMerchantController };
