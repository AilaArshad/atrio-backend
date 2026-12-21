const AppError = require('../utils/AppError');

// Tenant isolation (S1-5): the tenant boundary in Sprint 1 is the account.
// Every merchant-owned record carries the owning user's id, and a caller may
// only ever see or mutate records whose owner id equals the id in their
// access token (req.user, loaded by requireAuth). The owner id is always
// derived from the token, never from a client-supplied body/query value.
//
// A record owned by another account is answered exactly like a record that
// does not exist: a generic 404. Returning 403 would confirm the record
// exists and let one tenant probe another tenant's ids. 403 stays reserved
// for role failures (requireRole), where the route itself is not secret.
// See docs/tenant-isolation.md for the full pattern and checklist.

// Owner id of a record, whatever shape the repository returned: the record
// itself is the user (its own _id/id), or it points at its owner through a
// `user` / `owner` / `merchant` field (ObjectId, string, or populated doc).
function ownerIdOf(resource) {
  if (!resource || typeof resource !== 'object') return null;
  const owner = resource.user ?? resource.owner ?? resource.merchant ?? resource;
  if (!owner || typeof owner !== 'object') return owner == null ? null : String(owner);
  const id = owner._id ?? owner.id;
  return id == null ? null : String(id);
}

function isOwner(callerId, resource) {
  if (callerId == null) return false;
  const ownerId = ownerIdOf(resource);
  return ownerId !== null && ownerId === String(callerId);
}

// Throws the generic not-found error when the record is missing OR belongs
// to another tenant; both cases are deliberately indistinguishable. Pass
// the resource's public name/code so the 404 matches the endpoint's
// existing contract (e.g. 'Session', 'SESSION_NOT_FOUND').
function assertOwnership(callerId, resource, { resourceName = 'Resource', code } = {}) {
  if (!isOwner(callerId, resource)) {
    throw new AppError(
      404,
      `${resourceName} not found`,
      code || `${resourceName.toUpperCase().replace(/\s+/g, '_')}_NOT_FOUND`,
    );
  }
  return resource;
}

// Express middleware form for routes that load a record by id: loads it,
// asserts the caller owns it, and attaches it as req.resource. Loading is
// injected so repositories stay the only data-access layer.
//
//   router.delete(
//     '/things/:id',
//     requireAuth,
//     requireOwnership((req) => thingRepository.findById(req.params.id), {
//       resourceName: 'Thing',
//     }),
//     controller.remove,
//   );
function requireOwnership(loadResource, options = {}) {
  return async function requireOwnershipMiddleware(req, res, next) {
    try {
      const callerId = req.user && (req.user._id || req.user.id);
      if (callerId == null) {
        throw new AppError(401, 'Authentication required', 'UNAUTHORIZED');
      }
      const resource = await loadResource(req);
      req.resource = assertOwnership(callerId, resource, options);
      next();
    } catch (err) {
      next(err);
    }
  };
}

module.exports = { ownerIdOf, isOwner, assertOwnership, requireOwnership };
