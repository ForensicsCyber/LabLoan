'use strict';

// SEC-03: object-level access control on loans.
//
// Rule: a loan may be accessed by (a) the student who owns it (loans.user_id equals the
// session user's id) or (b) lab staff (technician / admin). Everything else is treated
// exactly like "this loan does not exist": same status, same page, nothing is changed.
//
// The decision is made on the server from the session and the database row. Nothing the
// client sends (form fields, hidden inputs, other IDs) is used to decide who owns a loan.
//
// SEC-04: role and workflow enforcement on the server.
//
// Every rule below is decided on the server from the database row, never from a value the
// client claims. Value checks answer 400, workflow/last-admin conflicts answer 409, and
// "you may not do that" answers 403. The SQL guards (UPDATE_ROLE_SQL, DELETE_USER_SQL,
// loanWriteScope) repeat the key rules inside the statement itself, so they still hold if
// an earlier check is bypassed or the data changed in between.
//
// SEC-08: every refusal made here (404 "not found / not yours", 403 not modifiable, 403 role)
// is logged as an access_denied event with the real reason. The reason is written to the
// server log only; the client still gets exactly the same page as before.

const db = require('../db');
const { EVENTS, RESULTS, logSecurityEvent } = require('./logger');

const STAFF_ROLES = new Set(['technician', 'admin']);

// SEC-04: allowed values. These mirror the CHECK constraints in src/db.js.
const ROLES = new Set(['student', 'technician', 'admin']);
const LOAN_STATUSES = new Set(['pending', 'approved', 'rejected', 'returned', 'cancelled']);

// SEC-04: the ONLY permitted loan status transitions (from -> set of allowed targets).
// A Map/Set is used (not a plain object) so inputs like "constructor" or "__proto__" can
// never match. Any state missing here (rejected, returned, cancelled) is final.
const LOAN_TRANSITIONS = new Map([
  ['pending', new Set(['approved', 'rejected'])],
  ['approved', new Set(['returned'])],
]);

function isStaff(user) {
  return Boolean(user) && STAFF_ROLES.has(user.role);
}

// Accept only plain positive decimal integers ("12"). Anything else ("abc", "1.0", "1 OR 1=1",
// "-3", "0x1") cannot name a record, so it is treated as not found.
function parseId(raw) {
  if (typeof raw !== 'string' || !/^[0-9]{1,15}$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}
// SEC-03 name kept so existing imports keep working.
const parseLoanId = parseId;

// Pure decision function. `loan` is a row from the loans table.
function canAccessLoan(user, loan) {
  if (!user || !loan) return false;
  if (isStaff(user)) return true;
  return Number.isInteger(user.id) && Number.isInteger(loan.user_id) && loan.user_id === user.id;
}

// The single response used for "not found" AND "not yours", so the two cannot be told apart.
// SEC-08: logs access_denied first. `reason`/`details` only reach the log, never the page.
// res.req is the request (Express sets it on every response), so existing denyLoan(res) calls
// keep working and are logged too.
function denyLoan(res, reason = 'loan_not_found_or_not_owner', details = {}) {
  logSecurityEvent(res.req, EVENTS.ACCESS_DENIED, RESULTS.DENIED, { ...details, httpStatus: 404, reason });
  return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });
}

// Route middleware for every /loans/:id route that reads or changes one loan.
// Must run after requireLogin. On success it sets req.loan to the authorised row;
// handlers must use req.loan.id (a validated integer), never req.params.id.
// SEC-03 fix (F-SEC03-01): the caller's role is read from the DATABASE on every loan request,
// not from the copy stored in the session at sign-in. Before this fix a demoted technician kept
// staff access to every loan until the session expired, because this check trusted the session
// role while SEC-04's requireCurrentRole re-read the database. currentUser() also refreshes the
// session copy, so later checks on the same request (requireLoanModifiable, loanWriteScope)
// see the same role. A deleted account returns { deleted: true } and is denied.
function currentUser(req) {
  const sessionUser = req.session && req.session.user;
  if (!sessionUser || !Number.isInteger(sessionUser.id)) return null;
  const row = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(sessionUser.id);
  if (!row) return { deleted: true };
  sessionUser.role = row.role;
  return sessionUser;
}

function requireLoanAccess(req, res, next) {
  const id = parseId(req.params.id);
  const loan = id === null ? undefined : db.prepare('SELECT * FROM loans WHERE id = ?').get(id);
  const current = currentUser(req);
  const user = current && !current.deleted ? current : null;
  if (!canAccessLoan(user, loan)) {
    let reason = 'not_loan_owner';
    if (id === null) reason = 'invalid_loan_id';
    else if (!loan) reason = 'loan_not_found';
    else if (current && current.deleted) reason = 'account_not_found';
    else if (!user) reason = 'not_signed_in';
    return denyLoan(res, reason, {
      pathId: req.params.id, loanId: id, loanOwnerId: loan ? loan.user_id : undefined,
      role: user ? user.role : null,
    });
  }
  req.loan = loan;
  next();
}

// ---------------------------------------------------------------------------------------
// SEC-04 helpers
// ---------------------------------------------------------------------------------------

// A "verdict" is either { ok: true } or { ok: false, status, title, message }.
const OK = Object.freeze({ ok: true });
function refusal(status, title, message) {
  return { ok: false, status, title, message };
}

// Render a refused verdict with its HTTP status (uses the existing 'error' view).
function sendRefusal(res, verdict) {
  return res.status(verdict.status).render('error', { title: verdict.title, message: verdict.message });
}

// 3: role must be exactly one of the allowed strings (arrays/objects/etc. are refused too).
function checkRoleValue(role) {
  return typeof role === 'string' && ROLES.has(role)
    ? OK
    : refusal(400, 'Bad request', 'Invalid role.');
}

// 3: status must be exactly one of the allowed strings.
function checkLoanStatusValue(status) {
  return typeof status === 'string' && LOAN_STATUSES.has(status)
    ? OK
    : refusal(400, 'Bad request', 'Invalid loan status.');
}

// 2: only pending -> approved|rejected and approved -> returned. Everything else is refused,
// including no-op changes (approved -> approved) and any move out of a final state.
function checkLoanTransition(from, to) {
  const allowed = typeof from === 'string' ? LOAN_TRANSITIONS.get(from) : undefined;
  if (allowed && typeof to === 'string' && allowed.has(to)) return OK;
  return refusal(409, 'Not allowed', `A ${from} loan cannot be changed to ${to}.`);
}

// 4: students may edit or delete a loan only while it is pending (and only their own, which
// requireLoanAccess has already established). Staff behaviour is unchanged from SEC-03.
function canModifyLoan(user, loan) {
  if (!canAccessLoan(user, loan)) return false;
  if (isStaff(user)) return true;
  return loan.status === 'pending';
}

// Route middleware: run after requireLoanAccess on every loan edit/delete route.
function requireLoanModifiable(req, res, next) {
  if (!canModifyLoan(req.session && req.session.user, req.loan)) {
    logSecurityEvent(req, EVENTS.ACCESS_DENIED, RESULTS.DENIED, {
      httpStatus: 403, reason: 'loan_not_modifiable',
      loanId: req.loan ? req.loan.id : null, loanStatus: req.loan ? req.loan.status : null,
    });
    return res.status(403).render('error', {
      title: 'Not allowed',
      message: 'Only pending loan requests can be changed.',
    });
  }
  next();
}

// 1: privileged routes check the caller's role in the DATABASE, not the role cached in the
// session. Otherwise a demoted or deleted account would keep its powers until its session
// expires (and two admins could demote each other and leave no admin). Sets req.actor to the
// fresh row and refreshes the session copy of the role. Run after requireLogin.
function requireCurrentRole(...roles) {
  return (req, res, next) => {
    const sessionUser = req.session && req.session.user;
    const row = sessionUser && Number.isInteger(sessionUser.id)
      ? db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(sessionUser.id)
      : undefined;
    if (!row || !roles.includes(row.role)) {
      logSecurityEvent(req, EVENTS.ACCESS_DENIED, RESULTS.DENIED, {
        httpStatus: 403, reason: row ? 'role_not_permitted' : 'account_not_found',
        role: row ? row.role : null, requiredRoles: roles,
      });
      return res.status(403).render('error', { title: 'Forbidden', message: 'You do not have access to this page.' });
    }
    sessionUser.role = row.role;
    req.actor = row;
    next();
  };
}

// 5: role change rules. `actor` and `target` are user rows; `adminCount` is the current number
// of admins. An admin may not change their own role (for an admin that is always a demotion;
// re-saving "admin" for themselves is a harmless no-op), and the last admin cannot be demoted.
function checkRoleChange(actor, target, newRole, adminCount) {
  if (actor.id === target.id && newRole !== target.role) {
    return refusal(403, 'Not allowed', 'You cannot change your own role.');
  }
  if (target.role === 'admin' && newRole !== 'admin' && adminCount <= 1) {
    return refusal(409, 'Not allowed', 'The last admin cannot be demoted.');
  }
  return OK;
}

// 5: delete rules. Nobody deletes their own account, and the last admin cannot be deleted.
function checkUserDelete(actor, target, adminCount) {
  if (actor.id === target.id) {
    return refusal(403, 'Not allowed', 'You cannot delete your own account.');
  }
  if (target.role === 'admin' && adminCount <= 1) {
    return refusal(409, 'Not allowed', 'The last admin cannot be deleted.');
  }
  return OK;
}

// 5 (defence in depth): these statements only match when at least one admin would remain
// afterwards, so the "last admin" rule holds even if the pre-checks were wrong or stale.
// UPDATE_ROLE_SQL params: (newRole, targetId, newRole).  DELETE_USER_SQL params: (targetId).
const UPDATE_ROLE_SQL =
  "UPDATE users SET role = ? WHERE id = ? AND (role <> 'admin' OR ? = 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)";
const DELETE_USER_SQL =
  "DELETE FROM users WHERE id = ? AND (role <> 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)";

// Defence in depth for writes: append this fixed SQL fragment (and its params) to an
// UPDATE/DELETE on loans so the statement itself only matches rows the user may change,
// even if the earlier check were ever bypassed or the row changed in between.
// Staff: no extra restriction. Everyone else: only their own rows, and (SEC-04) only while pending.
function loanWriteScope(user) {
  if (isStaff(user)) return { sql: '', params: [] };
  return { sql: ' AND user_id = ? AND status = ?', params: [user && user.id, 'pending'] };
}

module.exports = {
  // SEC-03
  isStaff, parseId, parseLoanId, canAccessLoan, denyLoan, requireLoanAccess, loanWriteScope, currentUser,
  // SEC-04
  sendRefusal, checkRoleValue, checkLoanStatusValue, checkLoanTransition,
  canModifyLoan, requireLoanModifiable, requireCurrentRole,
  checkRoleChange, checkUserDelete, UPDATE_ROLE_SQL, DELETE_USER_SQL,
};
