'use strict';

// SEC-03: object-level access control on loans.
//
// Rule: a loan may be accessed by (a) the student who owns it (loans.user_id equals the
// session user's id) or (b) lab staff (technician / admin). Everything else is treated
// exactly like "this loan does not exist": same status, same page, nothing is changed.
//
// The decision is made on the server from the session and the database row. Nothing the
// client sends (form fields, hidden inputs, other IDs) is used to decide who owns a loan.

const db = require('../db');

const STAFF_ROLES = new Set(['technician', 'admin']);

function isStaff(user) {
  return Boolean(user) && STAFF_ROLES.has(user.role);
}

// Accept only plain positive decimal integers ("12"). Anything else ("abc", "1.0", "1 OR 1=1",
// "-3", "0x1") cannot name a loan, so it is treated as not found.
function parseLoanId(raw) {
  if (typeof raw !== 'string' || !/^[0-9]{1,15}$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

// Pure decision function. `loan` is a row from the loans table.
function canAccessLoan(user, loan) {
  if (!user || !loan) return false;
  if (isStaff(user)) return true;
  return Number.isInteger(user.id) && Number.isInteger(loan.user_id) && loan.user_id === user.id;
}

// The single response used for "not found" AND "not yours", so the two cannot be told apart.
function denyLoan(res) {
  return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });
}

// Route middleware for every /loans/:id route that reads or changes one loan.
// Must run after requireLogin. On success it sets req.loan to the authorised row;
// handlers must use req.loan.id (a validated integer), never req.params.id.
function requireLoanAccess(req, res, next) {
  const id = parseLoanId(req.params.id);
  const loan = id === null ? undefined : db.prepare('SELECT * FROM loans WHERE id = ?').get(id);
  if (!canAccessLoan(req.session && req.session.user, loan)) return denyLoan(res);
  req.loan = loan;
  next();
}

// Defence in depth for writes: append this fixed SQL fragment (and its params) to an
// UPDATE/DELETE on loans so the statement itself only matches rows the user may change,
// even if the earlier check were ever bypassed or the row changed in between.
// Staff: no extra restriction. Everyone else: only their own rows.
function loanWriteScope(user) {
  if (isStaff(user)) return { sql: '', params: [] };
  return { sql: ' AND user_id = ?', params: [user && user.id] };
}

module.exports = { isStaff, parseLoanId, canAccessLoan, denyLoan, requireLoanAccess, loanWriteScope };
