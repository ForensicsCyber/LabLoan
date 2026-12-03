const path = require('path');
const express = require('express');
const { verifyPassword, hashPassword } = require('./security/password');
const db = require('./db');
const { createSessionSecurity } = require('./security/session');
const { csrfProtection, keepCsrfTokenAcrossRegenerate } = require('./security/csrf');
const { applySecurityHeaders } = require('./security/headers');
const { createLockoutProtection } = require('./security/lockout');
// SEC-03: object-level access control on loans.
// SEC-04: role and workflow rules (status transitions, role/user changes, pending-only student edits).
const {
  isStaff, denyLoan, requireLoanAccess, loanWriteScope,
  parseId, sendRefusal, checkRoleValue, checkLoanStatusValue, checkLoanTransition,
  requireLoanModifiable, requireCurrentRole,
  checkRoleChange, checkUserDelete, UPDATE_ROLE_SQL, DELETE_USER_SQL,
} = require('./security/access');
// SEC-07: one validation layer. Every route that reads request input runs validateRequest()
// with its schema before its first database call, and the handler reads only req.valid.
// Invalid input answers 400 with a message per field and nothing is written.
const {
  SCHEMAS, validateRequest, formValues, checkLoanEquipment, EQUIPMENT_UNAVAILABLE,
  INSERT_LOAN_SQL, LOAN_EQUIPMENT_GUARD_SQL,
} = require('./security/validate');
// SEC-08: security event log (logs/security.log + console) and reference IDs for error pages.
// access.js, csrf.js and validate.js log their own refusals; the routes below log logins,
// role changes, user deletions, loan status changes and unexpected errors.
const { EVENTS, RESULTS, assignReferenceId, logSecurityEvent, logServerError } = require('./security/logger');

// SEC-05: validates SESSION_SECRET and timeouts; throws (app refuses to start) if invalid.
const sessions = createSessionSecurity();
const lockout = createLockoutProtection();

const app = express();
// SEC-06: first, so every response (static files and error pages too) gets the headers.
applySecurityHeaders(app);
// SEC-08: straight after the headers, so every request has a reference ID for its log lines
// and error page.
app.use(assignReferenceId);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(sessions.store);
// SEC-06: after body parsing and session loading, before timeouts and every route.
app.use(csrfProtection);
app.use(sessions.enforceTimeouts);

// Make the logged-in user and flash message available to every view
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
});

const flash = (req, type, text) => { req.session.flash = { type, text }; };

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session.user || !roles.includes(req.session.user.role)) {
      logSecurityEvent(req, EVENTS.ACCESS_DENIED, RESULTS.DENIED, {
        httpStatus: 403, reason: 'role_not_permitted',
        role: req.session.user ? req.session.user.role : null, requiredRoles: roles,
      });
      return res.status(403).render('error', { title: 'Forbidden', message: 'You do not have access to this page.' });
    }
    next();
  };
}
// isStaff now comes from ./security/access (single definition, same logic as before).

// SEC-07: helpers that re-show a form with per-field messages (used for 200 and 400 answers).
const EQUIPMENT_FIELDS = ['name', 'category', 'description', 'status'];
const LOAN_FIELDS = ['equipment_id', 'start_date', 'end_date', 'purpose'];

const equipmentNotFound = (res) =>
  res.status(404).render('error', { title: 'Not found', message: 'Equipment not found.' });

function renderEquipmentForm(res, status, item, errors = {}) {
  res.status(status).render('equipment_form', { title: item.id ? 'Edit equipment' : 'Add equipment', item, errors });
}

// SEC-08: the database-backed SEC-07 equipment rule is logged like any other validation failure.
function logEquipmentRejected(req, equipmentId, problem) {
  logSecurityEvent(req, EVENTS.VALIDATION_FAILURE, RESULTS.FAILURE, {
    httpStatus: 400, fields: ['equipment_id'], equipmentId,
    reason: problem.equipment_id === EQUIPMENT_UNAVAILABLE ? 'equipment_unavailable' : 'equipment_not_found',
  });
}

// The equipment list offers only items that can be chosen: available ones, plus the item the
// loan already has (`keepEquipmentId`) when editing.
function renderLoanForm(res, status, loan, errors = {}, keepEquipmentId = null) {
  const equipment = db
    .prepare("SELECT * FROM equipment WHERE status = 'available' OR id = ? ORDER BY name")
    .all(keepEquipmentId);
  res.status(status).render('loan_form', {
    title: loan.id ? 'Edit loan request' : 'Request a loan', loan, equipment, errors,
  });
}

// ---------- Auth ----------
// SEC-08: SEC-02 lockout events. `account` is the database row, so the logged username is the
// stored one, never the submitted text. lockedUntil is written as ISO 8601 UTC, like `time`.
function logLockout(req, account, reason, state) {
  const until = state ? new Date(state.lockedUntil) : null;
  logSecurityEvent(req, EVENTS.LOCKOUT, RESULTS.BLOCKED, {
    userId: account.id,
    username: account.username,
    reason,
    failedAttempts: state ? state.failedAttempts : null,
    // null rather than an exception if LOCKOUT_MINUTES is so large the time is not a valid date
    lockedUntil: until && !Number.isNaN(until.getTime()) ? until.toISOString() : null,
  });
}

app.get('/', (req, res) => res.redirect(req.session.user ? '/dashboard' : '/login'));

app.get('/login', (req, res) => res.render('login', { title: 'Sign in' }));
app.post('/login',
  lockout.rateLimit,
  validateRequest(SCHEMAS.login, (req, res, errors) =>
    res.status(400).render('login', {
      title: 'Sign in',
      flash: { type: 'error', text: Object.values(errors).join(' ') }
    })),
  (req, res, next) => {
    const { username, password } = req.valid;
    const u = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    const accountLocked = lockout.isLocked(username);

    // Compare against a dummy hash as well as the real hash. Unknown usernames
    // perform two dummy comparisons, keeping the expensive work similar for both
    // unknown usernames and known usernames with incorrect passwords.
    const passwordMatches = u
      ? verifyPassword(password, u.password_hash)
      : verifyPassword(password, lockout.dummyPasswordHash);
    verifyPassword(password, lockout.dummyPasswordHash);

    if (!u || accountLocked || !passwordMatches) {
      let failure;
      if (u && !accountLocked) failure = lockout.recordFailure(username);

      // Log only the stored username for a real account, never untrusted input.
      logSecurityEvent(req, EVENTS.LOGIN_FAILURE, RESULTS.FAILURE, u
        ? {
            userId: u.id,
            username: u.username,
            reason: accountLocked ? 'account_locked' : 'wrong_password'
          }
        : { userId: null, reason: 'unknown_username' });

      // SEC-08: lockout events, for a real account only. One line when this failure locks the
      // account, and one each time a locked account is refused. The response below is unchanged.
      if (u && accountLocked) logLockout(req, u, 'account_locked', lockout.lockState(username));
      else if (failure && failure.lockedNow) logLockout(req, u, 'too_many_failures', failure);

      flash(req, 'error', 'Invalid username or password.');
      return res.redirect('/login');
    }

    const user = {
      id: u.id,
      username: u.username,
      full_name: u.full_name,
      role: u.role
    };

    const restoreCsrfToken = keepCsrfTokenAcrossRegenerate(req);
    sessions.establishSession(req, user, (err) => {
      if (err) return next(err);
      restoreCsrfToken();

      logSecurityEvent(req, EVENTS.LOGIN_SUCCESS, RESULTS.SUCCESS, {
        userId: user.id,
        username: user.username,
        role: user.role
      });

      lockout.resetFailures(username);
      res.redirect('/dashboard');
    });
  });

app.get('/register', (req, res) => res.render('register', { title: 'Create account', errors: {}, values: {} }));
// SEC-07: full name, username and password (SEC-01 policy included) are all checked in the
// validation layer; a rejected form is re-shown with 400 and the password is never echoed.
app.post('/register',
  validateRequest(SCHEMAS.register, (req, res, errors) =>
    res.status(400).render('register', {
      title: 'Create account', errors, values: formValues(req.body, ['full_name', 'username']),
    })),
  (req, res) => {
    const { username, full_name, password } = req.valid;
    try {
      db.prepare('INSERT INTO users (username, full_name, password_hash) VALUES (?,?,?)')
        .run(username, full_name, hashPassword(password));
    } catch (e) {
      flash(req, 'error', 'Username already taken.');
      return res.redirect('/register');
    }

    flash(req, 'success', 'Account created. Please sign in.');
    res.redirect('/login');
  });

app.post('/logout', validateRequest(SCHEMAS.noFields), (req, res, next) =>
  sessions.endSession(req, res, (err) => (err ? next(err) : res.redirect('/login'))));

// ---------- Dashboard ----------
app.get('/dashboard', requireLogin, (req, res) => {
  const u = req.session.user;
  const stats = {
    equipment: db.prepare('SELECT COUNT(*) n FROM equipment').get().n,
    available: db.prepare("SELECT COUNT(*) n FROM equipment WHERE status='available'").get().n,
    pending: isStaff(u)
      ? db.prepare("SELECT COUNT(*) n FROM loans WHERE status='pending'").get().n
      : db.prepare("SELECT COUNT(*) n FROM loans WHERE status='pending' AND user_id=?").get(u.id).n,
    active: isStaff(u)
      ? db.prepare("SELECT COUNT(*) n FROM loans WHERE status='approved'").get().n
      : db.prepare("SELECT COUNT(*) n FROM loans WHERE status='approved' AND user_id=?").get(u.id).n,
  };
  res.render('dashboard', { title: 'Dashboard', stats });
});

// ---------- Equipment (CRUD) ----------
app.get('/equipment', requireLogin, validateRequest(SCHEMAS.equipmentSearch), (req, res) => {
  const q = req.valid.q;
  const items = db.prepare('SELECT * FROM equipment WHERE name LIKE ? OR category LIKE ? ORDER BY name')
    .all(`%${q}%`, `%${q}%`);
  res.render('equipment', { title: 'Equipment', items, q });
});

app.get('/equipment/new', requireLogin, requireRole('technician', 'admin'), (req, res) =>
  renderEquipmentForm(res, 200, {}));

app.post('/equipment', requireLogin, requireRole('technician', 'admin'),
  validateRequest(SCHEMAS.equipmentCreate, (req, res, errors) =>
    renderEquipmentForm(res, 400, formValues(req.body, EQUIPMENT_FIELDS), errors)),
  (req, res) => {
    const { name, category, description, status } = req.valid;
    db.prepare('INSERT INTO equipment (name, category, description, status) VALUES (?,?,?,?)')
      .run(name, category, description, status);
    flash(req, 'success', 'Equipment added.');
    res.redirect('/equipment');
  });

app.get('/equipment/:id/edit', requireLogin, requireRole('technician', 'admin'), (req, res) => {
  const id = parseId(req.params.id);
  const item = id === null ? undefined : db.prepare('SELECT * FROM equipment WHERE id = ?').get(id);
  if (!item) return equipmentNotFound(res);
  renderEquipmentForm(res, 200, item);
});

app.post('/equipment/:id', requireLogin, requireRole('technician', 'admin'),
  validateRequest(SCHEMAS.equipmentUpdate, (req, res, errors) => {
    const id = parseId(req.params.id);
    if (id === null) return equipmentNotFound(res);
    return renderEquipmentForm(res, 400, { id, ...formValues(req.body, EQUIPMENT_FIELDS) }, errors);
  }),
  (req, res) => {
    const id = parseId(req.params.id);
    if (id === null) return equipmentNotFound(res);
    const { name, category, description, status } = req.valid;
    const result = db.prepare('UPDATE equipment SET name=?, category=?, description=?, status=? WHERE id=?')
      .run(name, category, description, status, id);
    if (Number(result.changes) === 0) return equipmentNotFound(res);
    flash(req, 'success', 'Equipment updated.');
    res.redirect('/equipment');
  });

app.post('/equipment/:id/delete', requireLogin, requireRole('technician', 'admin'),
  validateRequest(SCHEMAS.noFields),
  (req, res) => {
    const id = parseId(req.params.id);
    if (id === null) return equipmentNotFound(res);
    const result = db.prepare('DELETE FROM equipment WHERE id = ?').run(id);
    if (Number(result.changes) === 0) return equipmentNotFound(res);
    flash(req, 'success', 'Equipment deleted.');
    res.redirect('/equipment');
  });

// ---------- Loans (CRUD) ----------
const loanQuery = `SELECT l.*, e.name AS equipment_name, u.full_name AS borrower
  FROM loans l JOIN equipment e ON e.id = l.equipment_id JOIN users u ON u.id = l.user_id`;

// SEC-03: students only ever get their own rows; staff get all rows.
app.get('/loans', requireLogin, (req, res) => {
  const u = req.session.user;
  const loans = isStaff(u)
    ? db.prepare(`${loanQuery} ORDER BY l.created_at DESC`).all()
    : db.prepare(`${loanQuery} WHERE l.user_id = ? ORDER BY l.created_at DESC`).all(u.id);
  res.render('loans', { title: isStaff(u) ? 'All loan requests' : 'My loans', loans });
});

app.get('/loans/new', requireLogin, validateRequest(SCHEMAS.loanPrefill), (req, res) =>
  renderLoanForm(res, 200, { equipment_id: req.valid.equipment || '' }));

// SEC-03: the owner is always the session user, never a value from the request body.
// SEC-07: fields are checked first; then the equipment must exist and be available; the
// INSERT itself only matches an available item.
app.post('/loans', requireLogin,
  validateRequest(SCHEMAS.loan, (req, res, errors) =>
    renderLoanForm(res, 400, formValues(req.body, LOAN_FIELDS), errors)),
  (req, res) => {
    const v = req.valid;
    const problem = checkLoanEquipment(v.equipment_id);
    if (problem) {
      logEquipmentRejected(req, v.equipment_id, problem);
      return renderLoanForm(res, 400, v, problem);
    }
    const result = db.prepare(INSERT_LOAN_SQL)
      .run(req.session.user.id, v.start_date, v.end_date, v.purpose, v.equipment_id);
    if (Number(result.changes) === 0) {
      const unavailable = { equipment_id: EQUIPMENT_UNAVAILABLE };
      logEquipmentRejected(req, v.equipment_id, unavailable);
      return renderLoanForm(res, 400, v, unavailable);
    }
    flash(req, 'success', 'Loan request submitted.');
    res.redirect('/loans');
  });

// SEC-03: every route below that takes a loan id runs requireLoanAccess first.
// It answers 404 (same page as "not found") unless the user owns the loan or is staff.
// SEC-04: the edit/update/delete routes then run requireLoanModifiable, which refuses (403)
// a student's attempt to change a loan that is no longer pending.
// SEC-07: on POST routes the validation layer runs before requireLoanAccess (its first database
// call). Its 400 answer does not depend on whether the loan exists or whose it is, so it reveals
// nothing SEC-03 hides.
// SEC-08: every denyLoan() call logs access_denied with a reason; the page is unchanged.
app.get('/loans/:id', requireLogin, requireLoanAccess, (req, res) => {
  const loan = db.prepare(`${loanQuery} WHERE l.id = ?`).get(req.loan.id);
  if (!loan) return denyLoan(res, 'loan_not_found', { loanId: req.loan.id });
  res.render('loan_detail', { title: `Loan #${loan.id}`, loan });
});

app.get('/loans/:id/edit', requireLogin, requireLoanAccess, requireLoanModifiable, (req, res) =>
  renderLoanForm(res, 200, req.loan, {}, req.loan.equipment_id));

app.post('/loans/:id', requireLogin,
  validateRequest(SCHEMAS.loan, (req, res, errors) => {
    const id = parseId(req.params.id);
    if (id === null) return denyLoan(res, 'invalid_loan_id', { pathId: req.params.id });
    const loan = { id, ...formValues(req.body, LOAN_FIELDS) };
    return renderLoanForm(res, 400, loan, errors, parseId(loan.equipment_id));
  }),
  requireLoanAccess, requireLoanModifiable,
  (req, res) => {
    const v = req.valid;
    // Keeping the loan's own item is allowed; switching to another item needs it to be available.
    const problem = checkLoanEquipment(v.equipment_id, req.loan.equipment_id);
    if (problem) {
      logEquipmentRejected(req, v.equipment_id, problem);
      return renderLoanForm(res, 400, { id: req.loan.id, ...v }, problem, req.loan.equipment_id);
    }
    const scope = loanWriteScope(req.session.user);
    const result = db
      .prepare(`UPDATE loans SET equipment_id=?, start_date=?, end_date=?, purpose=? WHERE id=?${scope.sql}${LOAN_EQUIPMENT_GUARD_SQL}`)
      .run(v.equipment_id, v.start_date, v.end_date, v.purpose, req.loan.id, ...scope.params, v.equipment_id);
    if (Number(result.changes) === 0) return denyLoan(res, 'write_guard_refused', { loanId: req.loan.id });
    flash(req, 'success', 'Loan request updated.');
    res.redirect(`/loans/${req.loan.id}`);
  });

app.post('/loans/:id/delete', requireLogin, validateRequest(SCHEMAS.noFields),
  requireLoanAccess, requireLoanModifiable,
  (req, res) => {
    const scope = loanWriteScope(req.session.user);
    const result = db
      .prepare(`DELETE FROM loans WHERE id = ?${scope.sql}`)
      .run(req.loan.id, ...scope.params);
    if (Number(result.changes) === 0) return denyLoan(res, 'write_guard_refused', { loanId: req.loan.id });
    flash(req, 'success', 'Loan request deleted.');
    res.redirect('/loans');
  });

// SEC-04: staff decision (approve / reject / mark returned).
// - Caller must currently be a technician or admin in the database (not just in the session).
// - The new status must be a known value (400), and the move from the loan's CURRENT status
//   must be pending -> approved|rejected or approved -> returned (409 otherwise).
// - The UPDATE only matches if the status is still the one we checked, and the equipment
//   update happens in the same transaction, so a refused or failed change leaves nothing half-done.
// - Approval also needs the equipment to be 'available' RIGHT NOW: the equipment UPDATE inside the
//   transaction only matches an available item. If it matches nothing, the whole transaction is
//   rolled back (the loan stays as it was) and the answer is 409.
// SEC-07: the status value is checked by the validation layer before requireCurrentRole's lookup;
// SEC-04's own value check stays in place as a second line.
// SEC-08: every outcome after the role check is logged as loan_status_change (success or failure).
app.post('/loans/:id/status', requireLogin, validateRequest(SCHEMAS.loanStatus),
  requireCurrentRole('technician', 'admin'),
  (req, res) => {
    const status = req.valid.status;
    const logOutcome = (result, details) =>
      logSecurityEvent(req, EVENTS.LOAN_STATUS_CHANGE, result, { toStatus: status, ...details });

    const valueVerdict = checkLoanStatusValue(status);
    if (!valueVerdict.ok) {
      logOutcome(RESULTS.FAILURE, { httpStatus: valueVerdict.status, reason: valueVerdict.message });
      return sendRefusal(res, valueVerdict);
    }

    const id = parseId(req.params.id);
    const loan = id === null ? undefined : db.prepare('SELECT * FROM loans WHERE id = ?').get(id);
    if (!loan) {
      logOutcome(RESULTS.FAILURE, { httpStatus: 404, reason: 'loan_not_found', pathId: req.params.id });
      return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });
    }
    const loanDetails = { loanId: loan.id, fromStatus: loan.status, equipmentId: loan.equipment_id };

    const moveVerdict = checkLoanTransition(loan.status, status);
    if (!moveVerdict.ok) {
      logOutcome(RESULTS.FAILURE, { ...loanDetails, httpStatus: moveVerdict.status, reason: moveVerdict.message });
      return sendRefusal(res, moveVerdict);
    }

    let changed = 0;
    let equipmentTaken = true;
    db.exec('BEGIN');
    try {
      changed = Number(db.prepare('UPDATE loans SET status = ? WHERE id = ? AND status = ?')
        .run(status, loan.id, loan.status).changes);
      if (changed === 1) {
        if (status === 'approved') {
          // Approval only succeeds if the item is still available. The check is the UPDATE's own
          // WHERE clause, so it is decided inside the transaction, not from an earlier read.
          equipmentTaken = Number(db.prepare("UPDATE equipment SET status='on_loan' WHERE id=? AND status='available'")
            .run(loan.equipment_id).changes) === 1;
        }
        if (status === 'returned') db.prepare("UPDATE equipment SET status='available' WHERE id=?").run(loan.equipment_id);
      }
      // If the item was not available, undo the loan status change too: nothing is half-applied.
      db.exec(equipmentTaken ? 'COMMIT' : 'ROLLBACK');
    } catch (e) {
      db.exec('ROLLBACK');
      logOutcome(RESULTS.FAILURE, { ...loanDetails, httpStatus: 500, reason: 'database_error_rolled_back' });
      throw e;
    }
    if (!equipmentTaken) {
      const item = db.prepare('SELECT status FROM equipment WHERE id = ?').get(loan.equipment_id);
      logOutcome(RESULTS.FAILURE, {
        ...loanDetails, httpStatus: 409, reason: 'equipment_not_available', equipmentStatus: item ? item.status : null,
      });
      return res.status(409).render('error', {
        title: 'Not allowed', message: 'This item is no longer available, so the loan cannot be approved.',
      });
    }
    if (changed !== 1) {
      logOutcome(RESULTS.FAILURE, { ...loanDetails, httpStatus: 409, reason: 'changed_concurrently' });
      return res.status(409).render('error', { title: 'Not allowed', message: 'This loan was changed by someone else. Please reload.' });
    }

    logOutcome(RESULTS.SUCCESS, loanDetails);
    flash(req, 'success', `Loan marked as ${status}.`);
    res.redirect(`/loans/${loan.id}`);
  });

// ---------- Admin: user management ----------
app.get('/admin/users', requireLogin, requireRole('admin'), (req, res) => {
  const users = db.prepare('SELECT id, username, full_name, role, created_at FROM users ORDER BY id').all();
  res.render('users', { title: 'Users', users });
});

const countAdmins = () => db.prepare("SELECT COUNT(*) n FROM users WHERE role = 'admin'").get().n;

// SEC-04: only a current admin may change roles. The role must be a known value (400); an
// admin cannot change their own role; the last admin cannot be demoted (the SQL guard repeats this).
// SEC-07: the role value is checked by the validation layer first; SEC-04's check stays as a second line.
// SEC-08: every outcome after the admin check is logged as role_change (success or failure).
app.post('/admin/users/:id/role', requireLogin, validateRequest(SCHEMAS.role), requireCurrentRole('admin'),
  (req, res) => {
    const role = req.valid.role;
    const logOutcome = (result, details) =>
      logSecurityEvent(req, EVENTS.ROLE_CHANGE, result, { toRole: role, ...details });

    const valueVerdict = checkRoleValue(role);
    if (!valueVerdict.ok) {
      logOutcome(RESULTS.FAILURE, { httpStatus: valueVerdict.status, reason: valueVerdict.message });
      return sendRefusal(res, valueVerdict);
    }

    const id = parseId(req.params.id);
    const target = id === null ? undefined : db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(id);
    if (!target) {
      logOutcome(RESULTS.FAILURE, { httpStatus: 404, reason: 'user_not_found', pathId: req.params.id });
      return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });
    }
    const targetDetails = { targetUserId: target.id, targetUsername: target.username, fromRole: target.role };

    const verdict = checkRoleChange(req.actor, target, role, countAdmins());
    if (!verdict.ok) {
      logOutcome(RESULTS.FAILURE, { ...targetDetails, httpStatus: verdict.status, reason: verdict.message });
      return sendRefusal(res, verdict);
    }

    const result = db.prepare(UPDATE_ROLE_SQL).run(role, target.id, role);
    if (Number(result.changes) === 0) {
      logOutcome(RESULTS.FAILURE, { ...targetDetails, httpStatus: 409, reason: 'last_admin_sql_guard' });
      return res.status(409).render('error', { title: 'Not allowed', message: 'The last admin cannot be demoted.' });
    }
    logOutcome(RESULTS.SUCCESS, targetDetails);
    flash(req, 'success', 'Role updated.');
    res.redirect('/admin/users');
  });

// SEC-04: only a current admin may delete users. Nobody can delete their own account and the
// last admin cannot be deleted (the SQL guard repeats this).
// SEC-08: every outcome after the admin check is logged as user_deletion (success or failure).
app.post('/admin/users/:id/delete', requireLogin, validateRequest(SCHEMAS.noFields), requireCurrentRole('admin'),
  (req, res) => {
    const logOutcome = (result, details) => logSecurityEvent(req, EVENTS.USER_DELETION, result, details);

    const id = parseId(req.params.id);
    const target = id === null ? undefined : db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(id);
    if (!target) {
      logOutcome(RESULTS.FAILURE, { httpStatus: 404, reason: 'user_not_found', pathId: req.params.id });
      return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });
    }
    const targetDetails = { targetUserId: target.id, targetUsername: target.username, targetRole: target.role };

    const verdict = checkUserDelete(req.actor, target, countAdmins());
    if (!verdict.ok) {
      logOutcome(RESULTS.FAILURE, { ...targetDetails, httpStatus: verdict.status, reason: verdict.message });
      return sendRefusal(res, verdict);
    }

    let result;
    try {
      result = db.prepare(DELETE_USER_SQL).run(target.id);
    } catch (e) {
      logOutcome(RESULTS.FAILURE, { ...targetDetails, httpStatus: 500, reason: 'database_error' });
      throw e;
    }
    if (Number(result.changes) === 0) {
      logOutcome(RESULTS.FAILURE, { ...targetDetails, httpStatus: 409, reason: 'last_admin_sql_guard' });
      return res.status(409).render('error', { title: 'Not allowed', message: 'The last admin cannot be deleted.' });
    }
    logOutcome(RESULTS.SUCCESS, targetDetails);
    flash(req, 'success', 'User deleted.');
    res.redirect('/admin/users');
  });

// ---------- Errors ----------
app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'Page not found.' }));

// SEC-08: unexpected errors. The page shows only a generic message and the request's reference
// ID. The error itself (stack trace, SQL message, file paths) goes only to the server log, as a
// server_error line carrying the same reference ID. 4xx errors raised by Express or the body
// parser (malformed %-encoding, body too large) keep their status, get a generic page too, and
// are logged as validation_failure.
// This handler never throws and never passes the error on with next(err): Express's built-in
// handler would print the stack trace to the browser when NODE_ENV is not 'production'.
const SERVER_ERROR_MESSAGE = 'Something went wrong and your request was not completed. ' +
  'If it keeps happening, contact the lab administrator and quote the reference ID below.';
const BAD_REQUEST_MESSAGE = 'The request could not be processed. Go back, reload the page and try again.';

function clientErrorStatus(err) {
  const status = err !== null && typeof err === 'object' ? (err.status || err.statusCode) : undefined;
  return Number.isInteger(status) && status >= 400 && status < 500 ? status : null;
}

// Last resort if the error page itself cannot be rendered: plain text, still nothing internal.
function sendPlainError(res, status, title, referenceId) {
  try {
    if (res.headersSent) return res.destroy();
    res.status(status).type('text/plain').send(`${title}. Reference ID: ${referenceId}`);
  } catch {
    res.destroy();
  }
}

app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars -- Express needs all 4 parameters
  const referenceId = req.referenceId || res.locals.referenceId || 'unavailable';
  const clientStatus = clientErrorStatus(err);
  const status = clientStatus || 500;
  const title = clientStatus ? 'Bad request' : 'Server error';
  try {
    if (clientStatus) {
      logSecurityEvent(req, EVENTS.VALIDATION_FAILURE, RESULTS.FAILURE, {
        httpStatus: status, reason: typeof err.type === 'string' ? err.type : 'malformed_request',
      });
    } else {
      logServerError(req, err);
    }
    // A response that has already started cannot be replaced; drop the connection instead.
    if (res.headersSent) return res.destroy();
    res.status(status).render('error', {
      title,
      message: clientStatus ? BAD_REQUEST_MESSAGE : SERVER_ERROR_MESSAGE,
      referenceId,
      // Passed explicitly (as csrf.js does) so the page renders even if the error happened
      // before the middleware that sets these.
      user: res.locals.user || (req.session && req.session.user) || null,
      flash: res.locals.flash || null,
    }, (renderErr, html) => {
      if (renderErr) {
        logServerError(req, renderErr);
        return sendPlainError(res, status, title, referenceId);
      }
      res.send(html);
    });
  } catch (handlerErr) {
    logServerError(req, handlerErr);
    sendPlainError(res, status, title, referenceId);
  }
});

const PORT = process.env.PORT || 3000;
if (require.main === module) app.listen(PORT, () => console.log(`LabLoan running on http://localhost:${PORT}`));