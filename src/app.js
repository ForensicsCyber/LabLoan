const path = require('path');
const express = require('express');
const { verifyPassword, hashPassword } = require('./security/password');
const db = require('./db');
const { createSessionSecurity } = require('./security/session');
const { csrfProtection, keepCsrfTokenAcrossRegenerate } = require('./security/csrf');
const { applySecurityHeaders } = require('./security/headers');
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

// SEC-05: validates SESSION_SECRET and timeouts; throws (app refuses to start) if invalid.
const sessions = createSessionSecurity();

const app = express();
// SEC-06: first, so every response (static files and error pages too) gets the headers.
applySecurityHeaders(app);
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
app.get('/', (req, res) => res.redirect(req.session.user ? '/dashboard' : '/login'));

app.get('/login', (req, res) => res.render('login', { title: 'Sign in' }));
app.post('/login',
  validateRequest(SCHEMAS.login, (req, res, errors) =>
    res.status(400).render('login', { title: 'Sign in', flash: { type: 'error', text: Object.values(errors).join(' ') } })),
  (req, res, next) => {
    const { username, password } = req.valid;
    const u = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!u || !verifyPassword(password, u.password_hash)) {
      flash(req, 'error', 'Invalid username or password.');
      return res.redirect('/login');
    }
    const user = { id: u.id, username: u.username, full_name: u.full_name, role: u.role };
    const restoreCsrfToken = keepCsrfTokenAcrossRegenerate(req);
    sessions.establishSession(req, user, (err) => {
      if (err) return next(err);
      restoreCsrfToken();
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
    if (problem) return renderLoanForm(res, 400, v, problem);
    const result = db.prepare(INSERT_LOAN_SQL)
      .run(req.session.user.id, v.start_date, v.end_date, v.purpose, v.equipment_id);
    if (Number(result.changes) === 0) return renderLoanForm(res, 400, v, { equipment_id: EQUIPMENT_UNAVAILABLE });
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
app.get('/loans/:id', requireLogin, requireLoanAccess, (req, res) => {
  const loan = db.prepare(`${loanQuery} WHERE l.id = ?`).get(req.loan.id);
  if (!loan) return denyLoan(res);
  res.render('loan_detail', { title: `Loan #${loan.id}`, loan });
});

app.get('/loans/:id/edit', requireLogin, requireLoanAccess, requireLoanModifiable, (req, res) =>
  renderLoanForm(res, 200, req.loan, {}, req.loan.equipment_id));

app.post('/loans/:id', requireLogin,
  validateRequest(SCHEMAS.loan, (req, res, errors) => {
    const id = parseId(req.params.id);
    if (id === null) return denyLoan(res);
    const loan = { id, ...formValues(req.body, LOAN_FIELDS) };
    return renderLoanForm(res, 400, loan, errors, parseId(loan.equipment_id));
  }),
  requireLoanAccess, requireLoanModifiable,
  (req, res) => {
    const v = req.valid;
    // Keeping the loan's own item is allowed; switching to another item needs it to be available.
    const problem = checkLoanEquipment(v.equipment_id, req.loan.equipment_id);
    if (problem) return renderLoanForm(res, 400, { id: req.loan.id, ...v }, problem, req.loan.equipment_id);
    const scope = loanWriteScope(req.session.user);
    const result = db
      .prepare(`UPDATE loans SET equipment_id=?, start_date=?, end_date=?, purpose=? WHERE id=?${scope.sql}${LOAN_EQUIPMENT_GUARD_SQL}`)
      .run(v.equipment_id, v.start_date, v.end_date, v.purpose, req.loan.id, ...scope.params, v.equipment_id);
    if (Number(result.changes) === 0) return denyLoan(res);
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
    if (Number(result.changes) === 0) return denyLoan(res);
    flash(req, 'success', 'Loan request deleted.');
    res.redirect('/loans');
  });

// SEC-04: staff decision (approve / reject / mark returned).
// - Caller must currently be a technician or admin in the database (not just in the session).
// - The new status must be a known value (400), and the move from the loan's CURRENT status
//   must be pending -> approved|rejected or approved -> returned (409 otherwise).
// - The UPDATE only matches if the status is still the one we checked, and the equipment
//   update happens in the same transaction, so a refused or failed change leaves nothing half-done.
// SEC-07: the status value is checked by the validation layer before requireCurrentRole's lookup;
// SEC-04's own value check stays in place as a second line.
app.post('/loans/:id/status', requireLogin, validateRequest(SCHEMAS.loanStatus),
  requireCurrentRole('technician', 'admin'),
  (req, res) => {
    const status = req.valid.status;
    const valueVerdict = checkLoanStatusValue(status);
    if (!valueVerdict.ok) return sendRefusal(res, valueVerdict);

    const id = parseId(req.params.id);
    const loan = id === null ? undefined : db.prepare('SELECT * FROM loans WHERE id = ?').get(id);
    if (!loan) return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });

    const moveVerdict = checkLoanTransition(loan.status, status);
    if (!moveVerdict.ok) return sendRefusal(res, moveVerdict);

    let changed = 0;
    db.exec('BEGIN');
    try {
      changed = Number(db.prepare('UPDATE loans SET status = ? WHERE id = ? AND status = ?')
        .run(status, loan.id, loan.status).changes);
      if (changed === 1) {
        if (status === 'approved') db.prepare("UPDATE equipment SET status='on_loan' WHERE id=?").run(loan.equipment_id);
        if (status === 'returned') db.prepare("UPDATE equipment SET status='available' WHERE id=?").run(loan.equipment_id);
      }
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
    if (changed !== 1) {
      return res.status(409).render('error', { title: 'Not allowed', message: 'This loan was changed by someone else. Please reload.' });
    }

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
app.post('/admin/users/:id/role', requireLogin, validateRequest(SCHEMAS.role), requireCurrentRole('admin'),
  (req, res) => {
    const role = req.valid.role;
    const valueVerdict = checkRoleValue(role);
    if (!valueVerdict.ok) return sendRefusal(res, valueVerdict);

    const id = parseId(req.params.id);
    const target = id === null ? undefined : db.prepare('SELECT id, role FROM users WHERE id = ?').get(id);
    if (!target) return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });

    const verdict = checkRoleChange(req.actor, target, role, countAdmins());
    if (!verdict.ok) return sendRefusal(res, verdict);

    const result = db.prepare(UPDATE_ROLE_SQL).run(role, target.id, role);
    if (Number(result.changes) === 0) {
      return res.status(409).render('error', { title: 'Not allowed', message: 'The last admin cannot be demoted.' });
    }
    flash(req, 'success', 'Role updated.');
    res.redirect('/admin/users');
  });

// SEC-04: only a current admin may delete users. Nobody can delete their own account and the
// last admin cannot be deleted (the SQL guard repeats this).
app.post('/admin/users/:id/delete', requireLogin, validateRequest(SCHEMAS.noFields), requireCurrentRole('admin'),
  (req, res) => {
    const id = parseId(req.params.id);
    const target = id === null ? undefined : db.prepare('SELECT id, role FROM users WHERE id = ?').get(id);
    if (!target) return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });

    const verdict = checkUserDelete(req.actor, target, countAdmins());
    if (!verdict.ok) return sendRefusal(res, verdict);

    const result = db.prepare(DELETE_USER_SQL).run(target.id);
    if (Number(result.changes) === 0) {
      return res.status(409).render('error', { title: 'Not allowed', message: 'The last admin cannot be deleted.' });
    }
    flash(req, 'success', 'User deleted.');
    res.redirect('/admin/users');
  });

// ---------- Errors ----------
app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'Page not found.' }));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).render('error', { title: 'Server error', message: err.stack });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) app.listen(PORT, () => console.log(`LabLoan running on http://localhost:${PORT}`));
module.exports = app;
