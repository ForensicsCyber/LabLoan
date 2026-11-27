const path = require('path');
const express = require('express');
const { validatePassword, hashPassword, verifyPassword } = require('./security/password');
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

// ---------- Auth ----------
app.get('/', (req, res) => res.redirect(req.session.user ? '/dashboard' : '/login'));

app.get('/login', (req, res) => res.render('login', { title: 'Sign in' }));
app.post('/login', (req, res, next) => {
  const { username, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!u || !verifyPassword(typeof password === 'string' ? password : '', u.password_hash)) {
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

app.get('/register', (req, res) => res.render('register', { title: 'Create account' }));
app.post('/register', (req, res) => {
  const { username, full_name, password } = req.body;

  if (!username || !full_name || typeof password !== 'string' || password.length === 0) {
    flash(req, 'error', 'Please provide your full name, username and password.');
    return res.redirect('/register');
  }

  const passwordErrors = validatePassword(password, username);
  if (passwordErrors.length > 0) {
    flash(req, 'error', passwordErrors.join(' '));
    return res.redirect('/register');
  }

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

app.post('/logout', (req, res, next) =>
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
app.get('/equipment', requireLogin, (req, res) => {
  const q = req.query.q || '';
  const items = db.prepare('SELECT * FROM equipment WHERE name LIKE ? OR category LIKE ? ORDER BY name')
    .all(`%${q}%`, `%${q}%`);
  res.render('equipment', { title: 'Equipment', items, q });
});

app.get('/equipment/new', requireLogin, requireRole('technician', 'admin'), (req, res) =>
  res.render('equipment_form', { title: 'Add equipment', item: {} }));

app.post('/equipment', requireLogin, requireRole('technician', 'admin'), (req, res) => {
  const { name, category, description, status } = req.body;
  db.prepare('INSERT INTO equipment (name, category, description, status) VALUES (?,?,?,?)')
    .run(name, category, description, status || 'available');
  flash(req, 'success', 'Equipment added.');
  res.redirect('/equipment');
});

app.get('/equipment/:id/edit', requireLogin, requireRole('technician', 'admin'), (req, res) => {
  const item = db.prepare('SELECT * FROM equipment WHERE id = ?').get(req.params.id);
  if (!item) return res.status(404).render('error', { title: 'Not found', message: 'Equipment not found.' });
  res.render('equipment_form', { title: 'Edit equipment', item });
});

app.post('/equipment/:id', requireLogin, requireRole('technician', 'admin'), (req, res) => {
  const { name, category, description, status } = req.body;
  db.prepare('UPDATE equipment SET name=?, category=?, description=?, status=? WHERE id=?')
    .run(name, category, description, status, req.params.id);
  flash(req, 'success', 'Equipment updated.');
  res.redirect('/equipment');
});

app.post('/equipment/:id/delete', requireLogin, requireRole('technician', 'admin'), (req, res) => {
  db.prepare('DELETE FROM equipment WHERE id = ?').run(req.params.id);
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

app.get('/loans/new', requireLogin, (req, res) => {
  const equipment = db.prepare("SELECT * FROM equipment WHERE status='available' ORDER BY name").all();
  res.render('loan_form', { title: 'Request a loan', loan: { equipment_id: Number(req.query.equipment) || '' }, equipment });
});

// SEC-03: the owner is always the session user, never a value from the request body.
app.post('/loans', requireLogin, (req, res) => {
  const { equipment_id, start_date, end_date, purpose } = req.body;
  db.prepare('INSERT INTO loans (user_id, equipment_id, start_date, end_date, purpose) VALUES (?,?,?,?,?)')
    .run(req.session.user.id, equipment_id, start_date, end_date, purpose);
  flash(req, 'success', 'Loan request submitted.');
  res.redirect('/loans');
});

// SEC-03: every route below that takes a loan id runs requireLoanAccess first.
// It answers 404 (same page as "not found") unless the user owns the loan or is staff.
// SEC-04: the edit/update/delete routes then run requireLoanModifiable, which refuses (403)
// a student's attempt to change a loan that is no longer pending.
app.get('/loans/:id', requireLogin, requireLoanAccess, (req, res) => {
  const loan = db.prepare(`${loanQuery} WHERE l.id = ?`).get(req.loan.id);
  if (!loan) return denyLoan(res);
  res.render('loan_detail', { title: `Loan #${loan.id}`, loan });
});

app.get('/loans/:id/edit', requireLogin, requireLoanAccess, requireLoanModifiable, (req, res) => {
  const equipment = db.prepare('SELECT * FROM equipment ORDER BY name').all();
  res.render('loan_form', { title: 'Edit loan request', loan: req.loan, equipment });
});

app.post('/loans/:id', requireLogin, requireLoanAccess, requireLoanModifiable, (req, res) => {
  const { equipment_id, start_date, end_date, purpose } = req.body;
  const scope = loanWriteScope(req.session.user);
  const result = db
    .prepare(`UPDATE loans SET equipment_id=?, start_date=?, end_date=?, purpose=? WHERE id=?${scope.sql}`)
    .run(equipment_id, start_date, end_date, purpose, req.loan.id, ...scope.params);
  if (Number(result.changes) === 0) return denyLoan(res);
  flash(req, 'success', 'Loan request updated.');
  res.redirect(`/loans/${req.loan.id}`);
});

app.post('/loans/:id/delete', requireLogin, requireLoanAccess, requireLoanModifiable, (req, res) => {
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
app.post('/loans/:id/status', requireLogin, requireCurrentRole('technician', 'admin'), (req, res) => {
  const valueVerdict = checkLoanStatusValue(req.body.status);
  if (!valueVerdict.ok) return sendRefusal(res, valueVerdict);
  const status = req.body.status;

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
app.post('/admin/users/:id/role', requireLogin, requireCurrentRole('admin'), (req, res) => {
  const role = req.body.role;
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
app.post('/admin/users/:id/delete', requireLogin, requireCurrentRole('admin'), (req, res) => {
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
