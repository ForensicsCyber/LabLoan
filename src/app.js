const path = require('path');
const express = require('express');
const { validatePassword, hashPassword, verifyPassword } = require('./security/password');
const db = require('./db');
const { createSessionSecurity } = require('./security/session');
const { csrfProtection, keepCsrfTokenAcrossRegenerate } = require('./security/csrf');
const { applySecurityHeaders } = require('./security/headers');
const { createLockoutProtection } = require('./security/lockout');

// SEC-05: validates SESSION_SECRET and timeouts; throws (app refuses to start) if invalid.
const sessions = createSessionSecurity();
const lockout = createLockoutProtection();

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
const isStaff = (u) => u && (u.role === 'technician' || u.role === 'admin');

// ---------- Auth ----------
app.get('/', (req, res) => res.redirect(req.session.user ? '/dashboard' : '/login'));

app.get('/login', (req, res) => res.render('login', { title: 'Sign in' }));
app.post('/login', lockout.rateLimit, (req, res, next) => {
  const username = typeof req.body.username === 'string' ? req.body.username : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';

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
    if (u && !accountLocked) lockout.recordFailure(username);
    flash(req, 'error', 'Invalid username or password.');
    return res.redirect('/login');
  }

  lockout.resetFailures(username);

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

app.post('/loans', requireLogin, (req, res) => {
  const { equipment_id, start_date, end_date, purpose } = req.body;
  db.prepare('INSERT INTO loans (user_id, equipment_id, start_date, end_date, purpose) VALUES (?,?,?,?,?)')
    .run(req.session.user.id, equipment_id, start_date, end_date, purpose);
  flash(req, 'success', 'Loan request submitted.');
  res.redirect('/loans');
});

app.get('/loans/:id', requireLogin, (req, res) => {
  const loan = db.prepare(`${loanQuery} WHERE l.id = ?`).get(req.params.id);
  if (!loan) return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });
  res.render('loan_detail', { title: `Loan #${loan.id}`, loan });
});

app.get('/loans/:id/edit', requireLogin, (req, res) => {
  const loan = db.prepare('SELECT * FROM loans WHERE id = ?').get(req.params.id);
  if (!loan) return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });
  const equipment = db.prepare('SELECT * FROM equipment ORDER BY name').all();
  res.render('loan_form', { title: 'Edit loan request', loan, equipment });
});

app.post('/loans/:id', requireLogin, (req, res) => {
  const { equipment_id, start_date, end_date, purpose } = req.body;
  db.prepare('UPDATE loans SET equipment_id=?, start_date=?, end_date=?, purpose=? WHERE id=?')
    .run(equipment_id, start_date, end_date, purpose, req.params.id);
  flash(req, 'success', 'Loan request updated.');
  res.redirect(`/loans/${req.params.id}`);
});

app.post('/loans/:id/delete', requireLogin, (req, res) => {
  db.prepare('DELETE FROM loans WHERE id = ?').run(req.params.id);
  flash(req, 'success', 'Loan request deleted.');
  res.redirect('/loans');
});

// Staff decision: approve / reject / mark returned
app.post('/loans/:id/status', requireLogin, requireRole('technician', 'admin'), (req, res) => {
  const { status } = req.body;
  const loan = db.prepare('SELECT * FROM loans WHERE id = ?').get(req.params.id);
  if (!loan) return res.status(404).render('error', { title: 'Not found', message: 'Loan not found.' });
  db.prepare('UPDATE loans SET status = ? WHERE id = ?').run(status, loan.id);
  if (status === 'approved') db.prepare("UPDATE equipment SET status='on_loan' WHERE id=?").run(loan.equipment_id);
  if (status === 'returned') db.prepare("UPDATE equipment SET status='available' WHERE id=?").run(loan.equipment_id);
  flash(req, 'success', `Loan marked as ${status}.`);
  res.redirect(`/loans/${loan.id}`);
});

// ---------- Admin: user management ----------
app.get('/admin/users', requireLogin, requireRole('admin'), (req, res) => {
  const users = db.prepare('SELECT id, username, full_name, role, created_at FROM users ORDER BY id').all();
  res.render('users', { title: 'Users', users });
});

app.post('/admin/users/:id/role', requireLogin, requireRole('admin'), (req, res) => {
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(req.body.role, req.params.id);
  flash(req, 'success', 'Role updated.');
  res.redirect('/admin/users');
});

app.post('/admin/users/:id/delete', requireLogin, requireRole('admin'), (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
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