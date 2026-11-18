const path = require('path');
const { DatabaseSync } = require('node:sqlite'); // built into Node.js, no native build needed
const bcrypt = require('bcryptjs');

const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, '..', 'labloan.db'));
db.exec('PRAGMA foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('student','technician','admin')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS equipment (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'available' CHECK (status IN ('available','on_loan','maintenance')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS loans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  equipment_id INTEGER NOT NULL REFERENCES equipment(id) ON DELETE CASCADE,
  start_date TEXT NOT NULL,
  end_date TEXT NOT NULL,
  purpose TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','returned','cancelled')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
`);

function seed() {
  if (db.prepare('SELECT COUNT(*) AS n FROM users').get().n > 0) return;
  const addUser = db.prepare('INSERT INTO users (username, full_name, password_hash, role) VALUES (?,?,?,?)');
  const pw = bcrypt.hashSync('Password123!', 10);
  addUser.run('admin', 'Alex Admin', pw, 'admin');
  addUser.run('tech', 'Taylor Technician', pw, 'technician');
  addUser.run('alice', 'Alice Student', pw, 'student');
  addUser.run('bob', 'Bob Student', pw, 'student');

  const addEq = db.prepare('INSERT INTO equipment (name, category, description, status) VALUES (?,?,?,?)');
  addEq.run('Raspberry Pi 5 Kit', 'Microcontrollers', '8GB board, case, PSU and SD card', 'available');
  addEq.run('Rigol DS1054Z Oscilloscope', 'Test & Measurement', '4-channel 50MHz digital oscilloscope', 'available');
  addEq.run('Wi-Fi Pineapple', 'Networking', 'Wireless auditing device for lab use only', 'available');
  addEq.run('Lenovo ThinkPad T14', 'Laptops', 'Kali Linux pre-installed', 'on_loan');
  addEq.run('Logic Analyser 16ch', 'Test & Measurement', 'USB logic analyser with probes', 'maintenance');

  const addLoan = db.prepare('INSERT INTO loans (user_id, equipment_id, start_date, end_date, purpose, status) VALUES (?,?,?,?,?,?)');
  addLoan.run(3, 4, '2026-11-16', '2026-11-30', 'Final year project testing', 'approved');
  addLoan.run(3, 1, '2026-11-20', '2026-11-27', 'IoT coursework', 'pending');
  addLoan.run(4, 2, '2026-11-21', '2026-11-22', 'Signal analysis lab', 'pending');
}
seed();

module.exports = db;
