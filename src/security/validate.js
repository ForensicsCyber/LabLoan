'use strict';
// SEC-07 Server-side input validation.
//
// This is the ONE validation layer for every value the app reads from a request.
//
// - Each route that accepts input has a schema in SCHEMAS. validateRequest(schema) runs it
//   as route middleware, placed before the route's first database call.
// - A schema lists every field the route accepts. Each value must be a single string
//   (arrays/objects produced by repeated or nested parameters are refused), is normalised
//   (trimmed where stated, CRLF -> LF in multi-line text) and checked against a fixed rule.
//   Fields that are not in the schema are dropped and never reach the handler.
// - On success the checked values are frozen into req.valid. Handlers read ONLY req.valid,
//   never req.body or req.query.
// - On failure the route answers 400 with one message per field and the handler never runs,
//   so nothing is written.
// - The only rule that needs the database ("does this equipment exist and is it available?")
//   is checkLoanEquipment(). It runs after the schema has passed, with the already-validated
//   id, and before any write. INSERT_LOAN_SQL / LOAN_EQUIPMENT_GUARD_SQL repeat that rule
//   inside the write statement itself (same defence-in-depth style as SEC-03/04).
// - Path ids (/loans/:id, /equipment/:id, /admin/users/:id) are checked with parseId() from
//   ./access before any lookup. A malformed id cannot name a record, so it gets the same 404
//   as a missing one (this keeps SEC-03's "not found" == "not yours" behaviour).
// - The _csrf field is checked by SEC-06 (csrf.js) before this layer runs.
// - SEC-08: every refusal is logged as a validation_failure event with the schema name and the
//   NAMES of the fields that failed. Submitted values are never logged (they may be passwords).

const db = require('../db');
const { parseId } = require('./access');
const { validatePassword } = require('./password');
const { EVENTS, RESULTS, logSecurityEvent } = require('./logger');

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_LOAN_DAYS = 30;

// Maximum lengths, counted in Unicode characters (code points), not bytes.
const LIMITS = Object.freeze({
  USERNAME_MIN: 3,
  USERNAME_MAX: 30,
  LOGIN_USERNAME_MAX: 100,   // sign-in only: wide enough for accounts created before SEC-07
  PASSWORD_MAX: 128,         // same maximum as SEC-01
  FULL_NAME_MAX: 100,
  EQUIPMENT_NAME_MAX: 100,
  CATEGORY_MAX: 50,
  DESCRIPTION_MAX: 500,
  PURPOSE_MAX: 500,
  SEARCH_MAX: 100,
});

// Allowed values. These mirror the CHECK constraints in src/db.js.
const ROLES = ['student', 'technician', 'admin'];
const LOAN_STATUSES = ['pending', 'approved', 'rejected', 'returned', 'cancelled'];
const EQUIPMENT_STATUSES = ['available', 'on_loan', 'maintenance'];

// ASCII letters and digits plus . _ - only (no look-alike Unicode letters, no spaces).
const USERNAME_PATTERN = /^[A-Za-z0-9._-]+$/;
const ISO_DATE_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

// Characters refused in text: C0/C1 control characters (includes NUL), DEL, Unicode line and
// paragraph separators, and bidirectional override/isolate controls (used to make displayed
// text read differently from what is stored). Multi-line fields additionally allow \t and \n.
const SINGLE_LINE_FORBIDDEN = /[\u0000-\u001F\u007F-\u009F\u2028\u2029\u202A-\u202E\u2066-\u2069]/;
const MULTI_LINE_FORBIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u2028\u2029\u202A-\u202E\u2066-\u2069]/;

const EQUIPMENT_UNAVAILABLE = 'That item is not available to borrow right now. Choose another item.';
const EQUIPMENT_MISSING = 'That item of equipment does not exist. Choose one from the list.';

// ---------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------

const pass = (value) => ({ value });
const fail = (error) => ({ error });
const charCount = (s) => Array.from(s).length;
const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const pad = (n, width) => String(n).padStart(width, '0');

function notSingleValue(label) {
  return fail(`${label} must be sent once, as plain text.`);
}

// "YYYY-MM-DD" -> whole days since 1970-01-01 (UTC), or null if it is not a real date
// (e.g. 2026-02-30 or month 13). setUTCFullYear is used so years 0000-0099 are not remapped.
function dayNumber(iso) {
  const y = Number(iso.slice(0, 4));
  const m = Number(iso.slice(5, 7));
  const d = Number(iso.slice(8, 10));
  const dt = new Date(0);
  dt.setUTCFullYear(y, m - 1, d);
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return null;
  return Math.round(dt.getTime() / DAY_MS);
}

function isoFromDayNumber(n) {
  const dt = new Date(n * DAY_MS);
  return `${pad(dt.getUTCFullYear(), 4)}-${pad(dt.getUTCMonth() + 1, 2)}-${pad(dt.getUTCDate(), 2)}`;
}

// Today's date on the server's local clock (set TZ, e.g. TZ=Europe/Dublin, to pin it).
function localToday(now = new Date()) {
  return `${pad(now.getFullYear(), 4)}-${pad(now.getMonth() + 1, 2)}-${pad(now.getDate(), 2)}`;
}

// ---------------------------------------------------------------------------------------
// Field rules. Each rule is a function (raw value) -> { value } | { error }.
// `raw` is undefined when the field was not sent at all.
// ---------------------------------------------------------------------------------------

// Free text: single string, trimmed (unless trim: false), no forbidden characters,
// at most `max` characters. Optional fields that are missing or blank become ''.
function text({ label, max, required = true, multiline = false, trim = true }) {
  const forbidden = multiline ? MULTI_LINE_FORBIDDEN : SINGLE_LINE_FORBIDDEN;
  return function checkText(raw) {
    if (raw !== undefined && typeof raw !== 'string') return notSingleValue(label);
    let value = raw === undefined ? '' : raw;
    if (multiline) value = value.replace(/\r\n?/g, '\n');
    if (trim) value = value.trim();
    if (value === '') return required ? fail(`${label} is required.`) : pass('');
    if (!value.isWellFormed() || forbidden.test(value)) {
      return fail(`${label} contains characters that are not allowed.`);
    }
    if (charCount(value) > max) return fail(`${label} must be ${max} characters or fewer.`);
    return pass(value);
  };
}

// New usernames: 3-30 characters, letters, digits, . _ - only. Never trimmed or altered.
function newUsername({ label = 'Username' } = {}) {
  return function checkUsername(raw) {
    if (raw !== undefined && typeof raw !== 'string') return notSingleValue(label);
    if (raw === undefined || raw === '') return fail(`${label} is required.`);
    const n = charCount(raw);
    if (n < LIMITS.USERNAME_MIN || n > LIMITS.USERNAME_MAX) {
      return fail(`${label} must be ${LIMITS.USERNAME_MIN} to ${LIMITS.USERNAME_MAX} characters long.`);
    }
    if (!USERNAME_PATTERN.test(raw)) {
      return fail(`${label} can only contain letters (A-Z, a-z), digits, full stops (.), underscores (_) and hyphens (-).`);
    }
    return pass(raw);
  };
}

// Passwords: single non-empty string, never trimmed or altered (SEC-01). Content rules for
// new passwords come from SEC-01's validatePassword (see the register schema).
function password({ label = 'Password', max = null } = {}) {
  return function checkPassword(raw) {
    if (raw !== undefined && typeof raw !== 'string') return notSingleValue(label);
    if (raw === undefined || raw === '') return fail(`${label} is required.`);
    if (!raw.isWellFormed()) return fail(`${label} contains characters that are not allowed.`);
    if (max !== null && charCount(raw) > max) return fail(`${label} must be ${max} characters or fewer.`);
    return pass(raw);
  };
}

// Exactly one of a fixed list of strings. A Set is used so "__proto__" etc. never match.
// `fallback` is used only when the field is missing or blank.
function oneOf(allowed, { label, fallback } = {}) {
  const set = new Set(allowed);
  return function checkChoice(raw) {
    if ((raw === undefined || raw === '') && fallback !== undefined) return pass(fallback);
    if (raw !== undefined && typeof raw !== 'string') return notSingleValue(label);
    if (raw === undefined || raw === '') return fail(`${label} is required.`);
    if (!set.has(raw)) return fail(`${label} must be one of: ${allowed.join(', ')}.`);
    return pass(raw);
  };
}

// A record id: a plain positive decimal integer (same rule as path ids, parseId from SEC-03).
function recordId({ label, required = true, missing, invalid }) {
  return function checkId(raw) {
    if (raw !== undefined && typeof raw !== 'string') return notSingleValue(label);
    if (raw === undefined || raw === '') return required ? fail(missing) : pass(null);
    const id = parseId(raw);
    return id === null ? fail(invalid) : pass(id);
  };
}

// A calendar date in exactly YYYY-MM-DD form that really exists.
function isoDate({ label }) {
  return function checkDate(raw) {
    if (raw !== undefined && typeof raw !== 'string') return notSingleValue(label);
    if (raw === undefined || raw === '') return fail(`${label} is required.`);
    if (!ISO_DATE_PATTERN.test(raw)) return fail(`${label} must be a date in the format YYYY-MM-DD.`);
    if (dayNumber(raw) === null) return fail(`${label} is not a real calendar date.`);
    return pass(raw);
  };
}

// ---------------------------------------------------------------------------------------
// Cross-field rules
// ---------------------------------------------------------------------------------------

// Loan dates (both already valid YYYY-MM-DD): start is today or later; end is on or after
// start and no more than MAX_LOAN_DAYS days after it. Returns { field: message } (empty = ok).
function checkLoanDates(startDate, endDate, now = new Date()) {
  const errors = {};
  const todayIso = localToday(now);
  const today = dayNumber(todayIso);
  const start = dayNumber(startDate);
  const end = dayNumber(endDate);
  if (start < today) errors.start_date = `Collection date must be today (${todayIso}) or later.`;
  if (end < start) {
    errors.end_date = 'Return date must be on or after the collection date.';
  } else if (end - start > MAX_LOAN_DAYS) {
    errors.end_date = `A loan can last at most ${MAX_LOAN_DAYS} days: return by ${isoFromDayNumber(start + MAX_LOAN_DAYS)} at the latest.`;
  }
  return errors;
}

// ---------------------------------------------------------------------------------------
// Schemas: one per route that takes input. `source` is where the values come from.
// ---------------------------------------------------------------------------------------

const loanFields = {
  equipment_id: recordId({
    label: 'Equipment',
    missing: 'Choose an item of equipment.',
    invalid: 'Choose an item of equipment from the list.',
  }),
  start_date: isoDate({ label: 'Collection date' }),
  end_date: isoDate({ label: 'Return date' }),
  purpose: text({ label: 'Purpose', max: LIMITS.PURPOSE_MAX, required: false, multiline: true }),
};

const equipmentFields = (statusRule) => ({
  name: text({ label: 'Name', max: LIMITS.EQUIPMENT_NAME_MAX }),
  category: text({ label: 'Category', max: LIMITS.CATEGORY_MAX }),
  description: text({ label: 'Description', max: LIMITS.DESCRIPTION_MAX, required: false, multiline: true }),
  status: statusRule,
});

const SCHEMAS = Object.freeze({
  // POST /login. The username is only bounded here (not held to the new-username rule) so
  // accounts created before SEC-07 can still sign in. It is never trimmed.
  login: {
    source: 'body',
    fields: {
      username: text({ label: 'Username', max: LIMITS.LOGIN_USERNAME_MAX, trim: false }),
      password: password({ max: LIMITS.PASSWORD_MAX }),
    },
  },

  // POST /register. SEC-01's password policy runs here, as part of the same layer.
  register: {
    source: 'body',
    fields: {
      full_name: text({ label: 'Full name', max: LIMITS.FULL_NAME_MAX }),
      username: newUsername(),
      password: password(),
    },
    refine(values, errors, input) {
      if (errors.password) return;
      const policy = validatePassword(values.password, typeof input.username === 'string' ? input.username : undefined);
      if (policy.length > 0) errors.password = policy.join(' ');
    },
  },

  // POST /equipment (status defaults to available, as before) and POST /equipment/:id.
  equipmentCreate: {
    source: 'body',
    fields: equipmentFields(oneOf(EQUIPMENT_STATUSES, { label: 'Status', fallback: 'available' })),
  },
  equipmentUpdate: {
    source: 'body',
    fields: equipmentFields(oneOf(EQUIPMENT_STATUSES, { label: 'Status' })),
  },

  // POST /loans and POST /loans/:id.
  loan: {
    source: 'body',
    fields: loanFields,
    refine(values, errors, input, now) {
      if (errors.start_date || errors.end_date) return;
      Object.assign(errors, checkLoanDates(values.start_date, values.end_date, now));
    },
  },

  // POST /loans/:id/status. Any known status passes here; SEC-04 then decides whether the
  // move is allowed (409), so its workflow answers are unchanged.
  loanStatus: { source: 'body', fields: { status: oneOf(LOAN_STATUSES, { label: 'Loan status' }) } },

  // POST /admin/users/:id/role.
  role: { source: 'body', fields: { role: oneOf(ROLES, { label: 'Role' }) } },

  // POST routes whose only input is the path id (+ _csrf): logout and the delete routes.
  noFields: { source: 'body', fields: {} },

  // GET /equipment?q=
  equipmentSearch: {
    source: 'query',
    fields: { q: text({ label: 'Search', max: LIMITS.SEARCH_MAX, required: false }) },
  },

  // GET /loans/new?equipment=
  loanPrefill: {
    source: 'query',
    fields: {
      equipment: recordId({ label: 'Equipment', required: false, invalid: 'Equipment must be a valid item id.' }),
    },
  },
});

// SEC-08: schema object -> its name in SCHEMAS, for the log.
const SCHEMA_NAMES = new Map(Object.entries(SCHEMAS).map(([name, schema]) => [schema, name]));

// ---------------------------------------------------------------------------------------
// Running a schema
// ---------------------------------------------------------------------------------------

// Pure: no database access. Returns { ok: true, values } or { ok: false, errors }.
function runSchema(schema, source, now = new Date()) {
  const input = source !== null && typeof source === 'object' ? source : {};
  const values = {};
  const errors = {};
  for (const [name, rule] of Object.entries(schema.fields)) {
    const result = rule(has(input, name) ? input[name] : undefined);
    if (has(result, 'error')) errors[name] = result.error;
    else values[name] = result.value;
  }
  if (typeof schema.refine === 'function') schema.refine(values, errors, input, now);
  return Object.keys(errors).length === 0
    ? { ok: true, values: Object.freeze(values) }
    : { ok: false, errors };
}

// Default 400 answer: the error page, listing each field's message.
function sendFieldErrors(req, res, errors) {
  return res.status(400).render('error', { title: 'Bad request', message: Object.values(errors).join(' ') });
}

// Route middleware. `onInvalid(req, res, errors)` must answer 400 without writing anything
// (it may re-render the form). On success, req.valid holds the checked values.
function validateRequest(schema, onInvalid = sendFieldErrors) {
  return function validationLayer(req, res, next) {
    const result = runSchema(schema, req[schema.source]);
    if (!result.ok) {
      const answer = onInvalid(req, res, result.errors);
      // Logged after onInvalid so httpStatus is the status actually sent (400, or 404 for a
      // malformed path id).
      logSecurityEvent(req, EVENTS.VALIDATION_FAILURE, RESULTS.FAILURE, {
        httpStatus: res.statusCode, schema: SCHEMA_NAMES.get(schema) || 'unnamed', fields: Object.keys(result.errors),
      });
      return answer;
    }
    req.valid = result.values;
    next();
  };
}

// For re-showing a rejected form: the submitted values, strings only (anything else becomes '').
// Templates escape these with <%= %>. Never pass passwords through this.
function formValues(source, names) {
  const input = source !== null && typeof source === 'object' ? source : {};
  const out = {};
  for (const name of names) out[name] = has(input, name) && typeof input[name] === 'string' ? input[name] : '';
  return out;
}

// ---------------------------------------------------------------------------------------
// Database-backed rule (run after the schema passed, before any write)
// ---------------------------------------------------------------------------------------

// The equipment must exist and be available. When editing a loan, its own current item is
// also accepted (it is on loan *because of* this loan once approved). Returns null when ok,
// otherwise { equipment_id: message }.
function checkLoanEquipment(equipmentId, currentEquipmentId = null) {
  const item = db.prepare('SELECT id, status FROM equipment WHERE id = ?').get(equipmentId);
  if (!item) return { equipment_id: EQUIPMENT_MISSING };
  if (item.status !== 'available' && item.id !== currentEquipmentId) return { equipment_id: EQUIPMENT_UNAVAILABLE };
  return null;
}

// Defence in depth: the write statements only match when the equipment rule still holds.
// INSERT_LOAN_SQL params: (userId, startDate, endDate, purpose, equipmentId).
const INSERT_LOAN_SQL =
  'INSERT INTO loans (user_id, equipment_id, start_date, end_date, purpose) ' +
  "SELECT ?, e.id, ?, ?, ? FROM equipment e WHERE e.id = ? AND e.status = 'available'";
// Append to "UPDATE loans SET equipment_id = ?, ... WHERE ..."; one param: (newEquipmentId).
// loans.equipment_id in the sub-query is the row's value BEFORE the update.
const LOAN_EQUIPMENT_GUARD_SQL =
  " AND EXISTS (SELECT 1 FROM equipment e WHERE e.id = ? AND (e.status = 'available' OR e.id = loans.equipment_id))";

module.exports = {
  SCHEMAS,
  LIMITS,
  MAX_LOAN_DAYS,
  EQUIPMENT_UNAVAILABLE,
  validateRequest,
  runSchema,
  formValues,
  checkLoanDates,
  checkLoanEquipment,
  localToday,
  INSERT_LOAN_SQL,
  LOAN_EQUIPMENT_GUARD_SQL,
};
