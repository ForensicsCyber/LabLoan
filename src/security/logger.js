'use strict';
// SEC-08 Safe error handling and security event logging.
//
// Every security event is ONE JSON object on ONE line, written to logs/security.log and to the
// console. This module enforces the rules itself, whatever a caller passes in:
//
// - Core fields on every line: time (ISO 8601, UTC), event, result, userId, ip, plus
//   referenceId (the ID shown on error pages), method and path.
// - event and result must come from EVENTS / RESULTS; anything else is refused.
// - Extra details are limited to the names in DETAIL_KEYS. Any other key (password, body,
//   cookie, token, session, ...) is dropped, so a request body, a header or the session cannot
//   be logged by mistake. Only strings, numbers, booleans, null and short arrays of these are kept.
// - Secrets the request carries (its session ID, the session's CSRF token, a submitted _csrf
//   value, a submitted password) are replaced with [REDACTED] wherever they appear in a logged
//   string, as a second line of defence.
// - The path is logged without its query string, so nothing sent in the URL query reaches the log.
// - The IP is the TCP peer address (req.ip with Express 'trust proxy' off, the default), so a
//   client cannot choose the logged IP with an X-Forwarded-For header.
// - Encoding: JSON.stringify escapes quotes, backslashes and every control character (CR, LF,
//   ESC, ...). After that, every character outside printable ASCII (DEL, U+0085, U+2028,
//   U+2029, bidirectional controls, ...) is written as \uXXXX. A line therefore holds only
//   printable ASCII and ends with the one newline this module adds, so user-supplied text cannot
//   start a new line, fake a field, or display differently from what is stored.
// - Strings are clipped (MAX_STRING characters; error messages and stacks have larger limits)
//   so one value cannot flood the log.
// - Logging never throws into a request: if a line cannot be written, the console says so.
//
// The log file is opened when this module is first loaded. If logs/ cannot be created or the
// file cannot be opened for appending, the require throws and the app refuses to start.
//
// SEC-02 (lockout): POST /login in app.js logs EVENTS.LOCKOUT with RESULTS.BLOCKED, the account's
//   userId and stored username, failedAttempts and lockedUntil (ISO 8601 UTC). The reason is
//   'too_many_failures' when a failure locks the account, and 'account_locked' each time a locked
//   account is refused.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const LOG_DIR = path.join(__dirname, '..', '..', 'logs');
const LOG_FILE = path.join(LOG_DIR, 'security.log');

const EVENTS = Object.freeze({
  LOGIN_SUCCESS: 'login_success',
  LOGIN_FAILURE: 'login_failure',
  LOCKOUT: 'lockout',
  ACCESS_DENIED: 'access_denied',          // 403 / 404 from access control (SEC-03, SEC-04)
  CSRF_FAILURE: 'csrf_failure',            // SEC-06
  VALIDATION_FAILURE: 'validation_failure', // SEC-07
  ROLE_CHANGE: 'role_change',
  USER_DELETION: 'user_deletion',
  LOAN_STATUS_CHANGE: 'loan_status_change',
  SERVER_ERROR: 'server_error',            // unexpected error; carries the stack trace
});

const RESULTS = Object.freeze({
  SUCCESS: 'success',   // the action happened
  FAILURE: 'failure',   // the action was attempted and refused or failed
  DENIED: 'denied',     // access control or CSRF check said no
  BLOCKED: 'blocked',   // account lockout
  ERROR: 'error',       // unexpected server error
});

const EVENT_TYPES = new Set(Object.values(EVENTS));
const RESULT_TYPES = new Set(Object.values(RESULTS));

// The only detail names that can ever reach the log. None of them holds a secret.
const DETAIL_KEYS = new Set([
  'httpStatus', 'reason',
  'username', 'role', 'requiredRoles',
  'targetUserId', 'targetUsername', 'targetRole', 'fromRole', 'toRole',
  'pathId', 'loanId', 'loanOwnerId', 'loanStatus', 'fromStatus', 'toStatus', 'equipmentId',
  'schema', 'fields',
  'failedAttempts', 'lockedUntil',
  'errorName', 'errorMessage', 'stack',
]);

const MAX_STRING = 200;
const LONG_LIMITS = new Map([['errorMessage', 1000], ['stack', 8000]]);
const MAX_ARRAY_ITEMS = 20;
const MIN_SECRET_LENGTH = 4;
const REDACTED = '[REDACTED]';
const TRUNCATED = '...[truncated]';

// Opened once; throws (app refuses to start) if the log cannot be written.
fs.mkdirSync(LOG_DIR, { recursive: true, mode: 0o700 });
const logFd = fs.openSync(LOG_FILE, 'a', 0o600);

// ---------------------------------------------------------------------------------------
// Reference IDs
// ---------------------------------------------------------------------------------------

// Route middleware, registered first after the security headers: every request gets a random
// reference ID. Error pages show it and every log line for the request carries it.
function assignReferenceId(req, res, next) {
  const id = crypto.randomUUID();
  req.referenceId = id;
  res.locals.referenceId = id;
  next();
}

// ---------------------------------------------------------------------------------------
// Cleaning and encoding
// ---------------------------------------------------------------------------------------

// Secret values this request carries. They are redacted from every logged string.
function secretsOf(req) {
  const found = [];
  const add = (v) => { if (typeof v === 'string' && v.length >= MIN_SECRET_LENGTH) found.push(v); };
  try {
    add(req.sessionID);
    if (req.session) add(req.session.csrfToken);
    const body = req.body;
    if (body !== null && typeof body === 'object') {
      for (const name of ['_csrf', 'password']) {
        const v = body[name];
        if (Array.isArray(v)) v.forEach(add); else add(v);
      }
    }
  } catch {
    // A broken request object must not stop the event being logged.
  }
  return found.sort((a, b) => b.length - a.length);
}

function cleanString(s, max, secrets) {
  let out = s;
  for (const secret of secrets) out = out.split(secret).join(REDACTED);
  const chars = Array.from(out);
  return chars.length > max ? chars.slice(0, max).join('') + TRUNCATED : out;
}

// Primitive values only; anything else (objects, functions, bigint, undefined) is dropped.
function cleanValue(value, max, secrets) {
  if (value === null) return null;
  switch (typeof value) {
    case 'string': return cleanString(value, max, secrets);
    case 'number': return Number.isFinite(value) ? value : null;
    case 'boolean': return value;
    default: return undefined;
  }
}

function cleanDetail(value, max, secrets) {
  if (!Array.isArray(value)) return cleanValue(value, max, secrets);
  return value.slice(0, MAX_ARRAY_ITEMS)
    .map((v) => cleanValue(v, max, secrets))
    .filter((v) => v !== undefined);
}

// JSON, then every character outside printable ASCII as \uXXXX (valid JSON, same value).
function toLogLine(record) {
  return JSON.stringify(record).replace(/[\u007f-\uffff]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

function requestField(req, read, max, secrets) {
  try {
    const v = cleanValue(read(req), max, secrets);
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}

function buildRecord(req, event, result, details) {
  const d = details !== null && typeof details === 'object' ? details : {};
  const secrets = req ? secretsOf(req) : [];
  const sessionUser = req && req.session ? req.session.user : undefined;
  // Login events name the account concerned; every other event names the signed-in user.
  const userId = Object.prototype.hasOwnProperty.call(d, 'userId') ? d.userId : sessionUser && sessionUser.id;

  const record = {
    time: new Date().toISOString(),
    event,
    result,
    userId: Number.isSafeInteger(userId) ? userId : null,
    ip: req ? requestField(req, (r) => r.ip || (r.socket && r.socket.remoteAddress), 64, secrets) : null,
    referenceId: req ? requestField(req, (r) => r.referenceId, 64, secrets) : null,
    method: req ? requestField(req, (r) => r.method, 16, secrets) : null,
    path: req ? requestField(req, (r) => r.path, MAX_STRING, secrets) : null,
    details: {},
  };
  for (const key of Object.keys(d)) {
    if (!DETAIL_KEYS.has(key)) continue;
    const v = cleanDetail(d[key], LONG_LIMITS.get(key) || MAX_STRING, secrets);
    if (v !== undefined) record.details[key] = v;
  }
  return record;
}

function reportLoggerProblem(problem) {
  try {
    const code = problem && typeof problem.code === 'string' ? ` (${problem.code})` : '';
    console.error(`[SEC-08] Security log problem${code}: ${problem && problem.message}`);
  } catch {
    // Nothing more can be done.
  }
}

function writeLine(line, toStderr) {
  try {
    fs.appendFileSync(logFd, `${line}\n`);
  } catch (err) {
    reportLoggerProblem(err);
  }
  if (toStderr) console.error(line); else console.log(line);
}

// ---------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------

// req may be undefined (the line then has null ip/path). details: see DETAIL_KEYS, plus userId.
function logSecurityEvent(req, event, result, details = {}) {
  try {
    if (!EVENT_TYPES.has(event)) throw new Error(`Unknown security event type "${String(event)}".`);
    if (!RESULT_TYPES.has(result)) throw new Error(`Unknown security event result "${String(result)}".`);
    writeLine(toLogLine(buildRecord(req, event, result, details)), event === EVENTS.SERVER_ERROR);
  } catch (err) {
    reportLoggerProblem(err);
  }
}

// The stack trace goes here, and only here (log file + console), never to the client.
function logServerError(req, err) {
  let errorName = 'NonErrorThrown';
  let errorMessage = '';
  let stack;
  try {
    if (err instanceof Error) {
      errorName = err.name;
      errorMessage = err.message;
      stack = err.stack;
    } else {
      errorMessage = String(err);
    }
  } catch {
    errorMessage = '[error could not be converted to text]';
  }
  logSecurityEvent(req, EVENTS.SERVER_ERROR, RESULTS.ERROR, { httpStatus: 500, errorName, errorMessage, stack });
}

module.exports = {
  EVENTS,
  RESULTS,
  LOG_FILE,
  DETAIL_KEYS,
  assignReferenceId,
  logSecurityEvent,
  logServerError,
  toLogLine,
};
