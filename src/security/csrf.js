'use strict';
// SEC-06 Protection against cross-site request forgery (synchronizer token pattern).
// One random token per session, stored server-side in the session, rendered into every
// POST form as a hidden "_csrf" field, and checked on every state-changing request.

const crypto = require('crypto');
// SEC-08: refused requests are logged as csrf_failure (reason only; never a token value).
const { EVENTS, RESULTS, logSecurityEvent } = require('./logger');

const TOKEN_BYTES = 32;                     // 256 bits from the CSPRNG
const TOKEN_LENGTH = TOKEN_BYTES * 2;       // hex encoding
const FIELD_NAME = '_csrf';
const SESSION_KEY = 'csrfToken';
// Only these methods are treated as safe. Everything else (POST, PUT, PATCH, DELETE, ...)
// must carry a valid token, including requests to routes that do not exist.
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const REJECT_MESSAGE = 'This request could not be verified, so nothing was changed. ' +
  'Go back, reload the page and try again.';

function generateToken() {
  return crypto.randomBytes(TOKEN_BYTES).toString('hex');
}

function isWellFormed(token) {
  return typeof token === 'string' && token.length === TOKEN_LENGTH;
}

// Constant-time comparison. timingSafeEqual needs equal-length buffers; the token length
// is fixed and public, so checking it first reveals nothing secret.
function tokensMatch(expected, submitted) {
  if (!isWellFormed(expected) || typeof submitted !== 'string') return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(submitted, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// SEC-08: why the check failed, for the log. Describes the token; never contains it.
function failureReason(expected, submitted) {
  if (!isWellFormed(expected)) return 'no_token_in_session';
  if (submitted === undefined) return 'token_missing';
  if (typeof submitted !== 'string') return 'token_not_single_value';
  return 'token_mismatch';
}

function reject(req, res, reason) {
  logSecurityEvent(req, EVENTS.CSRF_FAILURE, RESULTS.DENIED, { httpStatus: 403, reason });
  const user = (req.session && req.session.user) || null;
  // A refused request must leave the session exactly as it was. express-session saves,
  // touches and sends Set-Cookie from its response hooks, and skips all three when
  // req.session is null; with unset: 'keep' (session.js) the stored session is untouched.
  // Without this, a forged cross-site POST (no cookie under SameSite=Lax) got a brand-new
  // session whose cookie replaced the victim's, and rolling: true re-sent and touched an
  // existing session on every refused request.
  req.session = null;
  // user and flash are passed explicitly so the error page renders correctly whatever
  // runs after this middleware; csrfToken is already in res.locals for the sign-out form.
  res.status(403).render('error', {
    title: 'Forbidden',
    message: REJECT_MESSAGE,
    user,
    flash: null,
  });
}

// Must run after body parsing and the session middleware, and before any route.
function csrfProtection(req, res, next) {
  if (!req.session) return next(new Error('CSRF protection requires the session middleware.'));

  // Read the stored token before (possibly) creating one, so a request that arrives with
  // no token in its session can never pass the check below.
  const expected = req.session[SESSION_KEY];
  if (!isWellFormed(expected)) req.session[SESSION_KEY] = generateToken();
  res.locals.csrfToken = req.session[SESSION_KEY];

  if (SAFE_METHODS.has(req.method)) return next();

  // Token is accepted from the form body only, never from the query string (URLs leak
  // into logs, history and Referer headers).
  const submitted = req.body ? req.body[FIELD_NAME] : undefined;
  if (!tokensMatch(expected, submitted)) return reject(req, res, failureReason(expected, submitted));
  next();
}

// Regenerating the session at login (SEC-05) discards all session data, including the
// token. Call this before regenerating and call the returned function inside the
// regenerate callback, so forms rendered before sign-in keep working afterwards.
function keepCsrfTokenAcrossRegenerate(req) {
  const token = req.session && req.session[SESSION_KEY];
  return function restore() {
    if (isWellFormed(token)) req.session[SESSION_KEY] = token;
  };
}

module.exports = {
  csrfProtection,
  keepCsrfTokenAcrossRegenerate,
  tokensMatch,
  FIELD_NAME,
  SESSION_KEY,
};