'use strict';
// SEC-05 Secure session lifecycle.
// All session configuration and lifecycle handling (create, timeout, destroy) lives here.

const session = require('express-session');

const COOKIE_NAME = 'labloan.sid';
const MIN_SECRET_LENGTH = 32;
const DEFAULT_IDLE_MINUTES = 30;
const DEFAULT_ABSOLUTE_MINUTES = 480;
const EXPIRED_MESSAGE = 'Your session has expired. Please sign in again.';

function readMinutes(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const minutes = Number(raw);
  if (!Number.isFinite(minutes) || minutes <= 0) {
    throw new Error(`${name} must be a positive number of minutes (got "${raw}").`);
  }
  return minutes;
}

// Validates the environment. Throws (so the app refuses to start) if the secret
// is missing or too short, or if a timeout value is not a positive number.
function loadSessionConfig(env = process.env) {
  const secret = env.SESSION_SECRET;
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) {
    throw new Error(
      `SESSION_SECRET is missing or shorter than ${MIN_SECRET_LENGTH} characters. ` +
      'Copy .env.example to .env and set SESSION_SECRET to a long random value.'
    );
  }
  const idleMinutes = readMinutes(env, 'SESSION_IDLE_MINUTES', DEFAULT_IDLE_MINUTES);
  const absoluteMinutes = readMinutes(env, 'SESSION_ABSOLUTE_MINUTES', DEFAULT_ABSOLUTE_MINUTES);
  return {
    secret,
    idleMs: idleMinutes * 60 * 1000,
    absoluteMs: absoluteMinutes * 60 * 1000,
    secureCookie: env.NODE_ENV === 'production',
  };
}

function createSessionSecurity(env = process.env) {
  const config = loadSessionConfig(env);

  // Same attributes are used to set and to clear the cookie, so the browser matches it.
  const cookieAttributes = {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: config.secureCookie,
  };

  const sessionMiddleware = session({
    name: COOKIE_NAME,
    secret: config.secret,
    resave: false,
    saveUninitialized: false,
    // SEC-06: csrf.js detaches the session (req.session = null) from a refused request so
    // nothing is saved or sent. 'keep' makes that leave the stored session alone; 'destroy'
    // would let any forged request sign the victim out.
    unset: 'keep',
    // SEC-05 (T-07): browser-session cookie. No maxAge/expires, so the browser sends no
    // Expires/Max-Age and drops the cookie when it closes (a shared lab PC does not stay
    // signed in). While the browser stays open the cookie is still there, so an expired
    // session is still recognised and explained; the idle and absolute limits are enforced
    // server-side by enforceTimeouts below and do not depend on the cookie's lifetime.
    rolling: true,
    cookie: { ...cookieAttributes },
  });

  // Server-side idle and absolute timeouts for signed-in sessions.
  function enforceTimeouts(req, res, next) {
    const s = req.session;
    if (!s || !s.user) return next();

    const now = Date.now();
    const idleExpired = typeof s.lastSeen !== 'number' || now - s.lastSeen > config.idleMs;
    const absoluteExpired = typeof s.createdAt !== 'number' || now - s.createdAt > config.absoluteMs;

    if (idleExpired || absoluteExpired) {
      // Discard the old session (and its ID) entirely; the new, anonymous session
      // only carries the message shown on the login page.
      return s.regenerate((err) => {
        if (err) return next(err);
        req.session.flash = { type: 'error', text: EXPIRED_MESSAGE };
        res.redirect('/login');
      });
    }

    s.lastSeen = now;
    next();
  }

  // Call on successful login: issues a brand-new session ID before the user is stored.
  function establishSession(req, user, cb) {
    req.session.regenerate((err) => {
      if (err) return cb(err);
      const now = Date.now();
      req.session.user = user;
      req.session.createdAt = now;
      req.session.lastSeen = now;
      cb();
    });
  }

  // Call on logout: destroys the server-side session and clears the cookie.
  function endSession(req, res, cb) {
    req.session.destroy((err) => {
      res.clearCookie(COOKIE_NAME, cookieAttributes);
      cb(err);
    });
  }

  return {
    config,
    // SEC-06: exposed separately so the CSRF check can run after the session is loaded
    // but before enforceTimeouts (a forged POST then gets 403 even on an expired session).
    store: sessionMiddleware,
    enforceTimeouts,
    middleware: [sessionMiddleware, enforceTimeouts],
    establishSession,
    endSession,
  };
}

module.exports = { createSessionSecurity, loadSessionConfig, COOKIE_NAME };