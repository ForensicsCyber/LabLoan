'use strict';

const crypto = require('node:crypto');
const { hashPassword } = require('./password');

const DEFAULTS = Object.freeze({
  LOCKOUT_THRESHOLD: 5,
  LOCKOUT_MINUTES: 15,
  LOGIN_RATE_LIMIT: 20,
  LOGIN_RATE_WINDOW_MINUTES: 15,
});

const ACCOUNT_FAILURE_WINDOW_MS = 15 * 60 * 1000;

function readPositiveInteger(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;

  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive whole number (got "${raw}").`);
  }
  return value;
}

function loadLockoutConfig(env = process.env) {
  return {
    threshold: readPositiveInteger(env, 'LOCKOUT_THRESHOLD', DEFAULTS.LOCKOUT_THRESHOLD),
    lockoutMs: readPositiveInteger(env, 'LOCKOUT_MINUTES', DEFAULTS.LOCKOUT_MINUTES) * 60 * 1000,
    rateLimit: readPositiveInteger(env, 'LOGIN_RATE_LIMIT', DEFAULTS.LOGIN_RATE_LIMIT),
    rateWindowMs: readPositiveInteger(
      env,
      'LOGIN_RATE_WINDOW_MINUTES',
      DEFAULTS.LOGIN_RATE_WINDOW_MINUTES
    ) * 60 * 1000,
  };
}

function createLockoutProtection(env = process.env) {
  const config = loadLockoutConfig(env);
  const accountFailures = new Map();
  const ipAttempts = new Map();

  // A dummy bcrypt hash is used for unknown usernames so they still incur
  // password-hash work. It is never associated with an account.
  const dummyPasswordHash = hashPassword(crypto.randomBytes(32).toString('hex'));

  function accountKey(username) {
    return username.normalize('NFKC').toLowerCase();
  }

  function pruneTimestamps(timestamps, cutoff) {
    let firstValid = 0;
    while (firstValid < timestamps.length && timestamps[firstValid] <= cutoff) {
      firstValid += 1;
    }
    if (firstValid > 0) timestamps.splice(0, firstValid);
    return timestamps;
  }

  function rateLimit(req, res, next) {
    const now = Date.now();
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const attempts = pruneTimestamps(
      ipAttempts.get(ip) || [],
      now - config.rateWindowMs
    );

    if (attempts.length >= config.rateLimit) {
      ipAttempts.set(ip, attempts);
      return res.status(429).send('Too many login attempts. Please try again later.');
    }

    attempts.push(now);
    ipAttempts.set(ip, attempts);
    next();
  }

  function isLocked(username) {
    if (!username) return false;

    const key = accountKey(username);
    const entry = accountFailures.get(key);
    if (!entry) return false;

    if (entry.lockedUntil > Date.now()) return true;

    if (entry.lockedUntil && entry.lockedUntil <= Date.now()) {
      accountFailures.delete(key);
    }
    return false;
  }

  function recordFailure(username) {
    if (!username) return;

    const key = accountKey(username);
    const now = Date.now();
    let entry = accountFailures.get(key);

    if (
      !entry ||
      (entry.lockedUntil && entry.lockedUntil <= now) ||
      now - entry.windowStartedAt >= ACCOUNT_FAILURE_WINDOW_MS
    ) {
      entry = { windowStartedAt: now, failures: 0, lockedUntil: 0 };
    }

    entry.failures += 1;

    if (entry.failures >= config.threshold) {
      entry.lockedUntil = now + config.lockoutMs;
    }

    accountFailures.set(key, entry);

    // SEC-08: report the outcome so the caller can log a lockout. lockedNow is true exactly
    // when the threshold check above locked the account on this call. Counting and locking
    // are unchanged.
    return {
      lockedNow: entry.failures >= config.threshold,
      failedAttempts: entry.failures,
      lockedUntil: entry.lockedUntil,
    };
  }

  // SEC-08: read-only view of an account's entry, used to log the refusal of a locked account.
  // Unlike isLocked() it never deletes or changes anything.
  function lockState(username) {
    if (!username) return null;
    const entry = accountFailures.get(accountKey(username));
    return entry ? { failedAttempts: entry.failures, lockedUntil: entry.lockedUntil } : null;
  }

  function resetFailures(username) {
    if (username) accountFailures.delete(accountKey(username));
  }

  return {
    config,
    dummyPasswordHash,
    rateLimit,
    isLocked,
    recordFailure,
    lockState,
    resetFailures,
  };
}

module.exports = {
  createLockoutProtection,
  loadLockoutConfig,
  DEFAULTS,
};
