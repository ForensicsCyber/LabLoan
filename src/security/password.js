'use strict';

const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const BCRYPT_COST = 12;

// Common-password blocklist supplied for SEC-01. Comparisons are
// Unicode-normalised and case-insensitive, and also check the password's
// base (see commonPasswordBases); passwords themselves are never trimmed
// or altered before hashing.
const COMMON_PASSWORDS = new Set(
  fs.readFileSync(path.join(__dirname, 'common-passwords.txt'), 'utf8')
    .split(/\r?\n/)
    .map((password) => password.trim())
    .filter(Boolean)
    .map((password) => password.normalize('NFKC').toLowerCase())
);

function normaliseForComparison(value) {
  return value.normalize('NFKC').toLowerCase();
}

// A listed password with capitals, a trailing digit/symbol suffix or simple
// substitutions ("P@ssw0rd2024!") is still that listed password. The base is
// only ever compared as a whole against the list, so a long passphrase that
// merely contains a listed word is not affected.
const SUBSTITUTIONS = { 0: 'o', 3: 'e', 4: 'a', 5: 's', '@': 'a', $: 's' };
const TRAILING_DIGITS_AND_SYMBOLS = /[^\p{L}]+$/u;

function commonPasswordBases(comparablePassword) {
  const stripped = comparablePassword.replace(TRAILING_DIGITS_AND_SYMBOLS, '');
  const unsubstituted = stripped.replace(/[0345@$]/g, (c) => SUBSTITUTIONS[c]);
  return [stripped, unsubstituted.replace(/1/g, 'i'), unsubstituted.replace(/1/g, 'l')];
}

function isCommonPassword(comparablePassword) {
  return COMMON_PASSWORDS.has(comparablePassword) ||
    commonPasswordBases(comparablePassword).some((base) => COMMON_PASSWORDS.has(base));
}

function validatePassword(password, username) {
  const errors = [];

  if (typeof password !== 'string') {
    return ['Enter a password.'];
  }

  const characterCount = Array.from(password).length;

  if (characterCount < 12) {
    errors.push('Password must be at least 12 characters long.');
  }

  if (characterCount > 128) {
    errors.push('Password must be no more than 128 characters long.');
  }

  const comparablePassword = normaliseForComparison(password);

  if (isCommonPassword(comparablePassword)) {
    errors.push('Choose a password that is not on the common-password list.');
  }

  if (
    typeof username === 'string' &&
    comparablePassword === normaliseForComparison(username)
  ) {
    errors.push('Password must not be the same as your username (capitalisation does not matter).');
  }

  return errors;
}

function passwordDigest(password) {
  return crypto.createHash('sha256').update(password, 'utf8').digest('hex');
}

function hashPassword(password) {
  if (typeof password !== 'string') {
    throw new TypeError('Password must be a string.');
  }

  return bcrypt.hashSync(passwordDigest(password), BCRYPT_COST);
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') {
    return false;
  }

  // New SEC-01 hashes use SHA-256 pre-hashing before bcrypt so the full
  // accepted password (including >72-byte values) affects the hash.
  // The second comparison preserves sign-in for existing legacy accounts
  // seeded with direct bcrypt hashes; those legacy hashes are not upgraded here.
  return (
    bcrypt.compareSync(passwordDigest(password), storedHash) ||
    bcrypt.compareSync(password, storedHash)
  );
}

module.exports = {
  BCRYPT_COST,
  COMMON_PASSWORD_COUNT: COMMON_PASSWORDS.size,
  validatePassword,
  hashPassword,
  verifyPassword,
};