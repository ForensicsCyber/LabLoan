'use strict';
// SEC-06 Security response headers (helmet).
// Register first, before express.static and the routes, so every response
// (pages, static files, error pages) carries these headers.

const helmet = require('helmet');

const contentSecurityPolicy = {
  // Defaults are off so nothing is added implicitly. In particular helmet's default
  // policy contains upgrade-insecure-requests and allows 'unsafe-inline' styles.
  useDefaults: false,
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    scriptSrcAttr: ["'none'"],      // no inline event handlers (onclick=...)
    styleSrc: ["'self'"],
    fontSrc: ["'self'"],
    imgSrc: ["'self'"],
    connectSrc: ["'self'"],
    objectSrc: ["'none'"],
    baseUri: ["'self'"],
    formAction: ["'self'"],
    frameAncestors: ["'none'"],
    // No upgrade-insecure-requests: the app runs over plain HTTP in development.
  },
};

function applySecurityHeaders(app) {
  app.disable('x-powered-by');
  app.use(helmet({
    contentSecurityPolicy,
    xFrameOptions: { action: 'deny' },               // legacy browsers; matches frame-ancestors 'none'
    xContentTypeOptions: true,                       // X-Content-Type-Options: nosniff
    referrerPolicy: { policy: 'same-origin' },       // never send URLs to other sites
    strictTransportSecurity: false,                  // no HSTS: development runs over HTTP
    xPoweredBy: true,                                // also strip X-Powered-By
  }));
}

module.exports = { applySecurityHeaders, contentSecurityPolicy };