const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
function problem(status, message) { return Object.assign(new Error(message), { status }); }
function securityHeaders() {
  return helmet({
    contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"],
      baseUri: ["'none'"], formAction: ["'none'"], upgradeInsecureRequests: process.env.NODE_ENV === 'production' ? [] : null } },
    referrerPolicy: { policy: 'no-referrer' }, frameguard: { action: 'deny' }, strictTransportSecurity: process.env.NODE_ENV === 'production' ? { maxAge: 31536000, includeSubDomains: false } : false
  });
}
function jsonFromSameSite(req, res, next) {
  if (req.get('sec-fetch-site') === 'cross-site') return next(problem(403, '不接受其他網站發起的請求。'));
  const origin = req.get('origin');
  if (origin) {
    try {
      const parsed = new URL(origin);
      const allowed = process.env.PUBLIC_ORIGIN ? parsed.origin === new URL(process.env.PUBLIC_ORIGIN).origin
        : ['http:', 'https:'].includes(parsed.protocol) && parsed.host === req.get('host');
      if (!allowed) return next(problem(403, '不接受其他網站發起的請求。'));
    } catch { return next(problem(403, 'Origin 無效。')); }
  }
  if (!req.is('application/json')) return next(problem(415, '請使用 application/json。'));
  next();
}
function limiter(limit, windowMs) {
  return rateLimit({ windowMs, limit, standardHeaders: 'draft-8', legacyHeaders: false,
    message: { error: '請求過於頻繁，請稍後再試。' },
    // Plesk must explicitly configure trusted proxy IPs; forged forwarded headers are ignored by default.
    validate: { xForwardedForHeader: false, forwardedHeader: false }
  });
}
function createGate(maxActive = 2) {
  let active = 0;
  return async action => {
    if (active >= maxActive) throw problem(503, '服務繁忙，請稍後再試。');
    active++;
    try { return await action(); } finally { active--; }
  };
}
function createChallengeCache({ maxEntries = 500, now = Date.now, cooldownMs = 10000 } = {}) {
  const entries = new Map();
  return async function cached(token, expiresAt, action) {
    const time = now();
    for (const [key, entry] of entries) if (entry.expiresAt <= time && !entry.pending) entries.delete(key);
    let entry = entries.get(token);
    if (entry?.pending) return entry.pending;
    if (entry?.result?.state === 'matched' || (entry?.nextCheck > time && entry?.result)) return entry.result;
    if (!entry) {
      if (entries.size >= maxEntries) throw problem(503, '服務繁忙，請稍後再試。');
      entry = { expiresAt }; entries.set(token, entry);
    }
    entry.pending = Promise.resolve().then(action).then(result => {
      entry.result = result; entry.nextCheck = now() + cooldownMs; return result;
    }).catch(error => { entries.delete(token); throw error; }).finally(() => { entry.pending = null; });
    return entry.pending;
  };
}
module.exports = { securityHeaders, jsonFromSameSite, limiter, createGate, createChallengeCache };
