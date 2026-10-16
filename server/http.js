const express = require('express');
const path = require('node:path');
const mailbox = require('./mailbox');
const { createChallenge, findChallenge, decodeChallenge } = require('./challenge');
const { verifyIsolated } = require('./verify-isolated');
const { securityHeaders, jsonFromSameSite, limiter, createGate, createChallengeCache } = require('./security');

function createApp({ resolver, mailboxConfig = mailbox.loadConfig, imapFactory,
  verify = verifyIsolated, limits = {} } = {}) {
  const app = express();
  app.disable('x-powered-by');
  if (process.env.TRUSTED_PROXIES) app.set('trust proxy', process.env.TRUSTED_PROXIES.split(',').map(value => value.trim()).filter(Boolean));
  app.use(securityHeaders());
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store'); res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); next();
  });
  app.get('/api/health', (req, res) => res.json({ status: 'ok', apiVersion: 3, features: { publicSubjectChecks: true } }));
  const run = createGate(limits.maxActive ?? 2);
  const cached = createChallengeCache({ cooldownMs: limits.cooldownMs ?? 10000 });
  const config = (req, res, next) => {
    try {
      req.mailboxConfig = mailboxConfig();
      if (!req.mailboxConfig.enabled) throw Object.assign(new Error('Mailbox 功能尚未啟用。'), { status: 503 });
      next();
    } catch (error) { next(error); }
  };
  const body = [jsonFromSameSite, express.json({ limit: '4kb', strict: true, inflate: false })];
  app.post('/api/mailbox/challenges', ...body, limiter(limits.create ?? 10, 15 * 60 * 1000), config, async (req, res, next) => {
    try { res.json(await run(() => createChallenge(req.mailboxConfig, imapFactory))); }
    catch (error) { next(error); }
  });
  app.post('/api/mailbox/challenges/check', ...body, limiter(limits.check ?? 120, 60 * 1000), config, async (req, res, next) => {
    try {
      const token = req.body?.challenge;
      const challenge = decodeChallenge(token, req.mailboxConfig);
      const response = await cached(token, challenge.expiresAt, () => run(async () => {
        const found = await findChallenge(req.mailboxConfig, token, imapFactory);
        if (!found) return { state: 'waiting' };
        return { state: 'matched', subject: found.subject, result: await verify(found.raw, resolver) };
      }));
      res.json(response);
    } catch (error) { next(error); }
  });
  // Removed upload and administrative APIs are deliberately unreachable, even with an old token.
  app.use('/api', (req, res) => res.status(404).json({ error: '找不到此 API。' }));
  app.use(express.static(path.join(__dirname, '..', 'dist'), { index: 'index.html', dotfiles: 'deny' }));
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    let status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600 ? error.status : 500;
    const text = error.type === 'entity.parse.failed' ? 'JSON 格式不正確。'
      : error.type === 'entity.too.large' ? '請求過大。'
      : error.type === 'encoding.unsupported' ? '不接受壓縮請求。'
      : error.status ? error.message : '驗證服務出現錯誤，請稍後重試。';
    if (status === 503 || status === 429) res.set('Retry-After', '10');
    res.status(status).json({ error: text });
  });
  return app;
}
module.exports = { createApp };
