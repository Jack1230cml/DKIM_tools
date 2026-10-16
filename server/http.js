const express = require('express');
const multer = require('multer');
const path = require('node:path');
const { verifyMessage } = require('./verify');
const { inspectMsg, MAGIC } = require('./msg');
const mailbox = require('./mailbox');
const { createChallenge, findChallenge } = require('./challenge');

function createApp({ resolver, mailboxConfig = mailbox.loadConfig, imapFactory } = {}) {
  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    next();
  });
  const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1, fields: 0, parts: 1 } });
  app.get('/api/health', (req, res) => res.json({ status: 'ok', apiVersion: 2, features: { publicSubjectChecks: true } }));
  app.post('/api/verify', upload.single('email'), async (req, res, next) => {
    if (!req.file?.buffer.length) return res.status(400).json({ error: '請選擇非空白的 .eml 或 .msg 檔案。' });
    try {
      const isMsg = /\.msg$/i.test(req.file.originalname) || req.file.buffer.subarray(0, 8).equals(MAGIC);
      res.json(isMsg ? await inspectMsg(req.file.buffer, resolver) : await verifyMessage(req.file.buffer, resolver));
    }
    catch (error) { next(error); }
  });
  app.use('/api/mailbox', (req, res, next) => {
    try {
      req.mailboxConfig = mailboxConfig();
      if (!req.mailboxConfig.enabled) throw Object.assign(new Error('Mailbox 功能尚未啟用，請先設定伺服器的 mailbox.json。'), { status: 503 });
      next();
    } catch (error) { next(error); }
  });
  // Legacy administrative endpoints remain private; the public UI uses challenges only.
  const adminOnly = (req, res, next) => {
    try { mailbox.authorize(req.mailboxConfig, req.get('authorization')); next(); }
    catch (error) { next(error); }
  };
  app.get('/api/mailbox/messages', adminOnly, async (req, res, next) => {
    try { res.json(await mailbox.listMessages(req.mailboxConfig, imapFactory)); }
    catch (error) { next(error); }
  });
  app.post('/api/mailbox/verify', adminOnly, express.json({ limit: '2kb' }), async (req, res, next) => {
    try {
      const { uid, uidValidity } = req.body || {};
      const raw = await mailbox.readMessage(req.mailboxConfig, uid, uidValidity, imapFactory);
      res.json(await verifyMessage(raw, resolver));
    } catch (error) { next(error); }
  });
  app.post('/api/mailbox/challenges', async (req, res, next) => {
    try { res.json(await createChallenge(req.mailboxConfig, imapFactory)); }
    catch (error) { next(error); }
  });
  app.post('/api/mailbox/challenges/check', express.json({ limit: '4kb' }), async (req, res, next) => {
    try {
      const found = await findChallenge(req.mailboxConfig, req.body?.challenge, imapFactory);
      if (!found) return res.json({ state: 'waiting' });
      res.json({ state: 'matched', uid: found.uid, subject: found.subject, result: await verifyMessage(found.raw, resolver) });
    } catch (error) { next(error); }
  });
  app.use(express.static(path.join(__dirname, '..', 'dist'), { index: 'index.html' }));
  app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) return res.status(error.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({ error: '上傳只接受一個檔案，上限 10 MiB。' });
    res.status(error.status || 500).json({ error: error.status ? error.message : '驗證服務出現錯誤，請稍後重試。' });
  });
  return app;
}
module.exports = { createApp };
