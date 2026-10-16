const express = require('express');
const multer = require('multer');
const path = require('node:path');
const { verifyMessage } = require('./verify');
const { inspectMsg, MAGIC } = require('./msg');

function createApp({ resolver } = {}) {
  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    next();
  });
  const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1, fields: 0, parts: 1 } });
  app.get('/api/health', (req, res) => res.json({ status: 'ok' }));
  app.post('/api/verify', upload.single('email'), async (req, res, next) => {
    if (!req.file?.buffer.length) return res.status(400).json({ error: '請選擇非空白的 .eml 或 .msg 檔案。' });
    try {
      const isMsg = /\.msg$/i.test(req.file.originalname) || req.file.buffer.subarray(0, 8).equals(MAGIC);
      res.json(isMsg ? await inspectMsg(req.file.buffer, resolver) : await verifyMessage(req.file.buffer, resolver));
    }
    catch (error) { next(error); }
  });
  app.use(express.static(path.join(__dirname, '..', 'dist'), { index: 'index.html' }));
  app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) return res.status(error.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({ error: '上傳只接受一個檔案，上限 10 MiB。' });
    res.status(error.status || 500).json({ error: error.status ? error.message : '驗證服務出現錯誤，請稍後重試。' });
  });
  return app;
}
module.exports = { createApp };
