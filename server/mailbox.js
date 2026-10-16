const fs = require('node:fs');
const path = require('node:path');
const { createHash, timingSafeEqual } = require('node:crypto');
const { ImapFlow } = require('imapflow');
const { loadChallengeSecret } = require('./challenge-secret');
const LIMIT = 10 * 1024 * 1024;
function problem(status, message) { return Object.assign(new Error(message), { status }); }
function loadConfig(filename = process.env.MAILBOX_CONFIG || path.join(__dirname, '..', 'config', 'mailbox.json')) {
  let config;
  try { config = JSON.parse(fs.readFileSync(filename, 'utf8')); }
  catch (error) {
    if (error.code === 'ENOENT') return { enabled: false };
    throw problem(503, 'Mailbox 設定檔無法讀取或 JSON 格式錯誤。');
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw problem(503, 'Mailbox 設定檔必須是 JSON object。');
  if (config.enabled !== true) return { enabled: false };
  if (!config.imap || !['host', 'user', 'password'].every(key => typeof config.imap[key] === 'string' && config.imap[key].trim()) ||
      !Number.isInteger(config.imap.port) || config.imap.port < 1 || config.imap.port > 65535 ||
      typeof config.imap.mailbox !== 'string' || !config.imap.mailbox ||
      !Number.isInteger(config.listLimit) || config.listLimit < 1 || config.listLimit > 50) {
    throw problem(503, 'Mailbox 設定不完整：請檢查 IMAP、listLimit 。');
  }
  try { config.challengeSecret = loadChallengeSecret(config, filename); }
  catch { throw problem(503, '無法讀取或建立內部簽署密鑰；請允許 Node.js 帳號寫入設定檔所在目錄，或在設定檔提供至少 32 字元的 challengeSecret。'); }
  return config;
}
function authorize(config, authorization) {
  if (!config.enabled) throw problem(503, 'Mailbox 功能尚未啟用，請先設定伺服器的 mailbox.json。');
  const token = typeof authorization === 'string' && authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  const digest = value => createHash('sha256').update(value).digest();
  if (typeof config.accessToken !== 'string' || config.accessToken.length < 32 || !token || !timingSafeEqual(digest(token), digest(config.accessToken))) throw problem(401, 'Mailbox 存取碼不正確。');
}
function makeClient(config) {
  return new ImapFlow({ host: config.imap.host, port: config.imap.port, secure: true,
    auth: { user: config.imap.user, pass: config.imap.password }, tls: { rejectUnauthorized: true },
    logger: false, disableAutoIdle: true, connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 15000 });
}
async function withMailbox(config, action, factory = makeClient) {
  const client = factory(config);
  // Avoid logging IMAP data, credentials or message bodies.
  client.on('error', () => {});
  let lock;
  try {
    await client.connect();
    lock = await client.getMailboxLock(config.imap.mailbox, { readOnly: true });
    return await action(client);
  } catch (error) {
    if (error.status) throw error;
    throw problem(502, '無法讀取 mailbox：請檢查 IMAP 帳號、TLS 憑證及網絡連線。');
  } finally {
    lock?.release();
    // Close promptly even after a protocol error; no mailbox mutations or lingering session.
    client.close();
  }
}
async function listMessages(config, factory) {
  return withMailbox(config, async client => {
    const uidValidity = String(client.mailbox.uidValidity);
    if (!client.mailbox.exists) return { messages: [], uidValidity };
    const last = client.mailbox.exists;
    const first = Math.max(1, last - config.listLimit + 1);
    const rows = await client.fetchAll(`${first}:${last}`, { uid: true, envelope: true, size: true, internalDate: true });
    return { uidValidity, messages: rows.reverse().map(row => ({ uid: row.uid, subject: row.envelope?.subject || '(沒有主旨)',
      from: (row.envelope?.from || []).map(sender => sender.address || sender.name || '').join(', '),
      date: row.internalDate instanceof Date ? row.internalDate.toISOString() : '', size: row.size })) };
  }, factory);
}
async function readMessage(config, uid, uidValidity, factory) {
  if (!Number.isSafeInteger(uid) || uid < 1 || uid > 0xffffffff || typeof uidValidity !== 'string' || !/^\d{1,20}$/.test(uidValidity)) throw problem(400, '郵件識別碼無效，請重新載入清單。');
  return withMailbox(config, async client => {
    if (String(client.mailbox.uidValidity) !== uidValidity) throw problem(409, 'Mailbox 已更新，請重新載入清單再選擇郵件。');
    return downloadRaw(client, uid);
  }, factory);
}
async function downloadRaw(client, uid, expectedSubject) {
    const metadata = await client.fetchOne(String(uid), { uid: true, size: true, ...(expectedSubject ? { envelope: true } : {}) }, { uid: true });
    if (metadata && expectedSubject && metadata.envelope?.subject !== expectedSubject) throw problem(409, '郵件主旨已不相符，請重新開始檢查。');
    if (!metadata) throw problem(404, '郵件已不存在，請重新載入清單。');
    if (!Number.isFinite(metadata.size) || metadata.size > LIMIT) throw problem(413, '郵件超過 10 MiB，無法驗證。');
    const download = await client.download(String(uid), undefined, { uid: true, maxBytes: LIMIT + 1 });
    if (!download.content) throw problem(404, '無法取得原始郵件。');
    const chunks = []; let size = 0;
    for await (const chunk of download.content) {
      size += chunk.length;
      if (size > LIMIT) throw problem(413, '郵件超過 10 MiB，無法驗證。');
      chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks);
    if (raw.length !== metadata.size) throw problem(502, '原始郵件下載不完整，未執行驗證。');
    return raw;
}
module.exports = { loadConfig, authorize, listMessages, readMessage, withMailbox, downloadRaw };
