const fs = require('node:fs');
const path = require('node:path');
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
      typeof config.imap.mailbox !== 'string' || !config.imap.mailbox) {
    throw problem(503, 'Mailbox 設定不完整：請檢查 IMAP 設定。');
  }
  try { config.challengeSecret = loadChallengeSecret(config, filename); }
  catch { throw problem(503, '無法讀取或建立內部簽署密鑰；請允許 Node.js 帳號寫入設定檔所在目錄，或在設定檔提供至少 32 字元的 challengeSecret。'); }
  return config;
}
function makeClient(config) {
  return new ImapFlow({ host: config.imap.host, port: config.imap.port, secure: true,
    auth: { user: config.imap.user, pass: config.imap.password }, tls: { rejectUnauthorized: true },
    logger: false, disableAutoIdle: true, connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 15000 });
}
async function withMailbox(config, action, factory = makeClient, { timeoutMs = 30000 } = {}) {
  const client = factory(config);
  client.on('error', () => {});
  let lock, expired = false, timer;
  try {
    const operation = (async () => {
      await client.connect();
      if (expired) throw problem(504, 'Mailbox 操作逾時。');
      lock = await client.getMailboxLock(config.imap.mailbox, { readOnly: true });
      if (expired) { lock.release(); lock = null; throw problem(504, 'Mailbox 操作逾時。'); }
      return action(client);
    })();
    const deadline = new Promise((resolve, reject) => {
      timer = setTimeout(() => { expired = true; reject(problem(504, 'Mailbox 操作逾時，請稍後再試。')); }, timeoutMs);
    });
    return await Promise.race([operation, deadline]);
  } catch (error) {
    if (error.status) throw error;
    throw problem(502, '無法讀取 mailbox：請檢查 IMAP 帳號、TLS 憑證及網絡連線。');
  } finally {
    clearTimeout(timer); lock?.release(); client.close();
  }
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
module.exports = { loadConfig, withMailbox, downloadRaw };
