const { randomBytes, createHmac, timingSafeEqual } = require('node:crypto');
const { withMailbox, downloadRaw } = require('./mailbox');
const TTL = 15 * 60 * 1000;
function problem(status, message) { return Object.assign(new Error(message), { status }); }
function signature(payload, config) {
  return createHmac('sha256', config.challengeSecret || config.accessToken).update(JSON.stringify([config.imap.host, config.imap.port, config.imap.user, config.imap.mailbox, payload])).digest('base64url');
}
function decodeChallenge(token, config, now = Date.now()) {
  if (typeof token !== 'string' || token.length > 2000) throw problem(400, '檢查識別碼無效，請重新產生 subject。');
  const [payload, mac, extra] = token.split('.');
  if (!payload || !mac || extra || !/^[A-Za-z0-9_-]+$/.test(mac)) throw problem(400, '檢查識別碼無效。');
  const expected = Buffer.from(signature(payload, config));
  const actual = Buffer.from(mac);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) throw problem(400, '檢查識別碼無效。');
  let data;
  try { data = JSON.parse(Buffer.from(payload, 'base64url').toString()); }
  catch { throw problem(400, '檢查識別碼無效。'); }
  if (!data || !/^DKIM-CHECK-[a-f0-9]{32}$/.test(data.subject) || !Number.isSafeInteger(data.startUid) || data.startUid < 1 || data.startUid > 0xffffffff || !/^\d{1,20}$/.test(data.uidValidity) || !Number.isSafeInteger(data.expiresAt)) throw problem(400, '檢查識別碼無效。');
  if (now >= data.expiresAt) throw problem(410, '等待已逾時，請重新產生 subject 並寄送測試郵件。');
  return data;
}
async function createChallenge(config, factory, now = Date.now()) {
  const baseline = await withMailbox(config, async client => {
    const startUid = Number(client.mailbox.uidNext);
    if (!Number.isSafeInteger(startUid) || startUid < 1 || startUid > 0xffffffff) throw problem(502, 'IMAP 沒有提供有效 UIDNEXT，無法開始檢查。');
    return { startUid, uidValidity: String(client.mailbox.uidValidity) };
  }, factory);
  const data = { subject: 'DKIM-CHECK-' + randomBytes(16).toString('hex'), ...baseline, expiresAt: now + TTL };
  const payload = Buffer.from(JSON.stringify(data)).toString('base64url');
  return { challenge: payload + '.' + signature(payload, config), subject: data.subject,
    recipient: config.imap.user, expiresAt: data.expiresAt, pollInterval: 10000 };
}
async function findChallenge(config, token, factory, now = Date.now()) {
  const data = decodeChallenge(token, config, now);
  return withMailbox(config, async client => {
    if (String(client.mailbox.uidValidity) !== data.uidValidity) throw problem(409, 'Mailbox 已重建，請重新產生 subject。');
    if (!client.mailbox.exists) return null;
    const matches = await client.search({ subject: data.subject, uid: `${data.startUid}:*` }, { uid: true });
    // IMAP SUBJECT searches substrings; also reject old UIDs from inverted UID ranges.
    const uids = (matches || []).filter(uid => Number.isSafeInteger(uid) && uid >= data.startUid).sort((a, b) => a - b);
    if (uids.length > 100) throw problem(409, '相似主旨郵件過多，請重新產生 subject。');
    for (const uid of uids) {
      const row = await client.fetchOne(String(uid), { uid: true, envelope: true }, { uid: true });
      if (row?.envelope?.subject !== data.subject) continue;
      const raw = await downloadRaw(client, uid, data.subject);
      return { raw, uid, subject: data.subject };
    }
    return null;
  }, factory);
}
module.exports = { createChallenge, findChallenge, decodeChallenge };
