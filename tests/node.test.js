const { test } = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { dkimSign } = require('mailauth/lib/dkim/sign');
const { verifyMessage } = require('../server/verify');
const { createApp } = require('../server/http');
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const record = 'v=DKIM1; k=rsa; p=' + publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const original = Buffer.from('From: sender@example.com\r\nTo: receiver@example.net\r\nSubject: Test\r\n\r\nOriginal body\r\n');
const resolve = async () => [[record]];
async function signed() {
  const { signatures, errors } = await dkimSign(original, { signatureData: [{ signingDomain: 'example.com', selector: 'test', privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) }] });
  assert.equal(errors.length, 0);
  return Buffer.concat([Buffer.from(signatures), original]);
}
test('valid RSA signature matches DNS key', async () => {
  const result = await verifyMessage(await signed(), async (name, type) => {
    assert.equal(name, 'test._domainkey.example.com'); assert.equal(type, 'TXT'); return [[record]];
  });
  assert.equal(result.signatures[0].status, 'pass');
  assert.equal(result.signatures[0].dns_record, record);
});
test('modified body fails', async () => {
  const raw = (await signed()).toString().replace('Original body', 'Changed body');
  assert.equal((await verifyMessage(Buffer.from(raw), resolve)).signatures[0].status, 'fail');
});
test('different DNS key fails', async () => {
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  assert.equal((await verifyMessage(await signed(), async () => [['v=DKIM1; p=' + other]])).signatures[0].status, 'fail');
});
test('DNS timeout is inconclusive', async () => {
  const resolver = async () => { throw Object.assign(new Error('timeout'), { code: 'ETIMEOUT' }); };
  assert.equal((await verifyMessage(await signed(), resolver)).signatures[0].status, 'temperror');
});
test('multiple signatures verified', async () => {
  const raw = await signed(); const header = raw.subarray(0, raw.indexOf('From:'));
  assert.deepEqual((await verifyMessage(Buffer.concat([header, raw]), resolve)).signatures.map(s => s.status), ['pass', 'pass']);
});
test('unsigned mail and invalid mail', async () => {
  assert.equal((await verifyMessage(original, resolve)).signature_count, 0);
  await assert.rejects(verifyMessage(Buffer.from('bad'), resolve), { status: 400 });
});
test('reject excess signatures', async () => {
  await assert.rejects(verifyMessage(Buffer.from('DKIM-Signature: bad\r\n'.repeat(11) + '\r\nbody'), resolve), { status: 400 });
});
test('HTTP serves React build and validates multipart uploads', async t => {
  const server = createApp({ resolver: resolve }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const index = await fetch(base);
  assert.equal(index.status, 200); assert.match(await index.text(), /assets\/index-/);
  const health = await fetch(base + '/api/health');
  assert.equal(health.status, 200);
  const healthData = await health.json();
  assert.equal(healthData.apiVersion, 2);
  assert.equal(healthData.features.publicSubjectChecks, true);
  const form = new FormData(); form.append('email', new Blob([await signed()]), 'test.eml');
  const response = await fetch(base + '/api/verify', { method: 'POST', body: form });
  assert.equal(response.status, 200); assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal((await response.json()).signatures[0].status, 'pass');
  assert.equal((await fetch(base + '/api/verify', { method: 'POST' })).status, 400);
  const big = new FormData(); big.append('email', new Blob([Buffer.alloc(10 * 1024 * 1024 + 1)]), 'big.eml');
  assert.equal((await fetch(base + '/api/verify', { method: 'POST', body: big })).status, 413);
});

const CFB = require('cfb');
const { readMsg, inspectMsgHeaders, inspectMsg, MAGIC } = require('../server/msg');
function makeMsg(headers) {
  const file = CFB.utils.cfb_new();
  CFB.utils.cfb_add(file, '__properties_version1.0', Buffer.alloc(32));
  if (headers !== undefined) CFB.utils.cfb_add(file, '__substg1.0_007D001F', Buffer.from(headers + '\0', 'utf16le'));
  return CFB.write(file, { type: 'buffer' });
}
test('real MSG container extracts folded Unicode transport headers', async () => {
  const headers = 'From: sender@example.com\r\nDKIM-Signature: v=1; a=rsa-sha256;\r\n d=example.com; s=test; b=abc; bh=abc\r\n';
  const raw = makeMsg(headers);
  assert.match(readMsg(raw), /DKIM-Signature/);
  const result = await inspectMsg(raw, async (name, type) => {
    assert.equal(name, 'test._domainkey.example.com'); assert.equal(type, 'TXT'); return [[record]];
  });
  assert.equal(result.verification, 'unavailable');
  assert.equal(result.signatures[0].status, 'not_verified');
  assert.equal(result.signatures[0].dns_status, 'found');
  assert.equal(result.signatures[0].dns_record, record);
});
test('MSG missing transport headers does not claim absence of a signature in original mail', async () => {
  const result = await inspectMsg(makeMsg(), resolve);
  assert.equal(result.verification, 'unavailable');
  assert.equal(result.signature_count, 0);
  assert.match(result.message, /沒有保留 transport headers/);
});
test('MSG DNS failures never become cryptographic failure or success', async () => {
  const headers = 'DKIM-Signature: d=example.com; s=test; b=abc\r\n';
  for (const [code, expected] of [['ENODATA', 'missing'], ['ETIMEOUT', 'error']]) {
    const result = await inspectMsgHeaders(headers, async () => { throw Object.assign(new Error(code), { code }); });
    assert.equal(result.signatures[0].status, 'not_verified');
    assert.equal(result.signatures[0].dns_status, expected);
  }
});
test('invalid MSG and malformed headers handled safely', async () => {
  assert.throws(() => readMsg(Buffer.from('not msg')), { status: 400 });
  assert.throws(() => readMsg(Buffer.concat([MAGIC, Buffer.alloc(100)])), { status: 400 });
  const result = await inspectMsgHeaders('DKIM-Signature: d=example.com; s=test; d=other.com', () => { throw Error('should not query'); });
  assert.equal(result.signatures[0].dns_status, 'not_checked');
});
test('MSG uploads accepted, including magic detection without msg suffix', async t => {
  const server = createApp({ resolver: resolve }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/verify`;
  for (const filename of ['outlook.msg', 'outlook.eml']) {
    const form = new FormData(); form.append('email', new Blob([makeMsg('DKIM-Signature: d=example.com; s=test\r\n')]), filename);
    const response = await fetch(url, { method: 'POST', body: form });
    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.input_format, 'msg'); assert.equal(data.signatures[0].status, 'not_verified');
  }
  const form = new FormData(); form.append('email', new Blob(['invalid']), 'bad.msg');
  assert.equal((await fetch(url, { method: 'POST', body: form })).status, 400);
});

const { EventEmitter } = require('node:events');
const { Readable } = require('node:stream');
const { loadConfig, authorize, listMessages, readMessage } = require('../server/mailbox');
const mailboxConfig = { enabled: true, accessToken: 'test-only-access-token-with-at-least-32-characters',
  imap: { host: 'mail.example.com', port: 993, user: 'test@example.com', password: 'test-only-not-a-real-password', mailbox: 'INBOX' }, listLimit: 20 };
function fakeImap(raw = original, overrides = {}) {
  const client = new EventEmitter();
  Object.assign(client, {
    mailbox: { uidValidity: 123n, exists: 30 },
    connect: async () => { client.connected = true; },
    getMailboxLock: async (name, options) => {
      assert.equal(name, 'INBOX'); assert.deepEqual(options, { readOnly: true });
      return { release: () => { client.released = true; } };
    },
    fetchAll: async (range, query) => {
      assert.equal(range, '11:30'); assert.equal(query.envelope, true); assert.equal(query.source, undefined);
      return [{ uid: 29, size: raw.length, envelope: { subject: 'Older', from: [{ address: 'a@example.com' }] }, internalDate: new Date('2026-01-01') },
        { uid: 30, size: raw.length, envelope: { subject: '<script>not executable</script>', from: [{ address: 'b@example.com' }] } }];
    },
    fetchOne: async (uid, query, options) => {
      assert.equal(uid, '30'); assert.deepEqual(query, { uid: true, size: true }); assert.deepEqual(options, { uid: true });
      return { uid: 30, size: raw.length };
    },
    download: async (uid, part, options) => {
      assert.equal(uid, '30'); assert.equal(part, undefined); assert.equal(options.uid, true); assert.equal(options.maxBytes, 10 * 1024 * 1024 + 1);
      return { content: Readable.from([raw]) };
    },
    close: () => { client.closed = true; }, ...overrides
  });
  return client;
}
test('mailbox config is opt-in, validates requirements and never returns file secrets in errors', t => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'dkim-config-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const file = path.join(folder, 'mailbox.json');
  assert.deepEqual(loadConfig(file), { enabled: false });
  fs.writeFileSync(file, JSON.stringify(mailboxConfig));
  assert.equal(loadConfig(file).imap.host, 'mail.example.com');
  fs.writeFileSync(file, JSON.stringify({ ...mailboxConfig, imap: { ...mailboxConfig.imap, host: '' } }));
  assert.throws(() => loadConfig(file), { status: 503 });
  fs.writeFileSync(file, '{"password": "private-not-to-be-disclosed"');
  assert.throws(() => loadConfig(file), error => error.status === 503 && !error.message.includes('private-not-to-be-disclosed'));
});
test('mailbox requires a valid tool access token', () => {
  assert.throws(() => authorize({ enabled: false }), { status: 503 });
  assert.throws(() => authorize(mailboxConfig), { status: 401 });
  assert.throws(() => authorize(mailboxConfig, 'Bearer wrong'), { status: 401 });
  authorize(mailboxConfig, 'Bearer ' + mailboxConfig.accessToken);
});
test('mailbox listing is read-only, recent first, contains no credentials or source', async () => {
  const client = fakeImap();
  const data = await listMessages(mailboxConfig, () => client);
  assert.equal(data.uidValidity, '123'); assert.equal(data.messages[0].uid, 30);
  assert.equal(data.messages.length, 2); assert.equal(client.closed, true); assert.equal(client.released, true);
  assert.ok(!JSON.stringify(data).includes(mailboxConfig.imap.password));
});
test('mailbox empty list and failures close connections', async () => {
  const client = fakeImap(original, { mailbox: { exists: 0, uidValidity: 123n } });
  assert.deepEqual((await listMessages(mailboxConfig, () => client)).messages, []);
  const broken = fakeImap(original, { connect: async () => { throw Error('credentials must not leak'); } });
  await assert.rejects(listMessages(mailboxConfig, () => broken), error => error.status === 502 && !error.message.includes('credentials'));
  assert.equal(broken.closed, true);
});
test('mailbox downloads original bytes by UID and protects against stale UIDVALIDITY', async () => {
  const raw = await signed(); const client = fakeImap(raw);
  const downloaded = await readMessage(mailboxConfig, 30, '123', () => client);
  assert.deepEqual(downloaded, raw);
  assert.equal((await verifyMessage(downloaded, resolve)).signatures[0].status, 'pass');
  assert.equal(client.released, true); assert.equal(client.closed, true);
  await assert.rejects(readMessage(mailboxConfig, 30, '999', () => fakeImap()), { status: 409 });
  await assert.rejects(readMessage(mailboxConfig, '1:*', '123', () => fakeImap()), { status: 400 });
});
test('mailbox rejects deleted, oversized and truncated messages', async () => {
  await assert.rejects(readMessage(mailboxConfig, 30, '123', () => fakeImap(original, { fetchOne: async () => false })), { status: 404 });
  await assert.rejects(readMessage(mailboxConfig, 30, '123', () => fakeImap(original, { fetchOne: async () => ({ size: 11 * 1024 * 1024 }) })), { status: 413 });
  await assert.rejects(readMessage(mailboxConfig, 30, '123', () => fakeImap(original, { download: async () => ({ content: Readable.from([Buffer.from('short')]) }) })), { status: 502 });
});
test('mailbox HTTP rejects unauthenticated requests and verifies selected original mail', async t => {
  const raw = await signed(); let connections = 0;
  const server = createApp({ resolver: resolve, mailboxConfig: () => mailboxConfig, imapFactory: () => { connections++; return fakeImap(raw); } }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/mailbox`;
  assert.equal((await fetch(url + '/messages')).status, 401); assert.equal(connections, 0);
  const headers = { Authorization: 'Bearer ' + mailboxConfig.accessToken };
  const listed = await fetch(url + '/messages', { headers });
  assert.equal(listed.status, 200); assert.equal(listed.headers.get('cache-control'), 'no-store');
  const data = await listed.json(); assert.equal(data.uidValidity, '123');
  const result = await fetch(url + '/verify', { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ uid: 30, uidValidity: data.uidValidity }) });
  assert.equal(result.status, 200); assert.equal((await result.json()).signatures[0].status, 'pass');
});

const { createChallenge, findChallenge, decodeChallenge } = require('../server/challenge');
function challengeClient(raw, subject, matches = []) {
  return fakeImap(raw, {
    mailbox: { uidValidity: 123n, uidNext: 31, exists: 30 },
    search: async (query, options) => {
      assert.equal(query.subject, subject); assert.equal(query.uid, '31:*'); assert.deepEqual(options, { uid: true });
      return matches;
    },
    fetchOne: async (uid, query, options) => {
      assert.deepEqual(options, { uid: true });
      return { uid: Number(uid), size: raw.length, envelope: { subject: Number(uid) === 33 ? subject : `Re: ${subject}` } };
    },
    download: async (uid, part, options) => {
      assert.equal(uid, '33'); assert.equal(options.uid, true);
      return { content: Readable.from([raw]) };
    }
  });
}
async function newChallenge(now = Date.now()) {
  return createChallenge(mailboxConfig, () => challengeClient(original, ''), now);
}
test('subject challenges use random subjects, signed expiry and mailbox context', async () => {
  const now = Date.now();
  const first = await newChallenge(now), second = await newChallenge(now);
  assert.match(first.subject, /^DKIM-CHECK-[a-f0-9]{32}$/);
  assert.notEqual(first.subject, second.subject);
  assert.equal(first.recipient, mailboxConfig.imap.user);
  assert.equal(first.expiresAt, now + 15 * 60 * 1000);
  assert.equal(decodeChallenge(first.challenge, mailboxConfig, now).startUid, 31);
  assert.throws(() => decodeChallenge(first.challenge, mailboxConfig, first.expiresAt), { status: 410 });
  assert.throws(() => decodeChallenge(first.challenge + 'tampered', mailboxConfig, now), { status: 400 });
  assert.throws(() => decodeChallenge(first.challenge, { ...mailboxConfig, imap: { ...mailboxConfig.imap, mailbox: 'Other' } }, now), { status: 400 });
  assert.throws(() => decodeChallenge(null, mailboxConfig, now), { status: 400 });
});
test('subject search waits when only older messages or substring matches exist', async () => {
  const data = await newChallenge();
  const client = challengeClient(original, data.subject, [20, 32]);
  client.download = () => { throw Error('must never download nonmatching messages'); };
  const found = await findChallenge(mailboxConfig, data.challenge, () => client);
  assert.equal(found, null); assert.equal(client.released, true); assert.equal(client.closed, true);
});
test('subject search matches exact subject beyond recent-message listing and downloads original bytes', async () => {
  const data = await newChallenge();
  const raw = await signed();
  const client = challengeClient(raw, data.subject, [34, 33, 32, 20]);
  const found = await findChallenge(mailboxConfig, data.challenge, () => client);
  assert.equal(found.uid, 33); assert.equal(found.subject, data.subject); assert.deepEqual(found.raw, raw);
  assert.equal((await verifyMessage(found.raw, resolve)).signatures[0].status, 'pass');
});
test('subject challenge rejects mailbox rebuilds and oversized matching messages', async () => {
  const data = await newChallenge();
  const rebuilt = challengeClient(original, data.subject);
  rebuilt.mailbox.uidValidity = 999n;
  await assert.rejects(findChallenge(mailboxConfig, data.challenge, () => rebuilt), { status: 409 });
  const oversized = challengeClient(original, data.subject, [33]);
  oversized.fetchOne = async () => ({ uid: 33, size: 11 * 1024 * 1024, envelope: { subject: data.subject } });
  await assert.rejects(findChallenge(mailboxConfig, data.challenge, () => oversized), { status: 413 });
});
test('public challenge endpoints wait and return verification only on exact match without access code', async t => {
  const raw = await signed(); let subject = ''; let matches = [];
  const server = createApp({ resolver: resolve, mailboxConfig: () => mailboxConfig, imapFactory: () => challengeClient(raw, subject, matches) }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/mailbox/challenges`;
  const headers = { 'Content-Type': 'application/json' };
  const created = await fetch(url, { method: 'POST', headers });
  assert.equal(created.status, 200);
  const data = await created.json(); subject = data.subject;
  const check = () => fetch(url + '/check', { method: 'POST', headers, body: JSON.stringify({ challenge: data.challenge }) });
  assert.equal((await (await check()).json()).state, 'waiting');
  matches = [33];
  const response = await check(); assert.equal(response.status, 200);
  const verified = await response.json();
  assert.equal(verified.state, 'matched'); assert.equal(verified.subject, subject);
  assert.equal(verified.result.signatures[0].status, 'pass');
});

test('new config works without accessToken, auto-creates a stable private signing key', t => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'dkim-public-config-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const file = path.join(folder, 'mailbox.json');
  const config = { ...mailboxConfig }; delete config.accessToken;
  fs.writeFileSync(file, JSON.stringify(config));
  const first = loadConfig(file), second = loadConfig(file);
  assert.match(first.challengeSecret, /^[a-f0-9]{64}$/);
  assert.equal(first.challengeSecret, second.challengeSecret);
  assert.equal(fs.statSync(path.join(folder, '.challenge-secret')).mode & 0o777, 0o600);
  assert.throws(() => authorize(first, 'Bearer anything'), { status: 401 });
});

test('legacy accessToken stays server-side as an internal signing secret', t => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'dkim-legacy-config-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const file = path.join(folder, 'mailbox.json'); fs.writeFileSync(file, JSON.stringify(mailboxConfig));
  assert.equal(loadConfig(file).challengeSecret, mailboxConfig.accessToken);
});

test('public challenge never exposes mailbox secrets or arbitrary mailbox access', async t => {
  const config = { ...mailboxConfig, challengeSecret: 'test-signing-secret-private-server-only' }; delete config.accessToken;
  let connections = 0;
  const server = createApp({ resolver: resolve, mailboxConfig: () => config, imapFactory: () => { connections++; return challengeClient(original, ''); } }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/mailbox`;
  const created = await fetch(url + '/challenges', { method: 'POST' });
  assert.equal(created.status, 200);
  const data = await created.json(); const text = JSON.stringify(data);
  assert.ok(!text.includes(config.imap.password)); assert.ok(!text.includes(config.challengeSecret));
  assert.equal((await fetch(url + '/messages')).status, 401);
  assert.equal((await fetch(url + '/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ uid: 30, uidValidity: '123' }) })).status, 401);
  const before = connections;
  const [encoded, mac] = data.challenge.split('.');
  const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString()); payload.subject = 'some private subject';
  const forged = Buffer.from(JSON.stringify(payload)).toString('base64url') + '.' + mac;
  const result = await fetch(url + '/challenges/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ challenge: forged }) });
  assert.equal(result.status, 400); assert.equal(connections, before);
});
