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
test('HTTP serves React build and removes obsolete APIs', async t => {
  const server = createApp().listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const index = await fetch(base);
  assert.equal(index.status, 200); assert.match(await index.text(), /assets\/index-/);
  const health = await (await fetch(base + '/api/health')).json();
  assert.equal(health.apiVersion, 3); assert.equal(health.features.publicSubjectChecks, true);
  for (const [route, method] of [['/api/verify','POST'],['/api/mailbox/messages','GET'],['/api/mailbox/verify','POST']]) {
    assert.equal((await fetch(base + route, { method })).status, 404);
  }
});

const { EventEmitter } = require('node:events');
const { Readable } = require('node:stream');
const { loadConfig, withMailbox, downloadRaw } = require('../server/mailbox');
const mailboxConfig = { enabled: true, challengeSecret: 'private-test-signing-secret-at-least-32-characters', accessToken: 'test-only-access-token-with-at-least-32-characters',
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
test('mailbox is read-only, downloads exact bytes and closes connections', async () => {
  const raw = await signed(); const client = fakeImap(raw);
  const downloaded = await withMailbox(mailboxConfig, client => downloadRaw(client, 30), () => client);
  assert.deepEqual(downloaded, raw);
  assert.equal((await verifyMessage(downloaded, resolve)).signatures[0].status, 'pass');
  assert.equal(client.released, true); assert.equal(client.closed, true);
});
test('mailbox closes failed connections and rejects oversized, deleted or truncated mail', async () => {
  const broken = fakeImap(original, { connect: async () => { throw Error('credentials must not leak'); } });
  await assert.rejects(withMailbox(mailboxConfig, () => null, () => broken), error => error.status === 502 && !error.message.includes('credentials'));
  assert.equal(broken.closed, true);
  for (const [overrides,status] of [
    [{ fetchOne: async () => false },404],
    [{ fetchOne: async () => ({ size: 11 * 1024 * 1024 }) },413],
    [{ download: async () => ({ content: Readable.from([Buffer.from('short')]) }) },502]]) {
    await assert.rejects(withMailbox(mailboxConfig, client => downloadRaw(client, 30), () => fakeImap(original, overrides)), { status });
  }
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
  const server = createApp({ resolver: resolve, mailboxConfig: () => mailboxConfig, imapFactory: () => challengeClient(raw, subject, matches), limits: { cooldownMs: 0 } }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/mailbox/challenges`;
  const headers = { 'Content-Type': 'application/json' };
  const created = await fetch(url, { method: 'POST', headers, body: '{}' });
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
  const config = { ...mailboxConfig }; delete config.accessToken; delete config.challengeSecret;
  fs.writeFileSync(file, JSON.stringify(config));
  const first = loadConfig(file), second = loadConfig(file);
  assert.match(first.challengeSecret, /^[a-f0-9]{64}$/);
  assert.equal(first.challengeSecret, second.challengeSecret);
  assert.equal(fs.statSync(path.join(folder, '.challenge-secret')).mode & 0o777, 0o600);
});

test('formerly shared accessToken is never reused as a public challenge signing key', t => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'dkim-legacy-config-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const file = path.join(folder, 'mailbox.json'); const config = { ...mailboxConfig }; delete config.challengeSecret;
  fs.writeFileSync(file, JSON.stringify(config));
  const loaded = loadConfig(file);
  assert.notEqual(loaded.challengeSecret, mailboxConfig.accessToken);
  assert.match(loaded.challengeSecret, /^[a-f0-9]{64}$/);
});

test('public challenge never exposes mailbox secrets or arbitrary mailbox access', async t => {
  const config = { ...mailboxConfig, challengeSecret: 'test-signing-secret-private-server-only' }; delete config.accessToken;
  let connections = 0;
  const server = createApp({ resolver: resolve, mailboxConfig: () => config, imapFactory: () => { connections++; return challengeClient(original, ''); } }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/mailbox`;
  const created = await fetch(url + '/challenges', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(created.status, 200);
  const data = await created.json(); const text = JSON.stringify(data);
  assert.ok(!text.includes(config.imap.password)); assert.ok(!text.includes(config.challengeSecret));
  assert.equal((await fetch(url + '/messages')).status, 404);
  assert.equal((await fetch(url + '/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ uid: 30, uidValidity: '123' }) })).status, 404);
  const before = connections;
  const [encoded, mac] = data.challenge.split('.');
  const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString()); payload.subject = 'some private subject';
  const forged = Buffer.from(JSON.stringify(payload)).toString('base64url') + '.' + mac;
  const result = await fetch(url + '/challenges/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ challenge: forged }) });
  assert.equal(result.status, 400); assert.equal(connections, before);
});

const { createChallengeCache } = require('../server/security');
const { verifyIsolated } = require('../server/verify-isolated');
test('mail parsing rejects oversized headers, messages and DNS records', async () => {
  await assert.rejects(verifyMessage(Buffer.from('X-Test: ' + 'x'.repeat(65536) + '\r\n\r\nbody')), { status: 413 });
  await assert.rejects(verifyMessage(Buffer.alloc(10 * 1024 * 1024 + 1)), { status: 413 });
  const result = await verifyMessage(await signed(), async () => [['p=' + 'x'.repeat(17000)]]);
  assert.notEqual(result.signatures[0].status, 'pass');
});
test('production verifier uses isolated workers and kills overdue workers', async t => {
  assert.equal((await verifyIsolated(original)).signature_count, 0);
  const raw = (await signed()).toString().replace('Original body', 'Changed body');
  assert.equal((await verifyIsolated(Buffer.from(raw))).signatures[0].status, 'fail');
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dkim-worker-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'hang.js'); fs.writeFileSync(file, 'setInterval(() => {}, 1000);');
  await assert.rejects(verifyIsolated(original, undefined, { timeoutMs: 50, workerFile: file }), { status: 504 });
});
test('IMAP deadline closes a hung connection and releases the lock', async () => {
  const client = fakeImap();
  await assert.rejects(withMailbox(mailboxConfig, () => new Promise(() => {}), () => client, { timeoutMs: 15 }), { status: 504 });
  assert.equal(client.closed, true); assert.equal(client.released, true);
});
test('challenge cache coalesces concurrent work, throttles polling, caches results, and bounds storage', async () => {
  let time = 1000, calls = 0, finish;
  const cache = createChallengeCache({ maxEntries: 1, now: () => time });
  const action = () => { calls++; return new Promise(resolve => { finish = resolve; }); };
  const first = cache('token', 100000, action); const duplicate = cache('token', 100000, action);
  await Promise.resolve(); assert.equal(calls, 1);
  finish({ state: 'waiting' }); await Promise.all([first, duplicate]);
  await cache('token', 100000, () => { throw Error('must not poll early'); });
  time += 11000;
  const done = await cache('token', 100000, async () => ({ state: 'matched', result: { signatures: [] } }));
  time += 11000;
  assert.deepEqual(await cache('token', 100000, () => { throw Error('must not repeat completed work'); }), done);
  await assert.rejects(cache('other', 200000, async () => ({})), { status: 503 });
  time = 100001; await cache('other', 200000, async () => ({ state: 'waiting' }));
});
test('JSON, origin, body limits, private paths, security headers and error sanitization', async t => {
  let calls = 0;
  const server = createApp({ mailboxConfig: () => { calls++; throw Error('private-password-must-not-leak'); } }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`, url = base + '/api/mailbox/challenges';
  for (const [headers,body,status] of [
    [{},'{}',415],
    [{'Content-Type':'application/json','Origin':'https://evil.example'},'{}',403],
    [{'Content-Type':'application/json','Sec-Fetch-Site':'cross-site'},'{}',403],
    [{'Content-Type':'application/json'},'{"secret":"private-input"',400],
    [{'Content-Type':'application/json'},JSON.stringify({x:'x'.repeat(5000)}),413],
    [{'Content-Type':'application/json','Content-Encoding':'gzip'},'not gzip',415]]) {
    const response = await fetch(url, { method: 'POST', headers, body });
    assert.equal(response.status, status); assert.ok(!(await response.text()).includes('private-input'));
  }
  assert.equal(calls, 0);
  const error = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body:'{}' });
  assert.equal(error.status, 500); assert.ok(!(await error.text()).includes('private-password'));
  const response = await fetch(base + '/api/health');
  assert.match(response.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(response.headers.get('x-frame-options'), 'DENY');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(response.headers.get('cache-control'), 'no-store');
  for (const route of ['/config/mailbox.json','/.git/config','/config/.challenge-secret','/app.js']) assert.equal((await fetch(base+route)).status,404);
});
test('IP rate limit cannot be bypassed with spoofed forwarded IPs', async t => {
  let calls = 0;
  const server = createApp({ limits: { create: 1 }, mailboxConfig: () => mailboxConfig,
    imapFactory: () => { calls++; return challengeClient(original,''); } }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/mailbox/challenges`;
  const first = await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-Forwarded-For':'198.51.100.1'},body:'{}'});
  assert.equal(first.status,200);
  const second = await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-Forwarded-For':'198.51.100.2'},body:'{}'});
  assert.equal(second.status,429); assert.ok(second.headers.get('retry-after')); assert.equal(calls,1);
});
test('HTTP admission gate rejects excess IMAP operations and recovers after completion', async t => {
  let release, started;
  const connected = new Promise(resolve => { started = resolve; });
  const held = new Promise(resolve => { release = resolve; });
  const server = createApp({ limits: { maxActive: 1 }, mailboxConfig: () => mailboxConfig,
    imapFactory: () => fakeImap(original, {
      mailbox: { uidValidity:123n,uidNext:31,exists:30 },connect: async () => { started(); await held; }
    }) }).listen(0,'127.0.0.1');
  await new Promise(resolve => server.once('listening',resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url=`http://127.0.0.1:${server.address().port}/api/mailbox/challenges`;
  const options={method:'POST',headers:{'Content-Type':'application/json'},body:'{}'};
  const first=fetch(url,options); await connected;
  const second=await fetch(url,options); assert.equal(second.status,503);
  release(); assert.equal((await first).status,200);
  assert.equal((await fetch(url,options)).status,200);
});
