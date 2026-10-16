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
  assert.equal((await fetch(base + '/api/health')).status, 200);
  const form = new FormData(); form.append('email', new Blob([await signed()]), 'test.eml');
  const response = await fetch(base + '/api/verify', { method: 'POST', body: form });
  assert.equal(response.status, 200); assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal((await response.json()).signatures[0].status, 'pass');
  assert.equal((await fetch(base + '/api/verify', { method: 'POST' })).status, 400);
  const big = new FormData(); big.append('email', new Blob([Buffer.alloc(10 * 1024 * 1024 + 1)]), 'big.eml');
  assert.equal((await fetch(base + '/api/verify', { method: 'POST', body: big })).status, 413);
});
