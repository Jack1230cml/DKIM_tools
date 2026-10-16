const { Resolver } = require('node:dns/promises');
const { dkimVerify } = require('mailauth/lib/dkim/verify');

function dnsError(code) { return Object.assign(new Error(code), { code }); }
async function resolveTxt(name, type, { signal } = {}) {
  if (type !== 'TXT' || name.length > 253 || !name.replace(/\.$/, '').split('.').every(label => /^[a-z0-9_-]{1,63}$/i.test(label))) throw dnsError('EBADNAME');
  const resolver = new Resolver({ timeout: 5000, tries: 1 });
  const cancel = () => resolver.cancel();
  signal?.throwIfAborted();
  signal?.addEventListener('abort', cancel, { once: true });
  try { return await resolver.resolveTxt(name); }
  finally { signal?.removeEventListener('abort', cancel); }
}

async function verifyMessage(raw, resolver = resolveTxt) {
  if (raw.length > 10 * 1024 * 1024) throw Object.assign(new Error('郵件超過 10 MiB。'), { status: 413 });
  let separator = raw.indexOf('\r\n\r\n');
  if (separator < 0) separator = raw.indexOf('\n\n');
  if (separator < 0) throw Object.assign(new Error('原始郵件缺少 headers 與本文的分隔行。'), { status: 400 });
  if (separator > 64 * 1024) throw Object.assign(new Error('郵件 headers 超過 64 KiB。'), { status: 413 });
  const headers = raw.subarray(0, separator).toString('latin1');
  const count = (headers.match(/^DKIM-Signature:/gim) || []).length;
  if (count > 10) throw Object.assign(new Error('每封郵件最多支援 10 個 DKIM 簽章。'), { status: 400 });
  if (!count) return { signature_count: 0, signatures: [], message: '郵件沒有 DKIM-Signature。' };
  const records = new Map();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  const lookup = async (name, type) => {
    if (controller.signal.aborted) throw dnsError('ETIMEOUT');
    const rows = await resolver(name, type, { signal: controller.signal });
    if (rows.length > 10 || rows.reduce((sum, parts) => sum + parts.reduce((n, part) => n + Buffer.byteLength(part), 0), 0) > 16384) throw dnsError('ETOOBIG');
    records.set(name.toLowerCase().replace(/\.$/, ''), rows.map(parts => parts.join('')).join('\n'));
    return rows;
  };
  try {
    const result = await dkimVerify(raw, { resolver: lookup, strict: true, minBitLength: 1024 });
    return { signature_count: count, signatures: result.results.filter(r => r.status.result !== 'none').map((r, i) => {
      const name = `${r.selector}._domainkey.${r.signingDomain}`;
      const status = r.status.result;
      return { index: i + 1, domain: r.signingDomain || '', selector: r.selector || '', algorithm: r.algo || '',
        dns_name: name, dns_record: records.get(name.toLowerCase()) || '', status,
        detail: status === 'pass' ? '簽章及已簽署內容與目前 DNS public key 相符。' : (r.status.comment || '簽章未通過驗證。'),
        partial_body: !!r.canonBodyLengthLimited };
    }) };
  } finally { clearTimeout(timer); }
}
module.exports = { resolveTxt, verifyMessage };
