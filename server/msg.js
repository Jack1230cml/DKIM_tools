const MsgReader = require('@kenjiuno/msgreader').default;
const { resolveTxt } = require('./verify');
const MAGIC = Buffer.from('d0cf11e0a1b11ae1', 'hex');
const LIMITATION = 'MSG 未保留可確認的完整原始 MIME；以下只檢查 DKIM header 及 DNS key，不驗證簽章或郵件內容。完整驗證請上傳原始 .eml。';
function bad(message) { return Object.assign(new Error(message), { status: 400 }); }
function readMsg(raw) {
  if (raw.length < 512 || !raw.subarray(0, 8).equals(MAGIC) || raw.readUInt16LE(28) !== 0xfffe || ![9, 12].includes(raw.readUInt16LE(30))) throw bad('檔案不是有效的 Outlook .msg。');
  try {
    const data = new MsgReader(raw).getFileData();
    if (data.error || data.dataType !== 'msg') throw Error('Invalid MSG');
    return typeof data.headers === 'string' ? data.headers : '';
  } catch { throw bad('無法解析 Outlook .msg，請重新匯出郵件或上傳原始 .eml。'); }
}
async function inspectMsgHeaders(headers, resolver = resolveTxt) {
  const unfolded = headers.split(/\r?\n\r?\n/, 1)[0].replace(/\r?\n[ \t]+/g, ' ');
  const signatures = [...unfolded.matchAll(/^DKIM-Signature:[ \t]*(.*)$/gim)];
  if (signatures.length > 10) throw bad('每封郵件最多支援 10 個 DKIM 簽章。');
  const results = [];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  const cache = new Map();
  try {
    for (const [index, match] of signatures.entries()) {
      const tags = Object.create(null);
      let duplicate = false;
      for (const field of match[1].split(';')) {
        const tag = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/.exec(field);
        if (tag) { if (tag[1] in tags) duplicate = true; tags[tag[1]] = tag[2]; }
      }
      const item = { index: index + 1, domain: tags.d || '', selector: tags.s || '', algorithm: tags.a || '',
        dns_name: '', dns_record: '', status: 'not_verified', dns_status: 'not_checked',
        detail: '未驗證簽章。', partial_body: 'l' in tags };
      const name = `${item.selector}._domainkey.${item.domain}`;
      const valid = !duplicate && tags.d && tags.s && name.length <= 253 && name.split('.').every(label => /^[a-z0-9_-]{1,63}$/i.test(label));
      if (!valid) item.detail = 'DKIM header 格式不完整或無效；未查詢 DNS，未驗證簽章。';
      else {
        item.dns_name = name;
        try {
          controller.signal.throwIfAborted();
          if (!cache.has(name)) cache.set(name, await resolver(name, 'TXT', { signal: controller.signal }));
          const rows = cache.get(name);
          item.dns_record = rows.map(parts => parts.join('')).join('\n');
          item.dns_status = rows.length ? 'found' : 'missing';
          item.detail = rows.length ? '已找到 DNS TXT record；這不代表 key 有效、與簽章相符或郵件驗證通過。' : '找不到 DNS TXT record；未驗證簽章。';
        } catch (error) {
          item.dns_status = ['ENOTFOUND', 'ENODATA'].includes(error.code) ? 'missing' : 'error';
          item.detail = item.dns_status === 'missing' ? '找不到 DNS TXT record；未驗證簽章。' : 'DNS 查詢失敗或逾時；未驗證簽章。';
        }
      }
      results.push(item);
    }
  } finally { clearTimeout(timer); }
  return { input_format: 'msg', verification: 'unavailable', limitation: LIMITATION,
    signature_count: signatures.length, signatures: results,
    message: signatures.length ? `找到 ${signatures.length} 個 DKIM header，只作 DNS 檢查。` : (headers ? 'MSG 的 transport headers 未找到 DKIM-Signature。' : 'MSG 沒有保留 transport headers，無法讀取 DKIM 簽章。') };
}
async function inspectMsg(raw, resolver) { return inspectMsgHeaders(readMsg(raw), resolver); }
module.exports = { inspectMsg, inspectMsgHeaders, readMsg, MAGIC };
