import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';
import Mailbox from './Mailbox';

function App() {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [result, setResult] = useState(null);
  async function submit(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true); setResult(null); setMessage('正在查詢 DNS 及驗證簽章…');
    try {
      const response = await fetch('/api/verify', { method: 'POST', body: form });
      if (!response.headers.get('content-type')?.includes('application/json')) throw Error('伺服器未回傳驗證結果，請檢查 Plesk 上傳限制及 Node.js 設定。');
      const data = await response.json();
      if (!response.ok) throw Error(data.error || '驗證失敗，請稍後再試。');
      setResult(data); setMessage(data.message || `找到 ${data.signature_count} 個 DKIM 簽章。`);
    } catch (error) { setMessage(error.message); }
    finally { setBusy(false); }
  }
  return <main><div className="brand"><span className="logo">D</span> DKIM TOOLS <span className="badge">EMAIL AUTHENTICATION</span></div>
    <header><p className="eyebrow">CHECK THE SIGNATURE. UNDERSTAND THE RESULT.</p><h1>驗證郵件的<br/><span>DKIM 簽章</span></h1><p className="intro">上傳原始郵件或連接郵箱，自動比對 DNS 公開金鑰，<br/>檢查已簽署的郵件內容有否被更改。</p></header>
    <form onSubmit={submit} className="upload card"><div className="step">01 / 上傳郵件</div><h2>由一封原始郵件開始</h2><label htmlFor="email">選擇 .eml 或 .msg 檔案</label><input id="email" name="email" type="file" accept=".eml,.msg,message/rfc822,application/vnd.ms-outlook" required disabled={busy}/><button disabled={busy}>{busy ? '驗證中…' : '驗證 DKIM →'}</button><p className="muted">最大 10 MiB · 最多 10 個簽章 · 無需提供 private key</p></form>
    <p className="muted">.eml：完整 DKIM 驗證。Outlook .msg：讀取 header 及查詢 DNS，無法確認原始 MIME，故不判定簽章通過或失敗。</p>
    <Mailbox busy={busy} setBusy={setBusy} onResult={setResult} onMessage={setMessage}/>
    <div role="status" aria-live="polite" className="message">{message}</div>
    {result?.limitation && <aside className="card warning" role="note">{result.limitation}</aside>}
    {result?.signatures.map(item => <article className="card" key={item.index}><div className="result-title"><h2>簽章 {item.index}</h2><span className={`result ${item.status}`}>{item.status === 'not_verified' ? '未驗證簽章' : item.status.toUpperCase()}</span></div><p>{item.detail}</p>{item.dns_status && <p className="muted">DNS 查詢狀態：{({found:"找到 TXT record",missing:"沒有 TXT record",error:"查詢失敗",not_checked:"未查詢"})[item.dns_status]}</p>}{item.partial_body && <p className="warning">此簽章使用 l=，可能未涵蓋整個郵件本文。</p>}<dl>{[['Domain',item.domain],['Selector',item.selector],['演算法',item.algorithm],['DNS 查詢',item.dns_name]].map(([label,value])=><React.Fragment key={label}><dt>{label}</dt><dd>{value || '—'}</dd></React.Fragment>)}</dl>{item.dns_record && <details><summary>查看 DNS TXT record</summary><pre>{item.dns_record}</pre></details>}</article>)}
    <section className="notes"><div><h3>郵件不會被儲存</h3><p>郵件在伺服器記憶體中處理；程式不會將內容寫入磁碟。DNS 查詢只傳送 selector 及 domain。</p></div><div><h3>讀懂驗證結果</h3><p>PASS 代表已簽署部分驗證成功；TEMPERROR 代表 DNS 暫時失敗。其餘結果均不代表驗證通過。</p></div></section><footer>使用目前 DNS key；舊 key 被更換可能影響舊郵件驗證。此工具不驗證 SPF、DMARC 或寄件人可信程度。</footer>
  </main>;
}
createRoot(document.getElementById('root')).render(<App/>);
