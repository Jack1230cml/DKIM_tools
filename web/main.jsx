import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';
import Mailbox from './Mailbox';

function App() {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [result, setResult] = useState(null);
  return <main><div className="brand"><span className="logo">D</span> DKIM TOOLS <span className="badge">EMAIL AUTHENTICATION</span></div>
    <header><p className="eyebrow">CHECK THE SIGNATURE. UNDERSTAND THE RESULT.</p><h1>驗證郵件的<br/><span>DKIM 簽章</span></h1><p className="intro">寄送一封測試郵件，自動比對 DNS 公開金鑰，<br/>檢查已簽署的郵件內容有否被更改。</p></header>
    <Mailbox busy={busy} setBusy={setBusy} onResult={setResult} onMessage={setMessage}/>
    <div role="status" aria-live="polite" className="message">{message}</div>
    {result?.limitation && <aside className="card warning" role="note">{result.limitation}</aside>}
    {result?.signatures.map(item => <article className="card" key={item.index}><div className="result-title"><h2>簽章 {item.index}</h2><span className={`result ${item.status}`}>{item.status === 'not_verified' ? '未驗證簽章' : item.status.toUpperCase()}</span></div><p>{item.detail}</p>{item.dns_status && <p className="muted">DNS 查詢狀態：{({found:"找到 TXT record",missing:"沒有 TXT record",error:"查詢失敗",not_checked:"未查詢"})[item.dns_status]}</p>}{item.partial_body && <p className="warning">此簽章使用 l=，可能未涵蓋整個郵件本文。</p>}<dl>{[['Domain',item.domain],['Selector',item.selector],['演算法',item.algorithm],['DNS 查詢',item.dns_name]].map(([label,value])=><React.Fragment key={label}><dt>{label}</dt><dd>{value || '—'}</dd></React.Fragment>)}</dl>{item.dns_record && <details><summary>查看 DNS TXT record</summary><pre>{item.dns_record}</pre></details>}</article>)}
    <section className="notes"><div><h3>不額外儲存郵件</h3><p>應用程式在記憶體中分析；原始測試信仍會保留在接收郵箱，按服務的郵箱保留政策清理。DNS 查詢只傳送 selector 及 domain。</p></div><div><h3>讀懂驗證結果</h3><p>PASS 代表已簽署部分驗證成功；TEMPERROR 代表 DNS 暫時失敗。其餘結果均不代表驗證通過。</p></div></section><footer>使用目前 DNS key；舊 key 被更換可能影響舊郵件驗證。此工具不驗證 SPF、DMARC 或寄件人可信程度。</footer>
  </main>;
}
createRoot(document.getElementById('root')).render(<App/>);
