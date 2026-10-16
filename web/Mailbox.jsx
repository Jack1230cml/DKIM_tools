import React, { useState } from 'react';
import SubjectCheck from './SubjectCheck';

export default function Mailbox({ busy, setBusy, onResult, onMessage }) {
  const [token, setToken] = useState('');
  const [rows, setRows] = useState(null);
  const [uidValidity, setUidValidity] = useState('');
  async function api(path, body, signal) {
    const response = await fetch(path, {
      method: body ? 'POST' : 'GET', signal,
      headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    if (!response.headers.get('content-type')?.includes('application/json')) throw Error('Mailbox 服務未回傳正確結果，請檢查 Plesk 設定。');
    const data = await response.json();
    if (!response.ok) throw Error(data.error || '無法讀取 mailbox。');
    return data;
  }
  async function list(event) {
    event.preventDefault(); setBusy(true); onResult(null); setRows(null); onMessage('正在連接 mailbox…');
    try {
      const data = await api('/api/mailbox/messages');
      setRows(data.messages); setUidValidity(data.uidValidity);
      onMessage(data.messages.length ? `已讀取 ${data.messages.length} 封最近郵件，請選擇驗證。` : 'Mailbox 目前沒有郵件。');
    } catch (error) { onMessage(error.message); }
    finally { setBusy(false); }
  }
  async function verify(uid) {
    setBusy(true); onResult(null); onMessage('正在讀取原始郵件及驗證 DKIM…');
    try {
      const data = await api('/api/mailbox/verify', { uid, uidValidity });
      onResult(data); onMessage(data.message || `找到 ${data.signature_count} 個 DKIM 簽章。`);
    } catch (error) { onMessage(error.message); }
    finally { setBusy(false); }
  }
  return <section className="card"><div className="step">02 / 從 MAILBOX 讀取</div><h2>連接 Plesk 郵箱</h2>
    <p className="muted">先由伺服器的設定檔配置 IMAP 帳號。下方輸入工具專用存取碼，並非郵箱密碼。只讀取郵件，不標示為已讀。</p>
    <form onSubmit={list} className="mailbox-login"><label htmlFor="mailbox-token">Mailbox 存取碼</label><input id="mailbox-token" type="password" autoComplete="off" required value={token} disabled={busy} onChange={event => { setToken(event.target.value); setRows(null); }}/><div className="actions"><button disabled={busy}>載入最近郵件</button><button type="button" className="secondary" disabled={busy} onClick={() => { setToken(''); setRows(null); setUidValidity(''); onResult(null); onMessage('已清除本頁存取碼與郵件清單。'); }}>清除連接資料</button></div></form>
    <SubjectCheck api={api} busy={busy} setBusy={setBusy} onResult={onResult} onMessage={onMessage} hasToken={!!token}/>
    {rows && <ul className="mail-list">{rows.map(row => <li key={row.uid}><div className="mail-heading"><strong>{row.subject}</strong><button disabled={busy} onClick={() => verify(row.uid)}>驗證</button></div><p>{row.from}</p><small>{row.date ? new Date(row.date).toLocaleString('zh-HK') : '日期不詳'} · {Math.ceil(row.size / 1024)} KiB · UID {row.uid}</small></li>)}</ul>}
  </section>;
}
