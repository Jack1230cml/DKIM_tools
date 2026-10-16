import React from 'react';
import SubjectCheck from './SubjectCheck';

export default function Mailbox({ busy, setBusy, onResult, onMessage }) {
  async function api(path, body, signal) {
    const response = await fetch(path, {
      method: body ? 'POST' : 'GET', signal,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    if (!response.headers.get('content-type')?.includes('application/json')) throw Error('Mailbox 服務未回傳正確結果，請檢查 Plesk 設定。');
    const data = await response.json();
    if (!response.ok) throw Error(data.error || '無法讀取 mailbox。');
    return data;
  }
  return <section className="card"><div className="step">02 / 寄信驗證</div><h2>寄一封郵件，檢查 DKIM</h2>
    <p className="muted">無需登入或輸入存取碼。產生專屬 subject 後，用你想測試的帳號寄信，系統會自動檢查對應郵件。</p>
    <SubjectCheck api={api} busy={busy} setBusy={setBusy} onResult={onResult} onMessage={onMessage}/>
  </section>;
}
