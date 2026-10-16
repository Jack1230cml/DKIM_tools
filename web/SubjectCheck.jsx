import React, { useEffect, useRef, useState } from 'react';

export default function SubjectCheck({ api, busy, setBusy, onResult, onMessage, hasToken }) {
  const [challenge, setChallenge] = useState(null);
  const [waiting, setWaiting] = useState(false);
  const work = useRef({ id: 0, timer: null, controller: null });
  function cancel() {
    work.current.id++;
    clearTimeout(work.current.timer);
    work.current.controller?.abort();
  }
  useEffect(() => () => cancel(), []);
  function stop() {
    cancel(); setWaiting(false); setBusy(false);
    onMessage('已停止等待；未刪除或修改郵件。');
  }
  async function start() {
    cancel(); const id = work.current.id;
    const controller = new AbortController(); work.current.controller = controller;
    setBusy(true); setWaiting(true); setChallenge(null); onResult(null); onMessage('正在產生測試 subject…');
    try {
      const data = await api('/api/mailbox/challenges', {}, controller.signal);
      if (work.current.id !== id) return;
      setChallenge(data);
      onMessage('請寄送測試郵件，系統每 10 秒檢查完全相符的 subject。');
      const poll = async () => {
        if (work.current.id !== id) return;
        try {
          if (Date.now() >= data.expiresAt) throw Error('等待已逾時，請重新產生 subject 並寄送測試郵件。');
          const response = await api('/api/mailbox/challenges/check', { challenge: data.challenge }, controller.signal);
          if (work.current.id !== id) return;
          if (response.state === 'matched') {
            setWaiting(false); setBusy(false); onResult(response.result);
            onMessage(`已找到 subject 完全相符的郵件（UID ${response.uid}）。${response.result.message || 'DKIM 驗證已完成，請查看結果。'}`);
          } else {
            work.current.timer = setTimeout(poll, Math.min(data.pollInterval, Math.max(0, data.expiresAt - Date.now())));
          }
        } catch (error) {
          if (work.current.id !== id) return;
          setWaiting(false); setBusy(false); onMessage(error.message);
        }
      };
      work.current.timer = setTimeout(poll, data.pollInterval);
    } catch (error) {
      if (work.current.id !== id) return;
      setWaiting(false); setBusy(false); onMessage(error.message);
    }
  }
  async function copy() {
    try { await navigator.clipboard.writeText(challenge.subject); onMessage('Subject 已複製；請完整保留大小寫，不要加上 Re: 或其他文字。'); }
    catch { onMessage('無法自動複製，請手動選取並複製 subject。'); }
  }
  return <div className="subject-check"><h3>用隨機 subject 自動驗證</h3><p className="muted">先輸入上方存取碼，再產生 subject。用你想測試的寄件帳號寄信到指定 mailbox；只檢查開始後收到、subject 完全相符的第一封郵件。</p>
    <div className="actions"><button type="button" disabled={busy || !hasToken} onClick={start}>產生 subject 並等待郵件</button>{waiting && <button type="button" className="secondary" onClick={stop}>停止等待</button>}</div>
    {challenge && <div className="challenge-info"><p>收件地址：<strong>{challenge.recipient}</strong></p><label htmlFor="check-subject">完整 Subject</label><input id="check-subject" readOnly value={challenge.subject}/><button type="button" className="secondary" onClick={copy}>複製 subject</button><p className="muted">{waiting ? '等待收信中' : '已停止等待或完成檢查'} · 有效至 {new Date(challenge.expiresAt).toLocaleTimeString('zh-HK')}（15 分鐘）。請保持本頁開啟。</p></div>}
  </div>;
}
