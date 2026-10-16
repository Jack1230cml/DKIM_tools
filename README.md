# DKIM Checker · React + Node.js

Plesk 網頁版 DKIM 驗證工具。訪客產生隨機 subject，把測試郵件寄到指定地址，系統從 IMAP 取得匹配的新郵件，查詢 DNS key 並驗證 DKIM。毋須登入、輸入存取碼、Python 或資料庫。

只顯示測試郵件的 DKIM 結果，不顯示 mailbox 清單、本文或附件。舊上傳／管理 API 已移除。公開部署前閱讀 [安全檢查及上線要求](SECURITY_REVIEW.md)。

## Plesk 部署

需要 Plesk Node.js extension、Node.js 24 LTS（最低 22.12），以及可連接 IMAP TLS 993、外部 DNS 的網絡。

```bash
cd /你的/ApplicationRoot
git pull origin main
npm ci --include=dev
npm run build
npm test
npm audit --omit=dev
```

| Plesk 設定 | 值 |
| --- | --- |
| Application Root | 有 `package.json` / `app.js` 的專案目錄 |
| Document Root | Application Root 下的 `dist` |
| Startup File | `app.js` |
| Application mode | Production |
| Node.js | 建議 24 LTS |

在 Plesk 自訂環境變數設 `NODE_ENV=production`、`PUBLIC_ORIGIN=https://dkim.readyspace.com.hk`（改用其他網域時按實際值設定）；PUBLIC_ORIGIN 只包含協定、主機及可選 port，不含路徑。啟用 Node.js、HTTPS 憑證及 HTTP→HTTPS redirect。執行 `npm run build` 後會更新 `tmp/restart.txt` 通知 Passenger 重啟；亦可在 Plesk 按 **Restart App**。不要另外公開 3000 port、Vite 開發伺服器或整個 repository。

## 私有 mailbox 設定

請使用專門接收測試的獨立 mailbox，不能使用私人或公司日常信箱。預設功能關閉。

```bash
cp -n config/mailbox.example.json config/mailbox.json
chmod 600 config/mailbox.json
```

填入：

```json
{
  "enabled": true,
  "imap": {
    "host": "mail.your-domain.com",
    "port": 993,
    "user": "checker@your-domain.com",
    "password": "你的郵箱密碼",
    "mailbox": "INBOX"
  }
}
```

使用 Plesk「設定郵件用戶端」提供、與 TLS 憑證相符的主機名。`user` 是完整郵件地址，會公開顯示作為收件地址。不要使用管理員密碼，也不要停用憑證驗證。JSON 密碼中的雙引號、反斜線需正確跳脫。

設定檔及 `.challenge-secret` 必須在公開的 `dist` 外，已被 Git 忽略。建議把 JSON 放到所有網站 document root 之外，並在 Plesk 用 `MAILBOX_CONFIG` 指向其絕對路徑。後端首次在設定檔所在目錄自動建立權限 600 的 `.challenge-secret`，各個 worker 共用；若目錄唯讀，可在 JSON 提供至少 32 字元的隨機 `challengeSecret`。舊 `accessToken` 欄位已不使用，不會再用曾經分享的存取碼作簽署密鑰。首次升級可能令等待中的測試失效，重新產生 subject 即可；已配置 `challengeSecret` 則繼續使用。舊 `listLimit` 欄位可刪除，已不使用。

IMAP 開啟 read-only / EXAMINE，不標示已讀、不刪信、不修改旗標。應用程式只在記憶體處理原始郵件，**收到的信件仍保留在 Plesk mailbox**。請由郵件管理員設定 quota、大小限制及定期清理，並向使用者公佈保留期限。

## 使用

1. 按「產生 subject 並等待郵件」。
2. 用想測試的寄件帳號，寄信到畫面顯示的地址，subject 完整貼上隨機值。
3. 保持網頁開啟。每 10 秒檢查一次，等待最多 15 分鐘。
4. 系統只驗證開始後收到、subject **完全相同（包括大小寫）** 的第一封信。`Re:`、額外文字、前後空白和舊信不會被選中。
5. 顯示每個 DKIM 簽章結果。可停止等待或重新產生 subject。

識別資料只存在目前頁面記憶體，不放入 URL 或 localStorage。它可以讀取該次測試結果，不應分享。後端 HMAC 保護 subject、UID 起點、UIDVALIDITY 及期限。沒有背景寄信、同步或刪除工作。只搜尋 `imap.mailbox`；相似候選超過 100 封會要求重新開始。

## 公開服務限制及反向代理

預設每個 IP 每 15 分鐘可建立 10 次測試、每分鐘查詢 120 次。每程序最多兩個 IMAP/驗證工作；同測試的同時請求合併，每 10 秒查一次，完成結果快取到到期。快取最多 500 筆，不存本文。超額回傳 429 或 503。

限制、快取是**每程序**，不跨 Plesk worker 或重啟。請在 Nginx/邊緣服務做全站 rate/connection limits，並按記憶體及 IMAP 容量限制 worker 數目。只靠應用層限制不能抵禦分散式攻擊。

預設不信任 `X-Forwarded-For`。Plesk 如把所有用戶顯示成 loopback，這些 IP 會共享限額。確認反向代理的 forwarding headers 設定及阻擋外部直連後，才在 Plesk 配置 `TRUSTED_PROXIES=127.0.0.1/32,::1/128`（按實際代理地址調整），不要信任全部地址或任意客戶端 header。

所有 API POST 只接受同站 JSON（4 KiB），拒絕壓縮 request。Nginx 可設 request body 上限 16 KiB，並設定 body read timeout；後端讀信與驗證最多約 55 秒，proxy response timeout 可設約 60 秒。郵件本身由 IMAP 下載，最多 10 MiB、64 KiB headers、十個 DKIM 簽章。解析在有期限及記憶體限制的 worker 執行；超限會停止，並非驗證通過。

Plesk Nginx 可能直接提供 `dist`，不經 Express。請在網站 HTTPS 的「Additional nginx directives」或相應 web server 設置安全標頭，避免在別處重複發出矛盾值。以下僅為 header 範例；請先驗證 Nginx 設定，所有網站的通用 rate-limit zone 必須由管理員在適當 http context 設定，不能直接貼到此 server 欄位：

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; upgrade-insecure-requests" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "no-referrer" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Strict-Transport-Security "max-age=31536000" always;
```

若 Plesk 已管理 HSTS，使用其設定並避免重複。安全標頭必須驗證在**實際首頁**及 API 都存在；不要只依賴本機測試。保護 `.git`、設定、密鑰、備份及 logs，避免 API request body/token 被 WAF 或 access logger 記錄。

## 更新與驗證

```bash
git pull origin main
npm ci --include=dev
npm run build
npm test
npm audit --omit=dev
```

Plesk 按 Restart App，然後檢查 `https://你的網域/api/health`：

```json
{"status":"ok","apiVersion":3,"features":{"publicSubjectChecks":true}}
```

`/api/verify`、`/api/mailbox/messages`、`/api/mailbox/verify` 應回傳 404。`/config/mailbox.json`、`/.git/config`、`/config/.challenge-secret` 不可讀取。若仍回舊版，確認 Application Root 與 git pull 的目錄相同，Startup File 是 `app.js`，必要時 Disable / Enable Node.js。不需要填回舊存取碼。

- **502 / TLS / 連接失敗**：檢查 IMAP 主機、帳號、憑證、防火牆及 Plesk Logs。
- **429 / 503**：等待 `Retry-After` 再試，檢查 proxy IP 是否正確及 worker / mailbox 容量。
- **TEMPERROR / DNS failure**：修復 server 的 DNS resolver / 防火牆，不能當作簽章無效。
- **首頁 404**：確認 build 成功及 Document Root 是 `dist`。本專案使用網域根路徑。

本機開發用 `npm start`（預設 3000，可用 `PORT` 改寫）。成功 build 後 production 可 `npm prune --omit=dev`；下次編譯先重裝 dev dependencies。測試用臨時 RSA keys 與模擬 IMAP client，不使用私人郵件或實際 mailbox 密碼；包含真正 worker 的驗證及逾時測試。部署的 IMAP、TLS、DNS 及代理仍需獨立確認。

## 驗證結果

PASS 表示已簽署部分與目前 DNS key 相符；FAIL 表示核對失敗；TEMPERROR 表示暫時 DNS 錯誤。NEUTRAL / POLICY / PERMERROR 均不是通過。使用 strict 模式，拒絕 SHA-1 和小於 1024-bit RSA keys；支援 RSA / Ed25519。`l=` 可能只涵蓋部分本文，會顯示提醒。DNS key 更換可能令舊郵件失敗，不提供歷史 key、SPF、DMARC、ARC 或 DNSSEC 驗證，也不判定寄件人可信程度。

舊 Python / Flask 檔案仍保留作歷史實作，公開部署只使用此 Node.js 服務。
