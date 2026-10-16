# DKIM Checker · React + Node.js

網頁版郵件 DKIM 驗證工具，適合 Plesk Node.js / Passenger。React 前端與 Express API 使用同一網域，由 `app.js` 啟動，**不需要 Python、資料庫或 API key**。

上傳完整 `.eml` 原始郵件，系統讀取 DKIM domain / selector，以系統 DNS resolver 查詢 TXT public key，再用 `mailauth` 驗證簽章及已簽署內容。支援多個簽章、RSA 與 Ed25519；每次上傳最多 10 MiB、10 個簽章。上傳只在記憶體處理，不寫入磁碟。

## Plesk mailbox（IMAP）設定

可直接讀取一個 Plesk mailbox 的最近郵件，再逐封取得原始 MIME 做完整 DKIM 驗證。預設關閉，不需要提供任何密碼給開發者。

1. 在 Application Root 複製範本（如已有設定檔，保留原檔）：

   ```bash
   cp -n config/mailbox.example.json config/mailbox.json
   chmod 600 config/mailbox.json
   ```

2. 用 Plesk File Manager 或文字編輯器填入 `config/mailbox.json`：

   ```json
   {
     "enabled": true,
     "accessToken": "請換成至少32字元的隨機工具存取碼",
     "imap": {
       "host": "mail.your-domain.com",
       "port": 993,
       "user": "checker@your-domain.com",
       "password": "你的郵箱密碼",
       "mailbox": "INBOX"
     },
     "listLimit": 20
   }
   ```

   - `host`：Plesk 郵箱的 IMAP 主機，必須符合郵件服務 TLS 憑證。使用 Plesk「設定郵件用戶端」提供的主機名稱；不要隨便改成 localhost 或 IP。
   - `port`：TLS IMAP 預設 993。程式固定使用加密連線及驗證 TLS 憑證，沒有關閉憑證檢查的選項。
   - `user` / `password`：完整郵件地址及 mailbox 密碼，不是 Plesk 管理員登入。
   - `mailbox`：預設 `INBOX`，也可填該帳號有權讀取的資料夾。
   - `accessToken`：另外產生的工具存取碼，不是郵箱密碼。可在自己的 server 用 `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"` 產生；填入 JSON 並只分享給有權讀取此 mailbox 的人。不要使用上面的示例文字。
   - `listLimit`：列出最近 1–50 封郵件，預設 20。

3. 依 Node.js 部署流程安裝及 build，然後在 Plesk 按 **Restart App**。
4. 使用 HTTPS 開啟網站，在「連接 Plesk 郵箱」輸入 `accessToken`，按「載入最近郵件」，再選一封按「驗證」。郵箱密碼只由後端讀取，不會傳到瀏覽器。

所有 mailbox API 都需要存取碼；不要把它放在 URL 或前端程式。瀏覽器只在目前頁面的記憶體保留存取碼，不寫入 localStorage；可按「清除連接資料」清除存取碼、清單及結果。此功能是一個共用 mailbox 的存取控制，不是多使用者帳號系統。主機管理員仍應控制網站存取及流量。

連線以 **read-only / EXAMINE** 模式開啟資料夾，不標示已讀、不刪信、不修改旗標。下載採用 UID 及 UIDVALIDITY，避免 mailbox 重建後誤讀另一封郵件；超過 10 MiB 或下載不完整會停止驗證。每次操作建立並關閉 IMAP 連線，不維持背景同步。只列郵件主旨、寄件者、日期及大小，不在網頁呈現郵件 HTML 或附件。

`config/mailbox.json` 已被 `.gitignore` 排除，請勿強制加入 Git。它必須位於公開的 `dist` 目錄之外，並只允許 Plesk Node.js 執行帳號讀取。若你不想把設定放在專案內，可在 Plesk 自訂環境變數設定 `MAILBOX_CONFIG` 為私有 JSON 檔案的絕對路徑。JSON 密碼內的雙引號及反斜線需按 JSON 規則跳脫。

網絡需允許網站 Node.js 連到 IMAP 主機 TCP 993，且郵件服務須提供有效 TLS 憑證。連接失敗時檢查 Plesk Mail、帳號、憑證及防火牆，不要停用 TLS 驗證。沒有你的實際 mailbox 設定前，測試只使用模擬 IMAP client 及真實簽署測試郵件，尚未驗證你的 Plesk 連線。

## 用隨機 Subject 自動檢查

不需要修改現有 `mailbox.json`。完成 IMAP 設定後：

1. 在網頁「連接 Plesk 郵箱」輸入工具存取碼。
2. 按 **產生 subject 並等待郵件**。系統先連接 mailbox 記錄 UIDNEXT / UIDVALIDITY，再產生 `DKIM-CHECK-` 加上 32 位隨機十六進位字元的 subject，顯示收件地址。
3. 用你想測試的寄件帳號，寄送一封新郵件到該地址，subject 完整貼上系統產生的值，不要加 `Re:`、前後空白或其他文字。
4. 保持本頁開啟。頁面每 10 秒向後端查詢一次；找到開始後收到且 subject **完全相符（包括大小寫）** 的第一封郵件後，下載原始 MIME 並自動顯示 DKIM 結果。
5. 最多等待 15 分鐘，可隨時按 **停止等待**。逾時、重新整理頁面或停止後，可產生新的 subject 再測試。

IMAP 主旨搜尋只作候選篩選，後端會核對解碼後的完整主旨及 UID 範圍。因此包含隨機字串但多了其他文字的信件不會被驗證，舊 UID 不會被選中。搜尋涵蓋設定資料夾內的新郵件，不受最近郵件清單的 `listLimit` 限制；相似候選超過 100 封會停止並要求重新產生 subject。若你把郵件放到另一資料夾，需相應修改 `imap.mailbox`。

每個 challenge 有 HMAC 簽署及期限，綁定目前 mailbox 設定，不需資料庫或背景程序；適用 Plesk 多個 Node.js worker。頁面關閉或按停止後不會繼續背景輪詢。更改 mailbox 或 accessToken 會令既有 challenge 失效。找到郵件只代表 subject 配對成功，**不代表 DKIM 通過**；應查看實際驗證結果，也不能單憑 subject 確認寄件人身份。

## Outlook .msg 支援

亦接受 Outlook `.msg` 檔案，會讀取其中的 transport headers，提取 DKIM domain / selector，並查詢 DNS TXT record。不會重建 MIME 後冒充原始郵件進行驗證。

**MSG 結果只屬 header / DNS 檢查，所有簽章均標示「未驗證簽章」**。MSG 通常沒有保留可確認的完整原始 MIME 位元組，因此無法可靠核對 DKIM body hash 或簽章。找到 DNS key 不代表 key 與簽章相符。需要完整 DKIM 驗證時，請提供原始 `.eml`；把 MSG 轉成 EML 亦未必能還原原始郵件。

沒有 transport headers、沒有 DKIM header、DNS 查詢失敗及損壞檔案均會顯示原因。郵件內容與附件不會被輸出或儲存。測試使用程式產生的 Outlook compound-file 容器，不包含真實私人郵件。

## Plesk 部署

前提：Plesk 管理員已安裝及啟用 **Node.js extension / Node.js Toolkit**，並提供 Node.js 24 LTS（或 Node.js 22.12 以上）。沒有 Node.js 選項時，需要主機供應商或管理員啟用。

1. 將本 repository 放入網站 subscription 內的目錄，例如 `httpdocs/DKIM_tools`。Plesk 的 Application Root 應指向有 `package.json` 和 `app.js` 的目錄。
2. 在此目錄執行以下指令。SSH 若沒有 `node` / `npm`，先使用 Plesk 該站選定版本的 Node.js 路徑；不要用不相容的系統 Node.js。

   ```bash
   git pull origin main
   npm ci --include=dev
   npm run build
   npm test
   ```

   亦可在 Plesk Node.js 頁面使用 NPM install / Run script 功能。編譯需要 devDependencies 中的 Vite，因此 production 模式下安裝時亦須保留 dev dependencies。

3. 設定網站的 Node.js：

   | Plesk 欄位 | 設定 |
   | --- | --- |
   | Node.js version | 24 LTS，或 22.12 以上 |
   | Application mode | Production |
   | Application Root | `httpdocs/DKIM_tools`（按你的實際路徑） |
   | Document Root | `httpdocs/DKIM_tools/dist` |
   | Application Startup File | `app.js` |

   Application Root / Document Root 的選擇器可能相對 subscription 根目錄顯示路徑；最終 Document Root 必須對應 Application Root 下的 `dist`。先 build 才會出現此目錄。不要把整個專案設為公開的靜態目錄。

4. 按 **Enable Node.js**，再按 **Restart App**。Plesk / Passenger 負責程序及路由，不需要在 SSH 額外 `npm start`、PM2 或開放 3000 port。
5. 啟用網站 SSL 憑證及 HTTPS。用瀏覽器開啟你的網域，即可看到上傳介面。`/api/health` 應回傳 `{"status":"ok"}`；此端點只驗證服務運作，不代表 DNS 正常。

### 更新

```bash
cd /你的/ApplicationRoot
 git pull origin main
npm ci --include=dev
npm run build
npm test
```

然後在 Plesk 按 **Restart App**。

### 故障排查

- **502 / Application failed to start**：查看 Plesk 網站 Logs；檢查 Node.js 版本、Application Root、`app.js` 和 `node_modules` 是否正確。
- **首頁 404 / 空白**：確認 `npm run build` 成功及 Document Root 指向產生的 `dist`。本部署方式預設使用網域或子網域根路徑，不支援直接放在 URL 子路徑。
- **413 / 上傳被攔截**：檢查 Plesk 的 Nginx / Apache request body、WAF 及上傳限制，允許至少 12 MiB request body；程式的單檔限制仍為 10 MiB。
- **TEMPERROR / DNS failure**：伺服器須能透過系統設定的 DNS resolver 查詢外部 TXT（一般需要 UDP/TCP 53）。可在 Application Root 執行 `node -e "require('node:dns').promises.resolveTxt('20230601._domainkey.gmail.com').then(console.log).catch(console.error)"`。DNS 失敗不能視為簽章無效；應先修復主機 DNS / 防火牆設定。

公開部署建議於 Plesk 或反向代理設定流量限制；每份上傳有大小及簽章數限制，但程式未包含帳號認證及全站 rate limiting。

## 本機開發及測試

```bash
npm ci --include=dev
npm run build
npm test
npm start
```

預設 port 3000，可用 `PORT` 改寫。React 修改後重新 `npm run build`；Node.js 修改後重啟。Node.js 內建 test runner 會用臨時 RSA key 產生真實簽章，驗證正常郵件、內容竄改、錯誤 key、DNS timeout、多重簽章及 HTTP 上傳。測試 DNS 使用注入的 resolver，不依賴外部 DNS。

## 結果及限制

- **PASS**：目前 DNS key 驗證簽章成功。
- **FAIL**：簽章或本文核對失敗。
- **TEMPERROR**：暫時 DNS 錯誤，無法判定。
- **NEUTRAL / POLICY / PERMERROR**：格式、key、演算法或政策問題，均不是驗證通過；以顯示的原因為準。

採用 mailauth strict 模式，拒絕 SHA-1 及小於 1024-bit 的 RSA key。`l=` 可能只簽署部分本文，介面會顯示提醒。使用目前 DNS，不查歷史 key；寄件後更換 key 可能令舊郵件驗證失敗。不提供 SPF、DMARC、ARC 或 DNSSEC 驗證，也不判斷寄件人可信程度。請上傳未經轉寄或編輯的完整原始郵件。

舊 Python / Flask 版本保留於 `app.py`、`templates/`、`requirements.txt` 及 `tests/test_app.py`，毋須安裝或啟動，Plesk 請使用上述 Node.js 流程。
