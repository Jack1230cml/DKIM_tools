# DKIM Checker · React + Node.js

網頁版郵件 DKIM 驗證工具，適合 Plesk Node.js / Passenger。React 前端與 Express API 使用同一網域，由 `app.js` 啟動，**不需要 Python、資料庫或 API key**。

網頁使用隨機 subject 寄信驗證流程：產生 subject、寄送測試郵件，系統從 IMAP 讀取對應原始 MIME，以系統 DNS resolver 查詢 TXT public key，再用 `mailauth` 驗證簽章及已簽署內容。支援多個簽章、RSA 與 Ed25519；每封郵件最多 10 MiB、10 個簽章。郵件只在記憶體處理，不寫入磁碟。網頁不提供手動檔案上傳；後端原有上傳 API 保留供既有整合使用。

## Plesk mailbox（IMAP）設定

訪客直接按「產生 subject 並等待郵件」，不需要登入或輸入 mailbox 存取碼。IMAP 帳號密碼只在後端設定，公開頁面不提供郵箱清單或任意 UID 讀信功能。

1. 在 Application Root 複製範本（如已有設定檔，保留原檔）：

   ```bash
   cp -n config/mailbox.example.json config/mailbox.json
   chmod 600 config/mailbox.json
   ```

2. 用 Plesk File Manager 或文字編輯器填入 `config/mailbox.json`：

   ```json
   {
     "enabled": true,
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

   `host` 使用 Plesk「設定郵件用戶端」提供、符合郵件 TLS 憑證的主機名稱。程式固定使用 TLS（預設 993）及驗證憑證；不要改成不符合憑證的 localhost 或 IP。`user` 是完整郵件地址，亦會顯示為測試收件地址；`password` 是該郵箱密碼，不是 Plesk 管理員密碼。`mailbox` 預設 `INBOX`，可改成該帳號有權讀取的資料夾。

3. 依 Node.js 部署流程安裝及 build，build 成功後會自動更新 Application Root 的 `tmp/restart.txt`，通知 Plesk / Passenger 重啟後端；亦可在 Plesk 按 **Restart App**。
4. 使用 HTTPS 開啟網站，直接按 **產生 subject 並等待郵件**。

設定檔和內部密鑰必須位於公開的 `dist` 目錄之外。`config/mailbox.json` 和 `config/.challenge-secret*` 已被 `.gitignore` 排除，請勿強制加入 Git。若設定放在專案以外，可在 Plesk 自訂環境變數設定 `MAILBOX_CONFIG` 為私有 JSON 檔案的絕對路徑。JSON 密碼中的雙引號及反斜線需按 JSON 規則跳脫。

後端會在設定檔所在目錄自動建立 `.challenge-secret`（權限 600），供 Plesk 各個 worker 使用同一個內部簽署密鑰。Node.js 執行帳號需要該目錄的寫入權限。若目錄必須唯讀，可在私有設定檔加入至少 32 字元的隨機 `challengeSecret`；不需要輸入到網頁。舊設定內已有的有效 `accessToken` 仍可作內部密鑰，無需修改，也不會傳到前端。更換密鑰會令尚未完成的測試失效。

連線以 **read-only / EXAMINE** 模式開啟資料夾，不標示已讀、不刪信、不修改旗標。下載採用 UID 及 UIDVALIDITY，避免 mailbox 重建後誤讀另一封郵件；超過 10 MiB 或下載不完整會停止驗證。每次操作建立並關閉 IMAP 連線，不維持背景同步。公開 API 只回傳匹配測試的 DKIM 結果，不回傳郵件本文或附件。

伺服器需能連到 IMAP 主機 TCP 993，郵件服務須提供有效 TLS 憑證。連接失敗時檢查 Plesk Mail、帳號、憑證及防火牆，不要停用 TLS 驗證。測試使用模擬 IMAP client 及真實簽署郵件，尚未驗證你的實際 Plesk 連線。

## 用隨機 Subject 自動檢查

1. 在網頁按 **產生 subject 並等待郵件**，無需輸入存取碼。
2. 系統先連接 mailbox 記錄 UIDNEXT / UIDVALIDITY，然後顯示收件地址及 `DKIM-CHECK-` 加上 32 位隨機十六進位字元的 subject。
3. 用你想測試的寄件帳號寄送新郵件，subject 完整貼上系統產生的值，不要加 `Re:`、前後空白或其他文字。
4. 保持本頁開啟。頁面每 10 秒查詢一次；找到開始後收到且 subject **完全相符（包括大小寫）** 的第一封郵件後，自動驗證並顯示 DKIM 結果。
5. 最多等待 15 分鐘，可隨時按 **停止等待**。逾時或重新整理頁面後，可產生新的 subject 再測試。

IMAP 主旨搜尋只作候選篩選，後端會再核對解碼後的完整主旨及 UID 範圍；多了其他文字或開始前的郵件不會被選中。搜尋不受 `listLimit` 限制；相似候選超過 100 封時會停止，要求重新產生 subject。只搜尋 `imap.mailbox` 指定資料夾。

每次測試有後端 HMAC 簽署及期限，訪客不能任意改寫 subject 或 UID 範圍。只允許檢查該次隨機主旨匹配的新郵件。識別資料保留於目前頁面的記憶體，不寫入 localStorage，不需資料庫或背景程序；頁面關閉或按停止後不會繼續輪詢。識別資料可用於讀取該次測試結果，不應分享。

找到郵件只代表 subject 配對成功，**不代表 DKIM 通過**；請查看實際驗證結果，也不能單憑 subject 確認寄件人身份。

舊管理 API `/api/mailbox/messages` 及 `/api/mailbox/verify` 仍需後端 `accessToken` 授權；沒有配置時無法使用。公開網頁不使用這些 API，亦不再提供管理存取碼輸入。

## 既有檔案上傳 API（不在網頁顯示）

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

build 成功後會自動更新 Application Root 的 `tmp/restart.txt`，通知 Plesk / Passenger 重啟後端；亦可在 Plesk 按 **Restart App**。

### 確認後端是否已更新

新網頁但仍顯示「Mailbox 存取碼不正確」，通常代表 Passenger 仍運行舊後端，或 Node.js 的 Application Root 指向另一個 checkout。`npm run build` 只靠靜態編譯不能替換已載入的 Node.js 程式；本版本另外透過 `postbuild` 更新 `tmp/restart.txt` 通知 Passenger 重啟。若 Passenger 自訂了 restart 目錄，請使用 Plesk 的 Restart App。

在瀏覽器開啟 `https://你的網域/api/health`，新後端應回傳 `apiVersion: 2` 及 `features.publicSubjectChecks: true`。若只有 `status: ok`，後端仍是舊版；在 Plesk 按 Restart App，確認 Application Root 與執行 git pull / npm run build 的目錄一致，Startup File 是 `app.js`。若仍沒有更新，可 Disable Node.js 後再 Enable Node.js。不要用提供舊存取碼的方式繞過部署問題。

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
