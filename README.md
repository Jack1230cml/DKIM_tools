# DKIM Checker

上傳完整原始 `.eml` 郵件，使用目前 DNS TXT public key 驗證每個 DKIM 簽章。以 Flask、dkimpy 及 dnspython 實作，無資料庫或 API key 需求。

## 開發

需要 Python 3.12，以及可透過 HTTPS 存取 `dns.google` 的網絡。

```bash
cd /workspace/DKIM_tools
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m flask --app app run --host 0.0.0.0 --port 5000
```

啟動後用瀏覽器開啟服務所在主機的 5000 port。Flask 開發伺服器只供開發，公開部署需另設 production WSGI、HTTPS、存取控制及流量限制。

## 使用及結果

從郵件程式匯出原始郵件，保留 headers、編碼、換行及本文；不要用轉寄後重新儲存的內容。選取檔案後按「驗證 DKIM」。每個簽章顯示 domain、selector、algorithm、實際 DNS 查詢名稱、TXT record 及結果：

- PASS：目前 DNS key 驗證簽章成功。
- FAIL：簽章／本文驗證失敗、key 不符或沒有 DNS 記錄。
- ERROR：DNS 逾時、無法查詢或格式問題，不能視為有效簽章。

最多接受 10 MiB 的上傳請求及驗證首 10 個簽章。DNS 查詢每次最多 5 秒，每份郵件的 DNS 查詢共用 20 秒期限。不儲存郵件、不記錄郵件內容；驗證在伺服器記憶體中進行。DNS 查詢透過 Google DNS-over-HTTPS（`dns.google`），會向 Google 傳送 selector 和 domain，不會傳送郵件內容。

使用目前 DNS 而非歷史 key。DKIM 只保護簽署涵蓋的內容；`l=` 可能只涵蓋部分本文，介面會提示。本工具不驗證 SPF、DMARC、ARC 或寄件人可信程度，也不提供 DNSSEC 保證。暫不包含 Ed25519 額外依賴，主要支援 RSA DKIM。

測試會在記憶體產生 RSA key 及已簽署郵件，測試正常簽章、內容竄改、不符 key、多重簽章、DNS 失敗與上傳 API，不依賴外部 DNS。
