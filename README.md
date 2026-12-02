# NGINX Compact SIEM Engine

這套 Bash 工具批次分析 NGINX access log。它依來源 IP 彙整風險分數、HTTP 狀態、每分鐘流量與偵測證據，提供文字報表、JSON 和可選的高風險通知。需要 Bash 與 GNU awk（gawk）。讀取 `.gz` 需要 gzip，更新規則需要 curl。

## 執行與驗證

```bash
bash siem.sh --check /var/log/nginx/ooxx.access.log
bash siem.sh --all /var/log/nginx/ooxx.access.log*
bash siem.sh --json /var/log/nginx/ooxx.access.log.1.gz
bash test/smoke.sh
```

`--check` 顯示前五筆解析結果、成功與失敗筆數，以及各規則檔實際載入的數量。測試資料 `test/sample.log` 含一筆刻意放入的錯誤日誌，可用 `test/sample2.log.gz` 驗證格式檢查成功的路徑。一般分析會統計並提示無法解析的筆數。若讀取中斷，以結束碼判定該次報表是否可用。

| 結束碼 | 意義 |
|---|---|
| 0 | 檢查通過，或分析無中、高風險 |
| 1 | 有中風險來源 |
| 2 | 有高風險來源 |
| 64 | 參數、規則更新、日誌讀取或格式檢查失敗，或沒有可分析的日誌 |
| 65 | 偵測到高風險，但通知指令執行失敗 |

`--all` 在文字報表顯示風險前十名，預設風險清單僅列 100 分。JSON 列出所有達到 15 分的來源。`--whitelist` 接受逗號分隔的 IP 或每行一個 IP 的檔案。白名單來源仍計入流量，但排除於風險清單及高風險通知。

### NGINX 日誌與來源 IP

使用以下欄位順序，並採用 NGINX 預設的欄位跳脫方式。先以實際匯出的日誌執行 `--check`。

```text
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
host="..." referer="..." ua="..." xff="..." cfip="..." req_time=...
upstream_addr="..." upstream_status="..." upstream_time="..."
```

預設依 `$remote_addr` 計分。若 NGINX 位於反向代理或 CDN 後方，部署時可由 NGINX Real IP 模組設定受信任的代理來源，讓 `$remote_addr` 記錄經驗證的客戶端 IP。既有部署若已驗證 `cfip` 只由授權代理填入，可使用 `--trust-cfip` 沿用該欄位。欄位缺失或格式無效時回退至 `$remote_addr`。XFF 的不同值數量保留於鑑識統計。 [NGINX Real IP 模組](https://nginx.org/en/docs/http/ngx_http_realip_module.html)

完整 URL 仍供偵測使用，格式預覽、鑑識證據與端點排行僅輸出經處理的路徑。原始 NGINX 日誌與報表應由部署端限制存取。每分鐘請求量和起訖時間會依日誌時區換算，可依任意順序提供輪替檔。

### 高風險通知

`--on-alert CMD` 在分數達到 70 時執行已配置的指令。可讀取 `SIEM_ALERT_LEVEL`、`SIEM_TOP_IP`、`SIEM_TOP_SCORE` 與 `SIEM_HIGH_COUNT`。接收端測試可先以 `printf` 驗證參數，再替換成正式通知指令。

```bash
bash siem.sh --on-alert 'printf "level=%s top=%s score=%s count=%s\n" "$SIEM_ALERT_LEVEL" "$SIEM_TOP_IP" "$SIEM_TOP_SCORE" "$SIEM_HIGH_COUNT"' /var/log/nginx/ooxx.access.log
```

若使用 curl 傳送 webhook，可使用 `--fail --show-error --max-time` 讓排程辨識傳送失敗。事件工作流程應能辨識高風險、通知失敗與日誌讀取失敗各自的結束碼。

## 偵測規則與更新

| 項目 | 分數 |
|---|---|
| SQL 注入、XSS、指令注入、Log4Shell | 35、30、35、45 |
| 目錄走訪或敏感檔案 | 40 |
| Webshell 特徵、已知 CVE 路徑、雲端中繼資料請求 | 35、20、30 |
| 主動掃描、高頻錯誤路徑探測 | 各 20 |
| 自動化工具特徵、空白 User-Agent | 15、10 |
| 跨網域、高比例 4xx、同端點大量 POST | 25、20、20 |
| 高速爬取 | 15 |
| 特徵請求回應 2xx、自動化工具特徵且曾收到 403 | 加 30、加 25 |

評分最高 100。70 分起列高風險，40–69 分屬中風險，15–39 分屬低風險。MITRE ATT&CK 標籤是調查線索。特徵請求回應 2xx 時，可用應用程式或上游日誌查證實際結果。

```bash
bash siem.sh --update-rules
bash siem.sh --check /var/log/nginx/ooxx.access.log
```

更新程式會先下載並驗證四個官方清單，再逐檔置換。下載或格式驗證失敗時會回傳 64 並保留現有規則。部署與分析排程應錯開，讓單次分析讀取同一版規則。用同一份日誌比對更新前後的 `--json` 輸出，並核對 `summary.rule_pack` 的載入數量。

2026 年 12 月 2 日從 CrowdSec 官方來源下載，並比對儲存庫中四個檔案，內容一致。此次載入 SQLi 18 條、BadUA 587 條、走訪 33 條、敏感檔 109 條，共 747 條；另有 30 條專案維護的 CVE 路徑。CVE 路徑表為精選清單，由專案依實際部署的產品及版本維護。 [CrowdSec 規則來源與授權](https://github.com/crowdsecurity/sec-lists)

## 適用規範與部署查核

查核日期為 2026 年 12 月 2 日。以下技術指引可用於部署驗收，臺灣法規義務則依組織類型、資安責任等級、資通系統防護需求等級及主管機關要求確認。

- **臺灣資通安全管理法及子法。** 納管範圍包括公務機關與特定非公務機關。應確認責任等級應辦事項、附表十的系統防護基準，以及適用的通報時限、窗口與證據保全流程。NGINX 日誌分析可作為網站監控及調查證據。法定通報、保存期限與其他日誌來源由組織的治理及部署流程落實。 [資通安全管理法](https://law.moda.gov.tw/LawContent.aspx?id=FL088622) · [資通安全責任等級分級辦法](https://law.moda.gov.tw/LawContent.aspx?id=FL089966) · [資通安全事件通報應變及演練辦法](https://law.moda.gov.tw/LawContent.aspx?id=FL089967)
- **OWASP Top 10:2025 A09。** 上線驗收應確認日誌可解析、告警可送出、送出失敗可查，並防止報表洩漏查詢參數。應用程式端仍需記錄登入、存取控制與其他安全事件，以供集中監控。 [OWASP A09](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) · [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- **NIST SP 800-61 Rev. 3 與 ASD ACSC SIEM 指引。** 將高風險通知接入事件應變流程，確認負責人、原始日誌集中保存與時鐘同步，並定期測試資料來源中斷、偵測及通知。此工具的資料來源為 NGINX access log，跨來源關聯、保留與存取控制交由部署環境提供。 [NIST 事件應變指引](https://csrc.nist.gov/pubs/sp/800/61/r3/final) · [ASD ACSC SIEM 實務指引](https://www.cyber.gov.au/publication/implementing-siem-and-soar-platforms-practitioner-guidance)
- **MITRE ATT&CK v20.1。** 報表沿用有對應依據的技術編號。一般 4xx、POST 數量與 User-Agent 特徵保留為分析訊號。 [MITRE ATT&CK 版本紀錄](https://attack.mitre.org/resources/versions/) · [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
