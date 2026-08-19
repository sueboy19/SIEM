# NGINX Compact SIEM Engine（siem.sh）

單檔 bash + gawk 的 nginx access log 威脅分析引擎。免 daemon、免資料庫、免安裝依賴（只需 GNU awk），可直接在伺服器上對日誌做 SIEM 等級的評分、統計與鑑識。

## 功能

- **風險評分**：對每個來源 IP（以 `cfip` 為準）計算 0–100 分威脅分數，19 條規則對應 MITRE ATT&CK 手法
- **規則包**：內建 16 條規則 + `rules/` 外部規則包 761 條模式（移植自 CrowdSec hub-data，MIT 授權）
- **時間軸分析**：first/last seen、尖峰每分鐘請求（rpm）、BURST 標記
- **鑑識面板**：高風險 IP 的 UA、惡意 URL 證據樣本、狀態碼分布、XFF 輪替次數、邊緣封鎖計數
- **被攻擊端點統計**：只計惡意特徵命中或 403/444 封鎖的請求
- **機器讀取**：`--json` 結構化輸出（不依賴 jq）
- **自動化整合**：exit code（2=高風險/1=中/0=正常）、`--on-alert` 高風險時執行外部指令（webhook 等）

## 偵測規則（節錄）

| 類別 | 手法 | 分數 |
|---|---|---|
| SQLi / XSS / 指令注入 / Log4Shell | T1190, T1059.007, T1059.004 | 35/30/35/45 |
| 目錄走訪與敏感檔案（endsWith） | T1083 | 40 |
| Webshell/RCE、CVE 路徑、SSRF | T1505.003, T1190, T1552.005 | 35/20/30 |
| 主動掃描（Recon）、高頻 404 探測（Probe404） | T1595 | 20 |
| 自動化工具（BadUA 587 條）、空 UA | T1588 | 15/10 |
| XFF 標頭偽造 / XFF 輪替規避 | T1036 | 25/25 |
| 跨網域掃描、錯誤碼噴發、POST 灌爆 | T1595.002, T1110 | 25/20/20 |
| 高速爬取（Crawl） | T1595 | 15 |
| 疑似得手（惡意特徵 URL 回應 2xx） | — | +30 |

評分上限 100；≥70 高風險、40–69 中風險、15–39 低風險。所有門檻與權重在 `siem.sh` 開頭「設定區」可調。

## 快速開始

```bash
./siem.sh /var/log/nginx/ooxx.access.log          # 戰情儀表板（預設僅列 100 分威脅）
./siem.sh --all /var/log/nginx/ooxx.access.log*   # 風險 Top 10（含 .gz 旋轉檔）
./siem.sh --check /var/log/nginx/ooxx.access.log  # 部署前先驗證 log_format 相容
./siem.sh --json ...                              # JSON 輸出
```

### 選項

```
-a, --all            顯示風險 Top 10（預設僅列 100 分核心威脅）
    --json           JSON 格式輸出
    --whitelist ...  白名單（IP 逗號串或檔案，每行一 IP，# 註解）
    --on-alert CMD   高風險時執行 CMD，環境變數：
                     SIEM_ALERT_LEVEL / SIEM_TOP_IP / SIEM_TOP_SCORE / SIEM_HIGH_COUNT
    --check          顯示前 5 筆欄位解析結果（驗證 log_format）
    --update-rules   從 CrowdSec hub-data 更新 rules/（SQLi/BadUA/走訪/敏感檔）
-h, --help           說明
```

### Exit code

`0` 正常　`1` 中風險　`2` 高風險　`64` 用法／環境錯誤

## 部署

```bash
# 首次：腳本與 rules/ 放同一目錄
scp siem.sh rules/ user@server:/root/
# 伺服器上先驗證格式
./siem.sh --check /var/log/nginx/ooxx.access.log
```

規則更新建議在本地跑 `./siem.sh --update-rules` 再 `rsync rules/` 上去（正式機不需對外連線）。
驗證規則包已載入：Panel 1 應顯示「規則包：CrowdSec hub 移植 761 條…」。

### cron 範例（每日 08:00 分析昨日日誌，高風險通知）

```cron
0 8 * * * /root/siem.sh --whitelist /root/wl.conf \
  --on-alert 'curl -s -X POST -d "text=[SIEM] 高風險 $SIEM_HIGH_COUNT 個，最高 $SIEM_TOP_IP ($SIEM_TOP_SCORE 分)" https://你的webhook' \
  /var/log/nginx/ooxx.access.log.1 > /root/siem.log 2>&1
```

## 對應 log_format

```
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
host="..." referer="..." ua="..." xff="..." cfip="..." req_time=...
upstream_addr="..." upstream_status="..." upstream_time="..."
```

欄位缺漏時自動降級（host/ua/xff/cfip 缺 → 用預設值；無時間欄位 → 時間軸功能降級）。

## 測試

```bash
cd test && ./gen_fixture.sh   # 產生 sample.log / sample2.log.gz 合成測試資料
./siem.sh --all sample.log
```

## 授權與來源

- `siem.sh` 本體：依你的專案授權
- `rules/` 四個模式檔：來自 [CrowdSec hub-data](https://hub-data.crowdsec.net/)（MIT 授權，`--update-rules` 可更新）
- `rules/cve_paths.txt`：隨附精選（參考 CrowdSec http-cve 系列場景與常見掃描特徵）
