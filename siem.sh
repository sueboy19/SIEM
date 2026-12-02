#!/usr/bin/env bash
# =============================================================================
#  siem.sh — NGINX Compact SIEM Engine v5.2
#
#  用途：解析 nginx access log（支援 .gz 旋轉檔），對來源 IP 進行威脅評分、
#        MITRE ATT&CK 手法統計、時間軸分析與鑑識證據輸出。
#  依賴：GNU awk (gawk)、gzip；curl 僅 --update-rules 時需要
#  Exit code：0=正常  1=中風險  2=高風險  64=輸入/環境錯誤  65=警示送出失敗
#
#  規則包：rules/ 下的外部模式檔移植自 CrowdSec hub-data（MIT 授權），
#          含檔時自動載入加強偵測；缺檔時退回內建規則，不影響執行。
#
#  對應 log_format（host/ua/xff/cfip 缺漏時自動降級）：
#    $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
#    host="..." referer="..." ua="..." xff="..." cfip="..." req_time=...
#    upstream_addr="..." upstream_status="..." upstream_time="..."
# =============================================================================
set -o pipefail

VERSION="5.2"
DEFAULT_LOG="/var/log/nginx/ooxx.access.log"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; PURPLE='\033[0;35m'; NC='\033[0m'

usage() {
    cat <<'EOF'
siem.sh — NGINX Compact SIEM Engine（NGINX 精簡 SIEM 引擎）

用法：siem.sh [選項] [日誌檔 ...]

選項：
  -a, --all               顯示風險實體 Top 10（預設僅列出 100 分核心威脅）
      --json              以 JSON 格式輸出（供機器讀取，不依賴 jq）
      --trust-cfip        使用已由代理驗證的 cfip 作為來源，預設使用 remote_addr
      --whitelist <來源>  白名單：IP 逗號串（1.2.3.4,5.6.7.8）或檔案路徑
                          （每行一個 IP，支援 # 註解）；白名單 IP 仍計量
                          但不列入風險清單與警示
      --on-alert <指令>   偵測到高風險（>=70 分）時執行指令，失敗回傳 65。
                          可用環境變數：
                          SIEM_ALERT_LEVEL / SIEM_TOP_IP / SIEM_TOP_SCORE /
                          SIEM_HIGH_COUNT（例：curl -X POST 你的webhook ...）
      --check             顯示前 5 筆解析結果與規則載入數量；空檔或解析失敗回傳 64
      --update-rules      從 CrowdSec hub-data 更新 rules/ 下的外部規則檔
                          （SQLi / BadUA / 走訪 / 敏感檔四類；
                           cve_paths.txt 為隨附精選檔，不自動更新）
  -h, --help              顯示本說明

日誌檔：可傳多個，支援純文字與 .gz；
        未指定時預設讀取 /var/log/nginx/ooxx.access.log

Exit code：0=無中高風險 1=中風險 2=高風險 64=輸入/環境錯誤 65=警示送出失敗
EOF
    exit "${1:-64}"
}

# ---- 參數解析 ----
SHOW_ALL=0; JSON=0; CHECK=0; WHITELIST=""; ON_ALERT=""; UPDATE_RULES=0; TRUST_CFIP=0
FILES=()
while [ $# -gt 0 ]; do
    case "$1" in
        -a|--all)        SHOW_ALL=1 ;;
        --json)          JSON=1 ;;
        --trust-cfip)    TRUST_CFIP=1 ;;
        --check)         CHECK=1 ;;
        --update-rules)  UPDATE_RULES=1 ;;
        --whitelist)     [ $# -ge 2 ] || usage; WHITELIST="$2"; shift ;;
        --on-alert)   [ $# -ge 2 ] || usage; ON_ALERT="$2"; shift ;;
        -h|--help)    usage 0 ;;
        --)           shift; while [ $# -gt 0 ]; do FILES+=("$1"); shift; done; break ;;
        -*)           echo -e "${RED}未知選項：$1${NC}" >&2; usage ;;
        *)            FILES+=("$1") ;;
    esac
    shift
done

# ---- 環境檢查：必須是 GNU awk ----
AWK_BIN=gawk
if ! command -v "$AWK_BIN" >/dev/null 2>&1; then
    AWK_BIN=awk
fi
if [[ $("$AWK_BIN" --version 2>/dev/null) != "GNU Awk"* ]]; then
    echo "錯誤：需要 GNU awk (gawk)。" >&2
    exit 64
fi

# ---- 白名單正規化：檔案 → 逗號串 ----
WL=""
if [ -n "$WHITELIST" ]; then
    if [ -f "$WHITELIST" ]; then
        WL=$(awk 'NF && $1 !~ /^#/ { v=$1; gsub(/[ \t\r]/,"",v); if (v!="") printf "%s%s", sep, v; sep="," }' "$WHITELIST")
        [ -n "$WL" ] || { echo -e "${RED}錯誤：白名單檔 $WHITELIST 內沒有有效 IP。${NC}" >&2; exit 64; }
    else
        WL="$WHITELIST"
    fi
fi

# ---- 規則包目錄與 --update-rules ----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_DIR="$SCRIPT_DIR/rules"

if [ "$UPDATE_RULES" = "1" ]; then
    command -v curl >/dev/null 2>&1 || { echo "錯誤：--update-rules 需要 curl。" >&2; exit 64; }
    mkdir -p "$RULES_DIR" || exit 64
    STAGE=$(mktemp -d "$RULES_DIR/.update.XXXXXX") || exit 64
    trap 'rm -f -- "$STAGE"/*; rmdir -- "$STAGE"' EXIT
    names=(sqli_patterns.txt bad_ua.regex traversal_patterns.txt sensitive_files.txt)
    remotes=(sqli_probe_patterns.txt bad_user_agents.regex.txt path_traversal.txt sensitive_data.txt)
    counts=()
    for i in "${!names[@]}"; do
        name="${names[i]}"
        remote="https://hub-data.crowdsec.net/web/${remotes[i]}"
        if ! curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 45 \
                --max-filesize 1048576 -o "$STAGE/$name" "$remote"; then
            echo "錯誤：無法下載 $remote，停止更新。" >&2
            exit 64
        fi
        if ! count=$(LC_ALL=C "$AWK_BIN" -v ua_list="$name" '
            { sub(/\r$/, "") }
            /^[[:space:]]*(#|$)/ { next }
            /[^[:print:]\t]/ || tolower($0) ~ /^[[:space:]]*<(html|!doctype|\?xml|head|body)([^a-z]|$)/ { bad = 1 }
            ua_list == "bad_ua.regex" {
                rule = $0
                gsub(/\\[b .]/, "x", rule)
                if (rule !~ /^[[:alnum:] ._!:/-]+$/) bad = 1
            }
            { count++ }
            END { if (bad || !count) exit 1; print count }
        ' "$STAGE/$name"); then
            echo "錯誤：$name 並非受支援的規則清單，停止更新。" >&2
            exit 64
        fi
        counts+=("$count")
    done

    LOCK="$RULES_DIR/.update-lock"
    if ! mkdir -- "$LOCK"; then
        echo "錯誤：無法取得規則更新鎖 $LOCK。" >&2
        exit 64
    fi
    trap 'rm -f -- "$STAGE"/*; rmdir -- "$STAGE" "$LOCK"' EXIT
    for name in "${names[@]}"; do
        if [[ -e "$RULES_DIR/$name" ]]; then
            [[ -f "$RULES_DIR/$name" ]] && cp -- "$RULES_DIR/$name" "$STAGE/$name.previous" || exit 64
        fi
    done
    published=()
    for name in "${names[@]}"; do
        if ! mv -f -- "$STAGE/$name" "$RULES_DIR/$name"; then
            echo "錯誤：無法套用 $name，正在復原規則。" >&2
            for previous in "${published[@]}"; do
                if [[ -f "$STAGE/$previous.previous" ]]; then
                    mv -f -- "$STAGE/$previous.previous" "$RULES_DIR/$previous" || {
                        echo "錯誤：無法復原 $previous，備份位於 $STAGE。" >&2
                        trap 'rmdir -- "$LOCK"' EXIT
                    }
                else
                    rm -f -- "$RULES_DIR/$previous" || echo "錯誤：無法移除 $previous。" >&2
                fi
            done
            exit 64
        fi
        published+=("$name")
    done
    for i in "${!names[@]}"; do
        echo "${names[i]} 已驗證並套用（${counts[i]} 條）"
    done
    exit 0
fi

# ---- 日誌檔檢查 ----
if [ ${#FILES[@]} -eq 0 ]; then
    FILES=("$DEFAULT_LOG")
fi
for f in "${FILES[@]}"; do
    if [[ ! -f "$f" || ! -r "$f" ]]; then
        printf '錯誤：無法讀取日誌檔 %s。\n' "$f" >&2
        exit 64
    fi
done

read_logs() {
    local f
    for f in "${FILES[@]}"; do
        case "$f" in
            *.gz) gzip -cd -- "$f" || return 1 ;;
            *) cat -- "$f" || return 1 ;;
        esac
        # 避免缺少結尾換行的輪替檔與下一個檔案首筆合併。
        printf '\n'
    done
}

# ---- 分析結果中繼檔（exit level / alert 資訊） ----
META=$(mktemp /tmp/siem.XXXXXX) || exit 64
trap 'rm -f "$META"' EXIT

read_logs | "$AWK_BIN" \
    -v show_all="$SHOW_ALL" -v json_mode="$JSON" -v check_mode="$CHECK" \
    -v whitelist="$WL" -v meta_file="$META" -v trust_cfip="$TRUST_CFIP" \
    -v rules_dir="$RULES_DIR" -v script_version="$VERSION" -- '
BEGIN {
    for (fi = 1; fi < ARGC; fi++) {
        FL[++nf] = ARGV[fi]
        delete ARGV[fi]
    }
    split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", month_names)
    for (mi = 1; mi <= 12; mi++) months[month_names[mi]] = mi
    # ======================= 設定區（可依現場調整） =======================
    SCORE_CAP   = 100    # 單一 IP 評分上限
    SEV_HIGH    = 70     # 高風險門檻
    SEV_MED     = 40     # 中風險門檻
    RISK_MIN    = 15     # 列入風險清單的最低分
    POST_FLOOD_N   = 20  # 同一 IP 對同一 URL 的 POST 次數門檻
    BURST_RPM      = 120 # 尖峰每分鐘請求數 → BURST 標記
    AGGR_HITS   = 3      # Aggressive：最小請求數
    AGGR_RATIO  = 0.6    # Aggressive：4xx 佔比門檻
    PROBE404_N  = 8      # 同 IP 同分鐘 distinct 非靜態 404/403/400 路徑數（http-probing 移植）
    CRAWL_N     = 60     # 同 IP 同分鐘 distinct 非靜態 URL 數（crawl 移植）
    # =====================================================================

    ESC = sprintf("%c", 27)
    r = ESC "[0;31m"; y = ESC "[1;33m"; g = ESC "[0;32m"
    b = ESC "[0;34m"; p = ESC "[0;35m"; c = ESC "[0;36m"; n = ESC "[0m"

    total_processed = 0; parse_fail = 0; grand_bytes = 0
    first_ts = ""; last_ts = ""
    risk_count = 0; sev_high = 0; sev_med = 0; sev_low = 0; wl_excluded = 0
    shown = 0; check_seen = 0; no_cfip = 0; no_time = 0

    n_wl = split(whitelist, WL_A, ",")
    for (wi = 1; wi <= n_wl; wi++) {
        t = WL_A[wi]; gsub(/[ \t]/, "", t)
        if (t != "") WL_SET[t] = 1
    }

    # ---- 載入 CrowdSec hub 規則檔（缺檔自動退回內建規則） ----
    n_sqli_f = load_list(rules_dir "/sqli_patterns.txt",    SQLI_P, 1)
    n_ua_f   = load_ua(rules_dir "/bad_ua.regex",           UA_P)
    n_trav_f = load_list(rules_dir "/traversal_patterns.txt", TRAV_P, 0)
    n_sens_f = load_list(rules_dir "/sensitive_files.txt",  SENS_P, 0)
    n_cve_f  = load_list(rules_dir "/cve_paths.txt",        CVE_P, 0)
    rules_loaded = n_sqli_f + n_ua_f + n_trav_f + n_sens_f + n_cve_f

    setrule("SQLi",      "T1190",     "SQL 注入探測")
    setrule("XSS",       "T1190",     "XSS 注入探測")
    setrule("CmdInj",    "T1059.004", "指令注入")
    setrule("Log4Shell", "T1190",     "Log4Shell 探測")
    setrule("Traversal", "T1083",     "目錄走訪 / 敏感檔案讀取")
    setrule("Webshell",  "T1505.003", "Webshell / RCE 探測")
    setrule("SSRF",      "T1552.005", "雲端中繼資料 SSRF")
    setrule("Recon",     "T1595",     "主動漏洞掃描")
    setrule("Bot",       "",          "自動化工具特徵")
    setrule("NullUA",    "",          "空白 User-Agent")
    setrule("MultiHost", "T1595.002", "跨網域掃描")
    setrule("Aggressive","",          "高比例用戶端錯誤")
    setrule("PostFlood", "",          "同端點大量 POST")
    setrule("Success",   "",          "偵測特徵且回應 2xx（待查）")
    setrule("Probe404",  "T1595",     "高頻 404 路徑探測（http-probing 移植）")
    setrule("Crawl",     "T1595",     "高速網頁爬取（crawl 移植）")
    setrule("CVE",       "T1190",     "已知 CVE 攻擊路徑探測")
}
/^[[:space:]]*$/ { next }
{
    line = $0

    # ---- 必要欄位：請求行 "METHOD url HTTP/x" status bytes ----
    if (!match(line, /^([^[:space:]]+) [^[:space:]]+ [^[:space:]]+ (\[([^]]+)\] )?"([A-Z]+) ([^ "]+) HTTP\/[0-9.]+" ([0-9]{3}) ([0-9]+)( |$)/, rq)) {
        parse_fail++
        if (check_mode && shown < 5) {
            shown++
            printf "  ✗ [%d] 無法解析請求欄位\n", shown
        }
        next
    }
    remote_ip = clean(rq[1]); ts = clean(rq[3])
    method = rq[4]; url = rq[5]; status = rq[6]; bytes = rq[7] + 0
    fields = substr(line, RLENGTH + 1)
    report_path = url
    sub(/[?#].*$/, "", report_path)
    sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/]*/, "", report_path)
    if (report_path == "") report_path = "/"
    report_path = clean(report_path)

    # ---- 選擇性欄位（缺漏自動降級） ----
    host = "-"; ua = xff = cfip = upstream = ""
    while (match(fields, /(^|[[:space:]])([a-z_]+)="([^"]*)"/, fm)) {
        fields = substr(fields, RSTART + RLENGTH)
        if (fm[2] == "host") host = clean(fm[3])
        else if (fm[2] == "ua") ua = clean(fm[3])
        else if (fm[2] == "xff") xff = clean(fm[3])
        else if (fm[2] == "cfip") cfip = fm[3]
        else if (fm[2] == "upstream_addr") upstream = clean(fm[3])
    }
    trusted_ip = trust_cfip && valid_cfip(cfip)
    ip = trusted_ip ? cfip : remote_ip
    timestamp = parse_time(ts)

    # ---- --check：只做解析驗證 ----
    if (check_mode) {
        check_seen++
        if (shown < 5) {
            shown++
            printf "  ✓ [%d] time=%s │ %s %s → %s (%dB) │ host=%s │ source_ip=%s │ upstream=%s\n", \
                shown, (ts == "" ? "(無)" : ts), method, substr(report_path, 1, 60), status, bytes, host, ip, upstream
            printf "        ua=%s\n", (ua == "" ? "(空)" : substr(ua, 1, 90))
        }
        if (trust_cfip && !trusted_ip) no_cfip++
        if (timestamp == "") no_time++
        next
    }

    # ---- 累積統計 ----
    total_processed++
    grand_bytes += bytes

    if (timestamp != "") {
        if (first_ts == "" || timestamp < first_epoch) { first_ts = ts; first_epoch = timestamp }
        if (last_ts == "" || timestamp > last_epoch) { last_ts = ts; last_epoch = timestamp }
        if (!(ip in fs) || timestamp < fs_epoch[ip]) { fs[ip] = ts; fs_epoch[ip] = timestamp }
        if (!(ip in ls) || timestamp > ls_epoch[ip]) { ls[ip] = ts; ls_epoch[ip] = timestamp }
    }

    hits[ip]++
    total_bytes[ip] += bytes
    status_counts[ip, status]++
    all_status[status] = 1
    if (ua != "" && ua != "-") ua_store[ip] = substr(ua, 1, 120)

    # MultiHost：累進計數（v4 的 O(n^2) END 迴圈已移除）
    if (host != "-") {
        hk = ip SUBSEP host
        if (!(hk in host_seen)) {
            host_seen[hk] = 1
            host_count[ip]++
            host_list[ip] = host_list[ip] (host_list[ip] == "" ? "" : " ") host
        }
    }

    # 以 UTC 分鐘分桶，輪替檔可依任意順序讀取。
    if (timestamp != "") {
        minute = int(timestamp / 60)
        mk = ip SUBSEP minute
        rpm[mk]++
        if (rpm[mk] == 1) active_minutes[ip]++
        if (rpm[mk] > peak_rpm[ip]) peak_rpm[ip] = rpm[mk]
    }

    # 代理鏈只做統計，避免正常代理與未驗證標頭增加風險分數。
    gx = xff; gsub(/[ \t]/, "", gx)
    if (gx != "" && gx != "-") {
        xk = ip SUBSEP gx
        if (!(xk in xff_seen)) { xff_seen[xk] = 1; xff_distinct[ip]++ }
    }

    if (method ~ /^(PUT|CONNECT|TRACE)$/) has_flag[ip, "Recon"] = 1

    if (method == "POST") {
        pk = ip SUBSEP url
        if (++post_cnt[pk] >= POST_FLOOD_N) has_flag[ip, "PostFlood"] = 1
    }

    # ---- URL 威脅特徵比對 ----
    u = tolower(url)
    is_static = (u ~ /\.(css|js|jpe?g|png|gif|ico|svg|woff2?|ttf|eot|map|mp4|webp)(\?|$)/) ? 1 : 0
    mal = 0
    # 先比對原始 URL；URL 含 %XX 時再比對一次解碼後的版本（兩者取聯集，只會多命中不會少命中）
    match_url(u)
    if (index(u, "%")) {
        ud = url_decode(u)
        if (ud != u) match_url(ud)
    }

    # ---- 計數規則：Probe404 / Crawl（分鐘分桶近似 CrowdSec 漏桶） ----
    if (timestamp != "" && !is_static && !(ip in WL_SET)) {
        if (status ~ /^(404|403|400)$/) {
            pk = ip SUBSEP minute SUBSEP url
            if (!(pk in probe_seen)) {
                probe_seen[pk] = 1
                if (++probe_cnt[ip SUBSEP minute] >= PROBE404_N) has_flag[ip, "Probe404"] = 1
            }
        }
        if (!has_flag[ip, "Crawl"]) {
            ck2 = ip SUBSEP minute SUBSEP url
            if (!(ck2 in crawl_seen)) {
                crawl_seen[ck2] = 1
                if (++crawl_cnt[ip SUBSEP minute] >= CRAWL_N) has_flag[ip, "Crawl"] = 1
            }
        }
    }

    # ---- User-Agent（內建清單 + hub bad_ua 檔，以 UA 字串快取加速） ----
    ul = tolower(ua)
    bot_hit = (ul ~ /(headlesschrome|puppeteer|selenium|playwright|sqlmap|dirbuster|nikto|nmap|curl|python|masscan|zgrab|gobuster|go-http-client|libwww-perl|httpclient|scapy)/) ? 1 : 0
    if (!bot_hit && n_ua_f > 0 && ul != "") {
        if (!(ul in UA_VERDICT)) {
            uv2 = 0
            for (ri = 1; ri <= n_ua_f; ri++) if (ul ~ UA_P[ri]) { uv2 = 1; break }
            UA_VERDICT[ul] = uv2
        }
        bot_hit = UA_VERDICT[ul]
    }
    if (bot_hit) has_flag[ip, "Bot"] = 1
    else if (ua == "" || ua == "-") has_flag[ip, "NullUA"] = 1

    # ---- 證據樣本（每 IP 最多 5 筆；優先列出特徵命中且回應 2xx 的請求） ----
    if (mal) {
        if (status ~ /^2/) has_flag[ip, "Success"] = 1
        evline = method " " substr(report_path, 1, 100) " → " status
        if (status ~ /^2/) {
            lim = (ev_n[ip] < 5 ? ev_n[ip] + 1 : 5)
            for (evj = lim; evj > 1; evj--) ev[ip, evj] = ev[ip, evj - 1]
            ev[ip, 1] = evline
            if (ev_n[ip] < 5) ev_n[ip]++
        } else if (ev_n[ip] < 5) {
            ev_n[ip]++; ev[ip, ev_n[ip]] = evline
        }
    }

    # 邊緣封鎖：403/444 且未到達 upstream
    if ((status == "403" || status == "444") && upstream == "-") edge_blocked[ip]++

    # 被攻擊端點統計（Panel 4）：僅計「命中惡意特徵」或「遭 403/444 封鎖」的請求
    if (mal || status == "403" || status == "444") {
        endpoint_count[report_path]++
        if (++endpoint_status[report_path, status] > endpoint_best[report_path]) {
            endpoint_best[report_path] = endpoint_status[report_path, status]
            endpoint_top[report_path] = status
        }
    }
}
END {
    if (check_mode) {
        printf "\n格式驗證結果：成功解析 %d 筆，失敗 %d 筆", check_seen, parse_fail
        if (no_cfip > 0) printf "（%d 筆 cfip 缺少或格式無效，使用 remote_addr）", no_cfip
        if (no_time > 0) printf "（%d 筆無法取得時間，時間統計將降級）", no_time
        printf "\n規則載入：SQLi %d、BadUA %d、走訪 %d、敏感檔 %d、CVE %d\n", \
            n_sqli_f, n_ua_f, n_trav_f, n_sens_f, n_cve_f
        exit (!check_seen || parse_fail ? 64 : 0)
    }
    if (!total_processed) {
        printf "錯誤：無可分析的日誌（解析失敗 %d 筆）。\n", parse_fail > "/dev/stderr"
        exit 64
    }
    if (parse_fail) printf "警告：有 %d 筆日誌無法解析。\n", parse_fail > "/dev/stderr"

    # ---- 全域狀態碼清單（排序用） ----
    ns = 0
    for (s in all_status) slist[++ns] = s + 0
    asort(slist)

    # ===================== 評分與風險彙整 =====================
    for (ip in hits) {
        if (ip in WL_SET) { wl_excluded++; continue }
        score = 0
        if (has_flag[ip, "SQLi"])       score += 35
        if (has_flag[ip, "Traversal"])  score += 40
        if (has_flag[ip, "Recon"])      score += 20
        if (has_flag[ip, "XSS"])        score += 30
        if (has_flag[ip, "CmdInj"])     score += 35
        if (has_flag[ip, "Log4Shell"])  score += 45
        if (has_flag[ip, "Webshell"])   score += 35
        if (has_flag[ip, "SSRF"])       score += 30
        if (has_flag[ip, "Bot"])        score += 15
        if (has_flag[ip, "NullUA"])     score += 10
        if (host_count[ip] > 1) { score += 25; has_flag[ip, "MultiHost"] = 1 }

        err_4xx = status_counts[ip, "404"] + status_counts[ip, "403"] + status_counts[ip, "401"]
        if (hits[ip] > AGGR_HITS && (err_4xx / hits[ip]) > AGGR_RATIO) { score += 20; has_flag[ip, "Aggressive"] = 1 }
        if (has_flag[ip, "Bot"] && status_counts[ip, "403"] > 0) score += 25
        if (has_flag[ip, "PostFlood"]) score += 20
        if (has_flag[ip, "Success"])    score += 30
        if (has_flag[ip, "Probe404"]) score += 20
        if (has_flag[ip, "Crawl"])    score += 15
        if (has_flag[ip, "CVE"])      score += 20
        if (score > SCORE_CAP) score = SCORE_CAP

        if (score >= RISK_MIN) {
            risk_count++
            if (score >= SEV_HIGH) sev_high++
            else if (score >= SEV_MED) sev_med++
            else sev_low++
            for (ri = 1; ri <= n_rules; ri++) {
                code = RULE_ORDER[ri]
                if (has_flag[ip, code]) tactic_totals[code]++
            }
            # 排序鍵：分數降序 → 同分以 hits 降序 → IP（固定寬度，字典序即正確）
            key = sprintf("%03d|%09d|%s", SCORE_CAP - score, 999999999 - hits[ip], ip)
            sort_key[++n_risk] = key
            key_ip[key] = ip; key_score[key] = score
        }
    }
    n2 = asort(sort_key, sorted_k)

    # ---- 中繼檔（bash 端 exit code / --on-alert 用） ----
    level = (sev_high > 0) ? 2 : (sev_med > 0 ? 1 : 0)
    top_ip = "-"; top_score = 0
    if (n2 > 0) { k0 = sorted_k[1]; top_ip = key_ip[k0]; top_score = key_score[k0] }
    if (meta_file != "") {
        print "level=" level > meta_file
        print "top_ip=" top_ip > meta_file
        print "top_score=" top_score > meta_file
        print "high_count=" sev_high > meta_file
        close(meta_file)
    }

    # ===================== JSON 輸出模式 =====================
    if (json_mode) {
        printf "{\n"
        printf "  \"engine\": \"NGINX Compact SIEM Engine v%s\",\n", script_version
        printf "  \"generated_at\": \"%s\",\n", strftime("%Y-%m-%dT%H:%M:%S%z")
        printf "  \"log_files\": ["
        for (fi = 1; fi <= nf; fi++) printf "%s\"%s\"", (fi > 1 ? ", " : ""), jstr(FL[fi])
        printf "],\n"
        printf "  \"time_range\": {\"from\": \"%s\", \"to\": \"%s\"},\n", jstr(first_ts), jstr(last_ts)
        printf "  \"summary\": {\n"
        printf "    \"total_lines\": %d,\n    \"parse_failed\": %d,\n    \"total_bytes\": %d,\n    \"source_ips\": %d,\n", \
            total_processed, parse_fail, grand_bytes, length(hits)
        printf "    \"risk_ips\": %d,\n    \"severity\": {\"high\": %d, \"medium\": %d, \"low\": %d},\n    \"whitelisted_excluded\": %d,\n    \"rule_pack\": {\"sqli\": %d, \"bad_ua\": %d, \"traversal\": %d, \"sensitive\": %d, \"cve\": %d}\n  },\n", \
            risk_count, sev_high, sev_med, sev_low, wl_excluded, n_sqli_f, n_ua_f, n_trav_f, n_sens_f, n_cve_f

        nt = 0
        for (ri = 1; ri <= n_rules; ri++) { code = RULE_ORDER[ri]; if (tactic_totals[code] > 0) tk[++nt] = sprintf("%09d|%s", 999999999 - tactic_totals[code], code) }
        asort(tk, tks)
        printf "  \"tactics\": ["
        for (i = 1; i <= nt; i++) {
            code = substr(tks[i], 11)
            printf "%s\n    {\"code\": \"%s\", \"mitre\": \"%s\", \"description\": \"%s\", \"affected_ips\": %d}", \
                (i == 1 ? "" : ","), code, jstr(MITRE[code]), jstr(DESC[code]), tactic_totals[code]
        }
        printf "%s],\n", (nt > 0 ? "\n  " : "")

        printf "  \"threats\": ["
        for (i = 1; i <= n2; i++) {
            key = sorted_k[i]; ip = key_ip[key]; sc = key_score[key]
            printf "%s\n    {\"rank\": %d, \"ip\": \"%s\", \"score\": %d, \"severity\": \"%s\"", \
                (i == 1 ? "" : ","), i, jstr(ip), sc, (sc >= SEV_HIGH ? "high" : (sc >= SEV_MED ? "medium" : "low"))
            printf ", \"hits\": %d, \"bytes\": %d", hits[ip], total_bytes[ip]
            printf ", \"first_seen\": \"%s\", \"last_seen\": \"%s\"", jstr(fs[ip]), jstr(ls[ip])
            printf ", \"peak_rpm\": %d, \"burst\": %s", peak_rpm[ip] + 0, (peak_rpm[ip] >= BURST_RPM ? "true" : "false")
            printf ", \"edge_blocked\": %d, \"xff_distinct\": %d, \"success_2xx\": %s", edge_blocked[ip] + 0, xff_distinct[ip] + 0, (has_flag[ip, "Success"] ? "true" : "false")
            printf ", \"user_agent\": \"%s\"", jstr(ua_store[ip])
            printf ", \"hosts\": ["
            nh = split(host_list[ip], HH, " ")
            for (hi = 1; hi <= nh; hi++) printf "%s\"%s\"", (hi > 1 ? ", " : ""), jstr(HH[hi])
            printf "]"
            printf ", \"techniques\": ["
            tc = 0
            for (ri = 1; ri <= n_rules; ri++) { code = RULE_ORDER[ri]; if (has_flag[ip, code]) { tc++; printf "%s\"%s\"", (tc > 1 ? ", " : ""), code } }
            printf "]"
            printf ", \"evidence\": ["
            for (ei = 1; ei <= ev_n[ip]; ei++) printf "%s\"%s\"", (ei > 1 ? ", " : ""), jstr(ev[ip, ei])
            printf "]"
            printf ", \"status_dist\": \"%s\"", jstr(ip_status_str(ip))
            printf "}"
        }
        printf "%s],\n", (n2 > 0 ? "\n  " : "")

        ne = 0
        for (eu in endpoint_count) ek2[++ne] = sprintf("%09d|%s", 999999999 - endpoint_count[eu], eu)
        asort(ek2, eks)
        em = (ne < 10 ? ne : 10)
        printf "  \"top_attacked_endpoints\": ["
        for (i = 1; i <= em; i++) {
            cnt2 = 999999999 - (substr(eks[i], 1, 9) + 0); eu2 = substr(eks[i], 11)
            printf "%s\n    {\"url\": \"%s\", \"count\": %d, \"top_status\": \"%s\"}", (i == 1 ? "" : ","), jstr(eu2), cnt2, endpoint_top[eu2]
        }
        printf "%s]\n", (em > 0 ? "\n  " : "")
        printf "}\n"
        exit level
    }

    # ===================== 文字儀表板模式 =====================
    print ""
    print c "==================================================================" nc
    print p "  🛡️  NGINX COMPACT SIEM ENGINE v" script_version "（強化鑑識版） 🛡️ " nc
    print c "==================================================================" nc
    if (sev_high > 0) {
        print ""
        print r "  ██████  ⚠️  ALERT：偵測到 " sev_high " 個高風險來源（≥ " SEV_HIGH " 分）請立即處理  ⚠️  ██████" nc
    }
    print ""
    print b "📊 [PANEL 1] 伺服器安全性總覽" nc
    print "   ├── 審計日誌總量 : " total_processed " 筆（解析失敗 " parse_fail " 筆）"
    print "   ├── 日誌時間範圍 : " (first_ts != "" ? first_ts " → " last_ts : "（未偵測到時間欄位）")
    print "   ├── 總流量       : " hb(grand_bytes) "（來源 IP 共 " length(hits) " 個）"
    if (rules_loaded > 0) print "   ├── 規則包     : CrowdSec hub 移植 " rules_loaded " 條（SQLi " n_sqli_f "│BadUA " n_ua_f "│走訪 " n_trav_f "│敏感檔 " n_sens_f "│CVE " n_cve_f "）"
    print "   ├── 具風險 IP   : " risk_count " 個" (wl_excluded > 0 ? "（已排除白名單 " wl_excluded " 個）" : "")
    print "   └── 威脅分級    : " r "🔴 高(≥" SEV_HIGH ") " sev_high nc " │ " y "🟡 中(" SEV_MED "-" (SEV_HIGH-1) ") " sev_med nc " │ " g "🟢 低(" RISK_MIN "-" (SEV_MED-1) ") " sev_low nc
    print c "------------------------------------------------------------------" nc

    print ""
    print b "🔥 [PANEL 2] MITRE ATT&CK 攻擊手法排行" nc
    nt = 0
    for (ri = 1; ri <= n_rules; ri++) { code = RULE_ORDER[ri]; if (tactic_totals[code] > 0) tk[++nt] = sprintf("%09d|%s", 999999999 - tactic_totals[code], code) }
    asort(tk, tks)
    for (i = 1; i <= nt; i++) {
        code = substr(tks[i], 11)
        label = (MITRE[code] == "" ? "🔥 " DESC[code] : MITRE[code] " - " DESC[code])
        print "   " sprintf("%-46s", label) " ➡️  影響 " tactic_totals[code] " 個來源 IP"
    }
    if (nt == 0) print "   🎉 無任何攻擊手法命中。"
    print c "------------------------------------------------------------------" nc

    print ""
    if (show_all == 0) {
        print b "💀 [PANEL 3] 極度危險實體清單（僅列出 100 分核心威脅）" nc
    } else {
        print b "💀 [PANEL 3] 全量風險實體監控清單（風險降序 Top 10）" nc
    }
    print "--------------------------------------------------------------------"
    printf "  %-4s │ %-16s │ %-4s │ %-8s │ %-6s │ %s\n", "#", "來源 IP", "評分", "總請求數", "尖峰rpm", "命中的主要手法"
    print "--------------------------------------------------------------------"
    printed = 0; rank = 1
    for (i = 1; i <= n2; i++) {
        key = sorted_k[i]; ip = key_ip[key]; sc = key_score[key]
        if (!show_all && sc < 100) break
        if (show_all && printed >= 10) break
        t_str = ""
        for (ri = 1; ri <= n_rules; ri++) { code = RULE_ORDER[ri]; if (has_flag[ip, code]) t_str = t_str "[" code "]" }
        sv = sprintf("%3d", sc)
        csv = (sc >= SEV_HIGH) ? r sv n : (sc >= SEV_MED) ? y sv n : g sv n
        burst_mark = (peak_rpm[ip] >= BURST_RPM) ? "⚡" : ""
        printf "  %-4d │ %-16s │ %s  │ %-8d │ %-6s │ %s\n", rank, ip, csv, hits[ip], (peak_rpm[ip] + 0) burst_mark, t_str
        rank++; printed++
    }
    print "--------------------------------------------------------------------"
    if (printed == 0) print "   🎉 當前日誌範圍內無此級別威脅資料。"

    print ""
    print b "🎯 [PANEL 4] 被攻擊端點 Top 10（僅計惡意特徵命中或 403/444 封鎖）" nc
    ne = 0
    for (eu in endpoint_count) ek2[++ne] = sprintf("%09d|%s", 999999999 - endpoint_count[eu], eu)
    asort(ek2, eks)
    em = (ne < 10 ? ne : 10)
    for (i = 1; i <= em; i++) {
        cnt2 = 999999999 - (substr(eks[i], 1, 9) + 0); eu2 = substr(eks[i], 11)
        printf "   %-4d %6d 次  HTTP %s  %s\n", i, cnt2, endpoint_top[eu2], substr(eu2, 1, 72)
    }
    if (em == 0) print "   🎉 無被攻擊端點紀錄。"
    print c "------------------------------------------------------------------" nc

    print ""
    print b "🔬 [PANEL 5] 高風險實體鑑識摘要（Top 5，分數 ≥ " SEV_HIGH "）" nc
    n5 = 0
    for (i = 1; i <= n2 && n5 < 5; i++) {
        key = sorted_k[i]; ip = key_ip[key]; sc = key_score[key]
        if (sc < SEV_HIGH) break
        n5++
        print ""
        print "   " r "── #" n5 "  " ip "（" sc " 分，" hits[ip] " 次請求）" (has_flag[ip, "Success"] ? "  特徵請求回應 2xx，待查" : "") nc
        print "      UA        : " (ua_store[ip] != "" ? ua_store[ip] : "(空)")
        print "      時間      : " (fs[ip] != "" ? fs[ip] "  →  " ls[ip] : "(無時間欄位)")
        print "      活躍度    : 尖峰 " (peak_rpm[ip] + 0) " rpm" (peak_rpm[ip] >= BURST_RPM ? " ⚡BURST" : "") "　總流量 " hb(total_bytes[ip])
        if (host_list[ip] != "") print "      攻擊 Host : " host_list[ip]
        sstr = ip_status_str(ip)
        if (sstr != "") print "      狀態分布  : " sstr
        if (xff_distinct[ip] > 0) print "      XFF 計數  : " xff_distinct[ip] " 個不同標頭值"
        if (edge_blocked[ip] > 0) print "      邊緣封鎖  : " edge_blocked[ip] " 次（403/444 未進 upstream）"
        if (ev_n[ip] > 0) {
            print "      證據樣本  :"
            for (ei = 1; ei <= ev_n[ip]; ei++) {
                mark = (ev[ip, ei] ~ / 2[0-9][0-9]$/) ? "  🔥" : ""
                print "        ‣ " ev[ip, ei] mark
            }
        }
    }
    if (n5 == 0) print "   （目前無高風險實體）"
    print ""
    print c "提示：--all 顯示風險Top10 │ --json 機器讀取 │ --whitelist 排除信任IP │ --on-alert 高風險觸發外部指令" nc
    exit level
}

# ---- 輔助函式 ----
function setrule(code, mitre, desc) {
    MITRE[code] = mitre; DESC[code] = desc
    n_rules++; RULE_ORDER[n_rules] = code
}
function parse_time(ts,   parts, local_time, zone, spec) {
    if (ts in time_cache) return time_cache[ts]
    if (!match(ts, /^([0-9]{2})\/([A-Za-z]{3})\/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2}) ([+-])([0-9]{2})([0-9]{2})$/, parts) ||
        !(parts[2] in months) || parts[8] > 23 || parts[9] > 59) return ""
    spec = parts[3] " " months[parts[2]] " " parts[1] " " parts[4] " " parts[5] " " parts[6]
    local_time = mktime(spec, 1)
    zone = (parts[8] * 60 + parts[9]) * 60
    return time_cache[ts] = local_time + (parts[7] == "+" ? -zone : zone)
}
# 載入一般模式檔：一行一條，跳過 # 註解與空行；up=1 時轉大寫（SQLi 用）
function load_list(path, arr, up,   n, l) {
    n = 0
    while ((getline l < path) > 0) {
        sub(/\r$/, "", l)
        if (l ~ /^[[:space:]]*(#|$)/) continue
        arr[++n] = (up ? toupper(l) : tolower(l))
    }
    close(path)
    return n
}
# 將 CrowdSec 清單的字界轉成 GNU awk 的字界，保留正規表示式語意。
function load_ua(path, arr,   n, l, p) {
    n = 0
    while ((getline l < path) > 0) {
        sub(/\r$/, "", l)
        if (l ~ /^[[:space:]]*(#|$)/) continue
        p = tolower(l)
        gsub(/\\b/, "\\\\y", p)
        gsub(/\\ /, " ", p)
        arr[++n] = p
    }
    close(path)
    return n
}
# URL 百分比解碼（單層：%2e → .；非 %XX 的 % 保留原樣）
function url_decode(s,   out, i, c, h) {
    out = ""
    i = 1
    while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "%" && match(substr(s, i + 1, 2), /^[0-9A-Fa-f]{2}$/)) {
            h = substr(s, i + 1, 2); h = index("0123456789abcdef", tolower(substr(h, 1, 1))) - 1
            out = out sprintf("%c", h * 16 + index("0123456789abcdef", tolower(substr(s, i + 2, 1))) - 1)
            i += 3
        } else {
            out = out c
            i++
        }
    }
    return out
}
# URL 威脅特徵比對：t 為小寫的 URL 字串（原始或解碼後）；命中寫入 has_flag[ip] 並將 mal 設 1
function match_url(t,   ri, uu, sp, sp_path, qi) {
    if (t ~ /(union.*select|select.*from|and.*1=1|information_schema)/) { has_flag[ip, "SQLi"] = 1; mal = 1 }
    sp_path = t
    qi = index(sp_path, "?"); if (qi > 0) sp_path = substr(sp_path, 1, qi - 1)
    while (length(sp_path) > 1 && substr(sp_path, length(sp_path)) == "/") sp_path = substr(sp_path, 1, length(sp_path) - 1)
    if (t ~ /(\.\.\/|\/etc\/passwd|\/windows\/win\.ini)/ ||
        sp_path ~ /(^|\/)(\.env(\.[^/]*)?|\.git\/config|\.htaccess|\.htpasswd|web\.config|composer\.json)$|\.(bak|sql)$/) {
        has_flag[ip, "Traversal"] = 1; mal = 1
    }
    if (t ~ /(\/actuator\/|\/wp-admin|\/wp-login|\/phpmyadmin|\/setup\.php|\/config|\/stssys\.htm|\/cgi-bin\/|\/HNAP1|boaform|eval-stdin\.php|\/solr|\/xmlrpc\.php)/) { has_flag[ip, "Recon"] = 1; mal = 1 }
    if (t ~ /(%3cscript|<script|onerror=|javascript:|%3csvg|alert\()/) { has_flag[ip, "XSS"] = 1; mal = 1 }
    if (t ~ /(;wget|;curl|;cat|%3bwget|%3bcurl|%3bcat|\|whoami|\$\(|%24%28|%60|%0a)/) { has_flag[ip, "CmdInj"] = 1; mal = 1 }
    if (t ~ /(\$\{jndi:|\$\{env:|\$\{sys:)/) { has_flag[ip, "Log4Shell"] = 1; mal = 1 }
    if (t ~ /\.(jsp|asp|aspx)($|\?)|shell\.php|eval-stdin\.php|c99shell|wso\.php|\/uploads\/.*\.php/) { has_flag[ip, "Webshell"] = 1; mal = 1 }
    if (t ~ /169\.254\.169\.254|metadata\./) { has_flag[ip, "SSRF"] = 1; mal = 1 }

    # ---- CrowdSec hub 規則檔比對（語意同原場景：contains / endsWith） ----
    if (n_sqli_f > 0) {
        uu = toupper(t)
        for (ri = 1; ri <= n_sqli_f; ri++) if (index(uu, SQLI_P[ri])) { has_flag[ip, "SQLi"] = 1; mal = 1; break }
    }
    if (n_trav_f > 0) {
        for (ri = 1; ri <= n_trav_f; ri++) if (index(t, TRAV_P[ri])) { has_flag[ip, "Traversal"] = 1; mal = 1; break }
    }
    if (n_sens_f > 0) {
        # 敏感檔是「路徑結尾」比對：先去掉 query string 與結尾斜線（同 CrowdSec http_path 語意）
        for (ri = 1; ri <= n_sens_f; ri++) {
            sp = SENS_P[ri]
            if (length(sp_path) >= length(sp) && substr(sp_path, length(sp_path) - length(sp) + 1) == sp) { has_flag[ip, "Traversal"] = 1; mal = 1; break }
        }
    }
    if (n_cve_f > 0) {
        for (ri = 1; ri <= n_cve_f; ri++) if (index(t, CVE_P[ri])) { has_flag[ip, "CVE"] = 1; mal = 1; break }
    }
}
function hb(v) {
    if (v >= 1073741824) return sprintf("%.2fGB", v / 1073741824)
    if (v >= 1048576)    return sprintf("%.2fMB", v / 1048576)
    if (v >= 1024)       return sprintf("%.2fKB", v / 1024)
    return v "B"
}
function jstr(s) {
    s = clean(s)
    gsub(/\\/, "&&", s)
    gsub(/"/, "\\\\\"", s)
    return s
}
function clean(s) {
    gsub(/[\x00-\x1f\x7f]/, " ", s)
    return s
}
function valid_ipv4(s,   octets, i) {
    if (s !~ /^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/) return 0
    split(s, octets, ".")
    for (i = 1; i <= 4; i++) if (octets[i] > 255) return 0
    return 1
}
function valid_cfip(s,   groups, count, tail, i, compressed) {
    if (!index(s, ":")) return valid_ipv4(s)
    if (s ~ /\./) {
        if (!match(s, /[^:]+$/, tail) || !valid_ipv4(tail[0])) return 0
        s = substr(s, 1, RSTART - 1) "0:0"
    }
    if (s ~ /[^0-9a-fA-F:]|:::/) return 0
    compressed = index(s, "::")
    if (compressed) {
        if (index(substr(s, compressed + 2), "::")) return 0
        sub(/::/, ":", s)
        sub(/^:/, "", s)
        sub(/:$/, "", s)
    }
    if (s == "") return compressed != 0
    count = split(s, groups, ":")
    for (i = 1; i <= count; i++) if (groups[i] !~ /^[0-9a-fA-F]{1,4}$/) return 0
    return compressed ? count < 8 : count == 8
}
function ip_status_str(ip,   si, s, out) {
    out = ""
    for (si = 1; si <= ns; si++) {
        s = slist[si]
        if (status_counts[ip, s]) out = out (out == "" ? "" : "  ") s "×" status_counts[ip, s]
    }
    return out
}
' "${FILES[@]}"

PIPE_RC=("${PIPESTATUS[@]}")
if (( PIPE_RC[1] > 2 )); then
    exit 64
fi
if (( PIPE_RC[0] != 0 )); then
    echo "錯誤：讀取日誌失敗，分析結果可能不完整。" >&2
    exit 64
fi

# ---- 讀取中繼資訊 ----
LEVEL=0; TOP_IP="-"; TOP_SCORE=0; HIGH_COUNT=0
if [ -s "$META" ]; then
    while IFS='=' read -r k v; do
        case "$k" in
            level)      LEVEL="$v" ;;
            top_ip)     TOP_IP="$v" ;;
            top_score)  TOP_SCORE="$v" ;;
            high_count) HIGH_COUNT="$v" ;;
        esac
    done < "$META"
fi

if [[ "$CHECK" == 1 ]]; then
    (( PIPE_RC[1] == 0 )) && exit 0
    exit 64
fi
if [[ ! -s "$META" || "$LEVEL" != "${PIPE_RC[1]}" ]]; then
    echo "錯誤：分析未完整結束。" >&2
    exit 64
fi

# ---- 高風險警示指令 ----
if [ -n "$ON_ALERT" ] && [ "$LEVEL" = "2" ]; then
    if ! SIEM_ALERT_LEVEL=high SIEM_TOP_IP="$TOP_IP" SIEM_TOP_SCORE="$TOP_SCORE" SIEM_HIGH_COUNT="$HIGH_COUNT" bash -c "$ON_ALERT" >&2; then
        echo -e "${RED}錯誤：偵測到高風險，但 --on-alert 指令執行失敗。${NC}" >&2
        exit 65
    fi
fi

exit "$LEVEL"
