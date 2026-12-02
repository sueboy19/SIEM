#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
trap 'rm -f -- "$work"/*; rmdir -- "$work"' EXIT

expect() {
    local expected=$1 actual=0
    shift
    "$@" > "$work/stdout" 2> "$work/stderr" || actual=$?
    if [[ $actual != "$expected" ]]; then
        printf '預期結束碼 %s，實際為 %s：%s\n' "$expected" "$actual" "$*" >&2
        cat "$work/stderr" >&2
        exit 1
    fi
}

expect 0 bash siem.sh --check test/sample2.log.gz
grep -q '成功解析 2 筆，失敗 0 筆' "$work/stdout"
expect 64 bash siem.sh --check test/sample.log
grep -q '失敗 1 筆' "$work/stdout"
expect 64 bash siem.sh --check "$work/missing.log" test/sample2.log.gz

printf 'incompatible\n' > "$work/invalid.log"
expect 64 bash siem.sh --json "$work/invalid.log"
touch "$work/empty.log"
expect 64 bash siem.sh --check "$work/empty.log"
printf 'not a gzip stream\n' > "$work/broken.gz"
expect 64 bash siem.sh --json test/sample2.log.gz "$work/broken.gz"

cat > "$work/normal log" <<'EOF'
192.0.2.8 - - [02/Dec/2026:09:00:10 +0800] "GET /downloads/public.zip?title=Today%27s HTTP/1.1" 200 42 host="example.test" ua="Browser" xff="192.0.2.7, 192.0.2.10" cfip="198.51.100.7"
EOF
expect 0 bash siem.sh --json "$work/normal log"
grep -Fq '"log_files": ["'"$work/normal log"'"]' "$work/stdout"
grep -Fq '"risk_ips": 0' "$work/stdout"

cat > "$work/medium.log" <<'EOF'
192.0.2.8 - - [02/Dec/2026:08:59:59 +0800] "GET /.env HTTP/1.1" 404 42 host="example.test" ua="Browser" cfip="2001:db8::1"
EOF
expect 1 bash siem.sh --json --trust-cfip "$work/medium.log"
grep -Fq '"ip": "2001:db8::1"' "$work/stdout"

cat > "$work/high.log" <<'EOF'
192.0.2.8 - - [02/Dec/2026:01:00:12 +0000] "GET /.env?token=PRIVATE_TEST HTTP/1.1" 200 42 host="example.test" ua="Browser\x22Test" cfip="198.51.100.7" xff="192.0.2.11"
EOF
expect 2 bash siem.sh --json "$work/high.log" "$work/normal log" "$work/medium.log"
grep -Fq '"ip": "192.0.2.8"' "$work/stdout"
grep -Fq '"peak_rpm": 2' "$work/stdout"
grep -Fq '"from": "02/Dec/2026:08:59:59 +0800", "to": "02/Dec/2026:01:00:12 +0000"' "$work/stdout"
if grep -Fq 'PRIVATE_TEST' "$work/stdout"; then
    echo 'JSON 輸出了查詢參數。' >&2
    exit 1
fi

expect 2 bash siem.sh --json --on-alert 'test "$SIEM_ALERT_LEVEL:$SIEM_TOP_IP:$SIEM_HIGH_COUNT" = "high:192.0.2.8:1" && echo delivered' "$work/high.log"
grep -Fq 'Browser\\x22Test' "$work/stdout"
grep -Fxq delivered "$work/stderr"
if grep -Fxq delivered "$work/stdout"; then
    echo '通知指令輸出混入了 JSON。' >&2
    exit 1
fi
expect 65 bash siem.sh --on-alert 'exit 1' "$work/high.log"
expect 0 bash siem.sh --whitelist 192.0.2.8 "$work/high.log"
expect 64 bash siem.sh --on-alert 'echo unexpected-delivery' "$work/high.log" "$work/broken.gz"
if grep -Fq 'unexpected-delivery' "$work/stderr"; then
    echo '分析不完整時觸發了警示。' >&2
    exit 1
fi

printf 'SIEM smoke tests passed.\n'
