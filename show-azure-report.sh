#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
使用方式：./show-azure-report.sh [--html] [--help]

預設行為：將最新 CSV 報告複製到暫存的 ./output 目錄後啟動 prowler dashboard。
選項：
    --html     改為在預設瀏覽器開啟最新的 HTML 報告，不啟動 dashboard。
    -h, --help 顯示本說明。
EOF
}

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
MODE="dashboard"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --html)
            MODE="html"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown option: $1" >&2
            usage
            exit 1
            ;;
    esac
done

CLEANUP_DIR=""
cleanup() {
    [[ -n "$CLEANUP_DIR" && -d "$CLEANUP_DIR" ]] && rm -rf "$CLEANUP_DIR"
}
trap cleanup EXIT

find_latest_report() {
    local filename="$1"
    find "$SCRIPT_DIR" -maxdepth 4 -type f -path "*/prowler/$filename" 2>/dev/null | sort | tail -n1
}

CSV_REPORT=$(find_latest_report "prowler_azure_scan.csv")
HTML_REPORT=$(find_latest_report "prowler_azure_scan.html")

if [[ "$MODE" == "dashboard" ]]; then
    if [[ -z "$CSV_REPORT" ]]; then
        echo "Error: No CSV report found. Run ./azure-audit.sh first." >&2
        exit 1
    fi
    if ! command -v prowler >/dev/null 2>&1; then
        echo "Error: prowler not found in PATH. Please install prowler." >&2
        exit 1
    fi

    REPORT_DIR=$(dirname "$CSV_REPORT")
    CLEANUP_DIR=$(mktemp -d)
    mkdir -p "$CLEANUP_DIR/output"

    cp "$REPORT_DIR"/*.csv "$CLEANUP_DIR/output/" 2>/dev/null || true
    if [[ -d "$REPORT_DIR/compliance" ]]; then
        cp "$REPORT_DIR"/compliance/*.csv "$CLEANUP_DIR/output/" 2>/dev/null || true
    fi

    echo "Starting prowler dashboard using CSVs from: $REPORT_DIR"
    echo "Dash will listen on the default address shown by prowler (Ctrl+C to stop)"
    cd "$CLEANUP_DIR"
    exec prowler dashboard
else
    if [[ -z "$HTML_REPORT" ]]; then
        echo "Error: No HTML report found. Run ./azure-audit.sh first." >&2
        exit 1
    fi

    echo "Opening HTML report: $HTML_REPORT"
    if command -v open >/dev/null 2>&1; then
        exec open "$HTML_REPORT"
    else
        echo "Please open the file manually in your browser." >&2
        echo "$HTML_REPORT"
    fi
fi
