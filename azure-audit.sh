#!/bin/bash

# ==============================================================================
# ==============================================================================

usage() {
        cat <<'EOF'
Usage: ./azure-audit.sh [--compliance] [--help]

Options:
    --compliance   使用 PROWLER_COMPLIANCE 中定義的合規檔（優先於 checks）。
    -h, --help     顯示本說明。

預設行為：若未帶 --compliance，會驗證並執行 PROWLER_CHECKS 中的檢查項目。
範例：
    ./azure-audit.sh                 # 執行自訂 checks
    ./azure-audit.sh --compliance    # 改跑合規檔（需先在 PROWLER_COMPLIANCE 填好）
EOF
}

# 設定日期與報告目錄
DATE=$(date +%Y%m%d_%H%M%S)
REPORT_DIR="azure_audit_report_$DATE"
mkdir -p "$REPORT_DIR"

echo "Starting Azure Security Audit..."
echo "Report Directory: $REPORT_DIR"

# 檢查 Azure 登入狀態
echo "[*] Checking Azure login status..."
az account show > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "Error: Please login using 'az login' first."
    exit 1
fi

# ==============================================================================
# 1. Prowler 自動化組態合規掃描
# 對應指引章節: 肆、雲端服務資安控制措施 (Azure 項目)
# ==============================================================================
echo "[1/4] Running Prowler for specific GCSVS checks..."

# 定義指引中規範的 Prowler 檢查項目 [2-11]
PROWLER_CHECKS=(
    # GCSVS-AUTH: 身分識別與存取管理
    "iam_custom_role_has_permissions_to_administer_resource_locks" # GCSVS-AUTH-01
    "iam_role_user_access_admin_restricted"                        # GCSVS-AUTH-02
    "iam_subscription_roles_owner_custom_not_created"              # GCSVS-AUTH-03

    # GCSVS-STORAGE: 資料儲存與資產保護
    "storage_blob_public_access_disabled"                          # GCSVS-STORAGE-01
    "storage_default_network_access_deny"                          # GCSVS-STORAGE-02

    # GCSVS-NETWORK: 網路與通訊安全
    "network_security_group_remote_access_restricted"              # GCSVS-NETWORK-01
    "aks_network_policy_enabled"                                   # GCSVS-NETWORK-02

    # GCSVS-CRYPTO: 加密與金鑰管理
    "sql_tde_enabled"                                              # GCSVS-CRYPTO-01
    "keyvault_purge_protection_enabled"                            # GCSVS-CRYPTO-02

    # GCSVS-CODE: 程式碼與執行環境品質
    "app_function_latest_runtime_version"                          # GCSVS-CODE-01
    "app_ensure_java_version_is_latest"                            # GCSVS-CODE-02

    # GCSVS-LOGGING: 日誌記錄與監控
    "sql_auditing_enabled"                                         # GCSVS-LOGGING-01
    "network_watcher_enabled"                                      # GCSVS-LOGGING-02

    # GCSVS-RESILIENCE: 營運持續與韌性
    "vm_sufficient_daily_backup_retention_period"                  # GCSVS-RESILIENCE-01
    "vm_backup_enabled"                                            # GCSVS-RESILIENCE-02
)

# 額外指定 Compliance（可自行增刪）
PROWLER_COMPLIANCE=(
    "mitre_attack_azure"
    "iso27001_2022_azure"
)

# 旗標：若執行時帶入 --compliance 則優先使用 Compliance；否則預設使用 checks
USE_COMPLIANCE=false

# 參數解析
while [ $# -gt 0 ]; do
    case "$1" in
        --compliance)
            USE_COMPLIANCE=true
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown argument: $1"
            usage
            exit 1
            ;;
    esac
    shift
done

# 若啟用 --compliance 旗標，才會使用 Compliance；否則預設使用 checks
if [ "$USE_COMPLIANCE" = true ]; then
    if [ ${#PROWLER_COMPLIANCE[@]} -eq 0 ]; then
        echo "Error: Compliance list is empty. Populate PROWLER_COMPLIANCE or remove --compliance."
        exit 1
    fi
    echo "[*] Running Prowler with compliance profiles: ${PROWLER_COMPLIANCE[*]}"
    prowler azure \
        --az-cli-auth \
        --compliance "${PROWLER_COMPLIANCE[@]}" \
        --output-directory "$REPORT_DIR/prowler" \
        --output-filename "prowler_azure_scan"
else
    # 驗證 Prowler 檢查項目是否存在
    echo "[*] Validating Prowler checks..."
    AVAILABLE_CHECKS=$(prowler azure --list-checks 2>/dev/null | awk -F'[][]' '/^\[/{print $2}' | tr -d '\r')

    if [ -z "$AVAILABLE_CHECKS" ]; then
        echo "Error: Unable to load Prowler checks. Ensure Prowler is installed and authenticated."
        exit 1
    fi

    VALID_CHECKS=()
    INVALID_CHECKS=()
    for CHECK in "${PROWLER_CHECKS[@]}"; do
        if echo "$AVAILABLE_CHECKS" | grep -qx "$CHECK"; then
            VALID_CHECKS+=("$CHECK")
        else
            INVALID_CHECKS+=("$CHECK")
        fi
    done

    if [ ${#INVALID_CHECKS[@]} -ne 0 ]; then
        echo "Warning: Invalid Prowler checks skipped: ${INVALID_CHECKS[*]}"
    fi

    if [ ${#VALID_CHECKS[@]} -eq 0 ]; then
        echo "Error: No valid Prowler checks found. Run 'prowler azure --list-checks' to update names."
        exit 1
    fi

    # 執行 Prowler（以多個參數傳遞檢查名稱）
    prowler azure \
        --az-cli-auth \
        --checks "${VALID_CHECKS[@]}" \
        --output-directory "$REPORT_DIR/prowler" \
        --output-filename "prowler_azure_scan"
fi

echo "Prowler scan completed. Results saved to $REPORT_DIR/prowler"

# ==============================================================================
# 2. Scout Suite 整體態勢快照
# 對應指引章節: 測試工具說明 [12]
# ==============================================================================
echo "[2/4] Running Scout Suite for holistic view..."

# 注意：需確保已有 Service Principal 權限
scout azure --cli --report-dir "$REPORT_DIR/scoutsuite" --no-browser

echo "Scout Suite scan completed. Report saved to $REPORT_DIR/scoutsuite"

# # ==============================================================================
# # 3. 網路與加密檢測 (Nmap/OpenSSL)
# # 對應指引章節: GCSVS-CRYPTO-01/02/03 [13-15]
# # ==============================================================================
# echo "[3/4] Running Network & Crypto Checks..."
# read -p "Enter Target IP or Domain for TLS/Port check (Leave empty to skip): " TARGET_IP

# if [ -n "$TARGET_IP" ]; then
#     echo "Scanning $TARGET_IP..."

#     # Nmap SSL Ciphers Check (GCSVS-CRYPTO-01)
#     # 驗證是否支援 TLS 1.2+ 且無弱加密套件 [13]
#     nmap --script ssl-enum-ciphers -p 443 "$TARGET_IP" -oN "$REPORT_DIR/nmap_ssl_$TARGET_IP.txt"

#     # OpenSSL FIPS/TLS Check (GCSVS-CRYPTO-02)
#     # 驗證 TLS 1.2 連線 [14]
#     echo "Checking TLS 1.2 Support via OpenSSL..." >> "$REPORT_DIR/openssl_$TARGET_IP.txt"
#     openssl s_client -connect "$TARGET_IP":443 -tls1_2 < /dev/null >> "$REPORT_DIR/openssl_$TARGET_IP.txt" 2>&1

#     echo "Network checks completed for $TARGET_IP"
# else
#     echo "Skipping network checks."
# fi

# # ==============================================================================
# # 4. 容器與弱點掃描 (Trivy)
# # 對應指引章節: GCSVS-CODE-02/07 [16, 17]
# # ==============================================================================
# echo "[4/4] Running Trivy for Vulnerability Scanning..."
# read -p "Enter Container Image Name (e.g., myapp:latest) (Leave empty to skip): " IMAGE_NAME

# if [ -n "$IMAGE_NAME" ]; then
#     echo "Scanning Image: $IMAGE_NAME..."

#     # 掃描映像檔漏洞 (GCSVS-CODE-02) [16]
#     trivy image "$IMAGE_NAME" > "$REPORT_DIR/trivy_image_scan.txt"

#     echo "Trivy scan completed for $IMAGE_NAME"
# else
#     echo "Skipping container checks."
# fi

# ==============================================================================
# 結束
# ==============================================================================
echo "=================================================================="
echo "Audit Execution Completed."
echo "All reports are located in: $REPORT_DIR"
echo "Please review the reports manually for POA&M tracking."
echo "=================================================================="
