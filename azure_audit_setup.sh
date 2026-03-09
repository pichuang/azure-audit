#!/bin/bash

# ==============================================================================
# Azure 雲端環境資安自動化安裝與執行腳本
# 適用環境：Ubuntu / Debian Linux
# ==============================================================================

export AZURE_CLIENT_ID=""
export AZURE_CLIENT_SECRET=""
export AZURE_TENANT_ID=""

TARGET_URL="請填入您的測試目標網址_不含https" # 例如: myapp.azurewebsites.net
REPORT_DIR="./azure-audit-reports"

echo "=========================================="
echo " 開始環境建置與工具安裝..."
echo "=========================================="

# 更新系統套件
sudo apt-get update -y

sudo apt-get install -y python3 python3-pip default-jre wget curl gnupg2 openssl apt-transport-https lsb-release

# 安裝 Azure CLI
echo "[*] 安裝 Azure CLI..."
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash

# 安裝 Prowler (雲端稽核工具)
echo "[*] 安裝 Prowler..."
pip3 install prowler

# 安裝 Scout Suite (雲端組態態勢掃描器)
echo "[*] 安裝 Scout Suite..."
pip3 install scoutsuite

# 安裝 K6 (效能與可用性測試)
echo "[*] 安裝 K6..."
sudo gpg -k
sudo gpg --no-default-keyring --keyring /usr/share/keyrings/k6-archive-keyring.gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys C5AD17C747E3415A3642D57D77C6C491D6AC1D69
echo "deb [signed-by=/usr/share/keyrings/k6-archive-keyring.gpg] https://dl.k6.io/deb stable main" | sudo tee /etc/apt/sources.list.d/k6.list
sudo apt-get update -y
sudo apt-get install k6 -y

# 安裝 Apache JMeter (CLI 壓測工具)
echo "[*] 安裝 Apache JMeter..."
sudo apt-get install jmeter -y

mkdir -p $REPORT_DIR

# 驗證 Azure 憑證是否已設定
if [ "$AZURE_CLIENT_ID" == "請填入您的_CLIENT_ID" ]; then
    echo "[!] 警告: 尚未設定 Azure 憑證，將跳過 Azure CLI 登入、Prowler 與 Scout Suite 掃描。"
    echo "[!] 請編輯此腳本替換您的 Service Principal 憑證後再執行。"
else
    # 登入 Azure CLI
    echo "[*] 使用 Service Principal 登入 Azure CLI..."
    az login --service-principal -u $AZURE_CLIENT_ID -p $AZURE_CLIENT_SECRET --tenant $AZURE_TENANT_ID

    # 執行 Prowler 掃描 (採用 CIS Azure 基準)
    echo "[*] 執行 Prowler 掃描..."
    prowler azure --sp-env-auth --compliance cis_azure --output-modes html csv --output-directory $REPORT_DIR/prowler

    # 執行 Scout Suite 掃描
    echo "[*] 執行 Scout Suite 掃描..."
    scout azure --service-principal --client-id $AZURE_CLIENT_ID --client-secret $AZURE_CLIENT_SECRET --tenant $AZURE_TENANT_ID --report-dir $REPORT_DIR/scoutsuite
fi

# 執行 OpenSSL 憑證唯一識別性檢測
if [ "$TARGET_URL" != "請填入您的測試目標網址_不含https" ]; then
    echo "[*] 執行 OpenSSL 憑證檢測對目標: $TARGET_URL..."
    openssl s_client -connect ${TARGET_URL}:443 </dev/null 2>/dev/null | openssl x509 -noout -text > $REPORT_DIR/openssl_cert_report.txt
    echo "[*] 憑證檢測結果已儲存至 $REPORT_DIR/openssl_cert_report.txt"
fi


echo "[*] 建立基礎 K6 測試腳本 (smoke_test.js)..."
cat <<EOF > smoke_test.js
import http from 'k6/http';
import { sleep } from 'k6';
export default function () {
  http.get('https://${TARGET_URL}');
  sleep(1);
}
EOF

echo "=========================================="
echo " 腳本執行完畢！"
echo "=========================================="
echo "後續操作建議："
echo "1. 您的合規性報告已存放於: $REPORT_DIR"
echo "2. Azure CLI 已就緒，您可直接使用 \`az\` 指令進行修補 (例如: az storage account update)"
echo "3. 執行 K6 冒煙測試: k6 run --vus 1 --duration 10s smoke_test.js"
echo "4. 網頁應用程式安全 (Burp Suite / OWASP ZAP) 需透過 GUI 配置瀏覽器代理攔截請求。"
