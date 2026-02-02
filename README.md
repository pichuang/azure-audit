# Azure Audit 腳本說明

這個專案提供一支腳本，協助快速蒐集 Azure 安全態勢：包含 Prowler 合規/檢查、Scout Suite 快照、可選的 Nmap/OpenSSL TLS 測試，以及 Trivy 容器弱點掃描。執行後會輸出時間戳記報告目錄，方便後續人工審閱與追蹤。

## 先決條件

- 已登入 Azure CLI：`az login`，並選擇正確訂閱。
- 已安裝工具：Prowler、Scout Suite、Nmap、OpenSSL、Trivy。可用 Homebrew 取得：

```bash
brew install prowler scoutsuite nmap openssl trivy
```

## 使用方式

在專案根目錄執行腳本：

- 執行自訂 checks（預設路徑）：

```bash
./azure-audit.sh
```

- 使用合規檔（mitre_attack_azure、iso27001_2022_azure）：

```bash
./azure-audit.sh --compliance
```

- 查看參數說明：

```bash
./azure-audit.sh --help
```

執行時會提示是否輸入目標 IP/Domain（供 Nmap/OpenSSL 測試）與容器映像名稱（供 Trivy 掃描）；空白則跳過。

## 輸出結果

- 報告目錄：`azure_audit_report_<YYYYMMDD_HHMMSS>/`
	- `prowler/`: Prowler 輸出（JSON/CSV，依預設）
	- `scoutsuite/`: Scout Suite 報告
	- `nmap_ssl_<target>.txt`: Nmap SSL Cipher 測試
	- `openssl_<target>.txt`: OpenSSL TLS 連線輸出
	- `trivy_image_scan.txt`: 容器弱點掃描輸出

## 可調整項目

- 調整預設檢查：編輯 [azure-audit.sh](azure-audit.sh) 中的 `PROWLER_CHECKS` 陣列。
- 調整合規檔：編輯 `PROWLER_COMPLIANCE` 陣列；加上 `--compliance` 旗標時生效，並會忽略自訂 checks。
- 欲關閉 Scout Suite 或其他段落，可暫時註解腳本中的對應區塊。

## 注意事項

- Prowler 的 `--checks` 與 `--compliance` 不能同時使用；腳本已預設優先 `--checks`，只有加上 `--compliance` 時才切換。
- 確保執行帳號具備足夠讀取/列舉雲端資源的權限，避免報表不完整。
- 產出的報告包含敏感資訊，請妥善保存與控管存取。
