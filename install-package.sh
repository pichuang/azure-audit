#!/bin/bash
set -euo pipefail

# 確保以 root 或具 sudo 權限執行
if [ "$EUID" -ne 0 ]; then
	echo "請以 root 或 sudo 執行此腳本" >&2
	exit 1
fi

echo "[*] Updating apt index..."
apt-get update

echo "[*] Installing base packages..."
apt-get install -y \
	ca-certificates \
	curl \
	gnupg \
	lsb-release \
	unzip \
	jq \
	nmap \
	openssl \
	python3 \
	python3-pip

echo "[*] Installing Azure CLI..."
curl -sL https://aka.ms/InstallAzureCLIDeb | bash

echo "[*] Installing Trivy (Aqua Security repo)..."
if [ ! -f /usr/share/keyrings/trivy.gpg ]; then
	curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor -o /usr/share/keyrings/trivy.gpg
fi
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -cs) main" \
	> /etc/apt/sources.list.d/trivy.list
apt-get update
apt-get install -y trivy

echo "[*] Installing Prowler and Scout Suite via pip..."
pip3 install --upgrade prowler scoutsuite

echo "[+] Installation completed. 可執行 ./azure-audit.sh 前先 az login。"

