#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${1:-$HOME/hma-cli}"

mkdir -p "$INSTALL_DIR" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/192x192/apps"
install -m 755 "$REPO_DIR/hma_gui.py" "$REPO_DIR/hma_vpn.py" "$REPO_DIR/hma_vpn_daemon.py" "$INSTALL_DIR/"
install -m 644 "$REPO_DIR/hma-logo.png" "$INSTALL_DIR/hma-logo.png"
install -m 644 "$REPO_DIR/hma-logo.png" "$HOME/.local/share/icons/hicolor/192x192/apps/com.local.hmavpn.gui.png"
sed "s|__INSTALL_DIR__|$INSTALL_DIR|g" "$REPO_DIR/com.local.hmavpn.gui.desktop" \
  > "$HOME/.local/share/applications/com.local.hmavpn.gui.desktop"

echo "Đã cài HMA VPN vào $INSTALL_DIR."
echo "Mở app 'HMA VPN' từ menu ứng dụng (hoặc chạy: python3 $INSTALL_DIR/hma_gui.py) để đăng nhập."
