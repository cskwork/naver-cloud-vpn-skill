#!/bin/bash
# Remove the root launcher installed by root/install.sh. Disconnect the VPN first.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "sudo bash $0 로 실행하세요." >&2
    exit 1
fi
base=/usr/local/libexec/aidt-vpn
if pgrep -f "^$base/bin/openvpn " >/dev/null; then
    echo "VPN이 연결돼 있습니다. vpn --disconnect 후 다시 실행하세요." >&2
    exit 1
fi
rm -f /etc/sudoers.d/aidt-vpn
rm -rf "$base"
rmdir /usr/local/libexec 2>/dev/null || true  # Only when install left it empty.
echo "REMOVED: 다음 연결부터 Mac 암호를 다시 묻습니다."
