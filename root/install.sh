#!/bin/bash
# Install the root launcher so dev/audit VPN switching never asks for the Mac password.
# Run once from the repository:  sudo bash root/install.sh
# Rerun after a NAVER Cloud SSL VPN app or profile update; remove with:  sudo bash root/uninstall.sh
set -euo pipefail
umask 022

if [[ $EUID -ne 0 ]]; then
    echo "sudo bash $0 로 실행하세요." >&2
    exit 1
fi
user=${SUDO_USER:-}
if [[ -z $user || $user == root ]]; then
    echo "VPN을 쓰는 계정에서 sudo로 실행하세요." >&2
    exit 1
fi

here=$(cd "$(dirname "$0")" && pwd -P)
home=$(/usr/bin/dscl . -read "/Users/$user" NFSHomeDirectory | awk '{print $2}')
app="/Applications/NAVER Cloud SSL VPN.app/Contents/vpn"
profiles="$home/Library/Application Support/ncurion-sa-client/vpn/profiles"
base=/usr/local/libexec/aidt-vpn
requirement='=anchor apple generic and certificate leaf[subject.OU] = "RX8JGWX6RU"'
libraries=(liblzo2.2.dylib liblz4.1.dylib libssl.1.1.dylib libcrypto.1.1.dylib libMagicCrypto.dylib)

root_protected() {  # The path and every parent: root-owned, no symlink, not group/other writable.
    local path=$1
    while :; do
        if [[ -L $path ]] || [[ $(stat -f '%u' "$path") != 0 ]] || (( 8#$(stat -f '%Lp' "$path") & 8#022 )); then
            echo "루트만 바꿀 수 있는 경로가 아닙니다: $path" >&2
            return 1
        fi
        [[ $path == / ]] && return 0
        path=$(dirname "$path")
    done
}

# sudo runs the launcher with this interpreter, so it must be root-protected (not a user-owned Xcode).
# Check the developer directory before running anything from it as root.
developer=$(/usr/bin/xcode-select -p)
root_protected "$developer"
python=$(/usr/bin/python3 -I -c 'import os, sys; print(os.path.realpath(sys.executable))')
if [[ $python == *" "* ]]; then
    echo "시스템 Python 경로에 공백이 있어 설치할 수 없습니다: $python" >&2
    exit 1
fi
root_protected "$python"
if [[ -e /usr/local/libexec ]]; then
    root_protected /usr/local/libexec
fi

stage=$(mktemp -d /private/var/tmp/aidt-vpn-install.XXXXXX)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/bin" "$stage/profiles"
cp "$app/openvpn" "$stage/bin/openvpn"
for name in "${libraries[@]}"; do
    cp "$app/$name" "$stage/bin/$name"
done
cp "$profiles/vpn2361.ovpn" "$stage/profiles/dev.ovpn"
cp "$profiles/vpn2203.ovpn" "$stage/profiles/audit.ovpn"
sed "1s|^.*\$|#!$python -I|" "$here/aidt-vpn-root" > "$stage/aidt-vpn-root"
chown -R root:wheel "$stage"
chmod 755 "$stage/bin" "$stage/profiles" "$stage/bin/openvpn" "$stage/aidt-vpn-root"
chmod 644 "$stage"/bin/*.dylib "$stage"/profiles/*.ovpn

# The app bundle and profiles are user-writable: check the root-owned copies, never the originals.
for file in "$stage/bin/openvpn" "${libraries[@]/#/$stage/bin/}"; do
    codesign --verify --strict -R "$requirement" "$file"
done
version=$("$stage/bin/openvpn" --version 2>&1 || true)
if [[ $version != "OpenVPN 2."* ]]; then
    echo "복사한 OpenVPN이 실행되지 않습니다." >&2
    exit 1
fi
for environment in dev audit; do
    "$stage/aidt-vpn-root" validate < "$stage/profiles/$environment.ovpn" >/dev/null
    # Show what is pinned: the profile files are user-writable until this copy.
    remote=$(awk '$1 == "remote" {print $2; exit}' "$stage/profiles/$environment.ovpn")
    port=$(awk '$1 == "remote" {r = $3} $1 == "port" && p == "" {p = $2} END {print (r != "" ? r : p)}' "$stage/profiles/$environment.ovpn")
    fingerprint=$(sed -n '/^<ca>/,/^<\/ca>/p' "$stage/profiles/$environment.ovpn" | sed '1d;$d' \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
    echo "PINNED $environment: $remote:$port CA SHA-256 ${fingerprint:-확인 불가}"
done
printf '%s ALL=(root) NOPASSWD: %s/aidt-vpn-root\n' "$user" "$base" > "$stage/sudoers"
visudo -cf "$stage/sudoers" >/dev/null

if [[ ! -e /usr/local/libexec ]]; then
    install -d -o root -g wheel -m 755 /usr/local/libexec
fi
install -d -o root -g wheel -m 755 "$base" "$base/bin" "$base/profiles" "$base/run"
install -o root -g wheel -m 755 "$stage/bin/openvpn" "$base/bin/openvpn"
for name in "${libraries[@]}"; do
    install -o root -g wheel -m 644 "$stage/bin/$name" "$base/bin/$name"
done
for environment in dev audit; do
    install -o root -g wheel -m 644 "$stage/profiles/$environment.ovpn" "$base/profiles/$environment.ovpn"
done
install -o root -g wheel -m 755 "$stage/aidt-vpn-root" "$base/aidt-vpn-root"
install -o root -g wheel -m 440 "$stage/sudoers" /etc/sudoers.d/aidt-vpn

sudo -u "$user" /usr/bin/sudo -n "$base/aidt-vpn-root" check
echo "INSTALLED: $user 계정의 dev·심사 VPN 연결이 더는 Mac 암호를 묻지 않습니다."
