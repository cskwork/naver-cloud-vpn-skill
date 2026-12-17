#!/bin/zsh
# dev.command / audit.command 공용: 연결되면 이 Terminal 창을 닫고, 이미 기다리는 연결 창이 있으면 새로 쌓지 않는다.
umask 077
environment=$1
directory=${0:A:h:h}
assets="$directory/app"  # 저장소 배치. 메뉴바 앱 번들에는 vpn/ 폴더 바로 아래에 있다.
[[ -f $assets/close-terminal.applescript ]] || assets=$directory
closer="$assets/close-terminal.applescript"
session=''
window=''
if [[ ${TERM_PROGRAM:-} == Apple_Terminal ]] && session=$(/usr/bin/tty); then
    window=$(/usr/bin/osascript "$closer" "$session" 2>/dev/null)
fi

close_self() {
    # Detach before the login shell exits so the helper can wait for an idle window.
    [[ $window == <-> ]] && /usr/bin/nohup /usr/bin/osascript "$closer" "$session" "$window" \
        </dev/null >/dev/null 2>&1 &!
}

if [[ -n $session ]] && [[ -n $(/usr/bin/osascript "$assets/focus-waiting.applescript" "$session" 2>/dev/null) ]]; then
    printf '%s\n' '이미 OTP를 기다리는 VPN 연결 창이 있어 그 창을 앞으로 가져왔습니다. 이 창은 닫습니다.'
    close_self
    exit 0
fi

# 창 제목 표식: OTP를 기다리는 동안만 AIDT-VPN-WAITING. 실패 메시지를 띄운 창은 다시 열 때 막지 않는다.
printf '\e]0;AIDT-VPN-WAITING %s\a' "$environment"
printf '%s VPN 연결: OTP를 입력하세요(문자가 이 Mac으로 전달되면 자동 입력). 연결되면 이 창은 자동으로 닫힙니다.\n' "$environment"
"$directory/vpn" "$environment" --require-daemon
vpn_result=$?
if (( vpn_result == 0 )); then
    close_self
    exit 0
fi
printf '\e]0;AIDT-VPN-FAILED %s\a' "$environment"
printf 'VPN command exit: %s\n' "$vpn_result"
read -t 120 'vpn_done?메시지를 확인하세요. Enter를 누르거나 2분이 지나면 창이 닫힙니다: '
close_self
exit "$vpn_result"
