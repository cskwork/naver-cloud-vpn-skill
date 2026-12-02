#!/bin/zsh
umask 077
directory=${0:A:h}
command_name=${0:t:r}
environment=${command_name%-menu}
if [[ ${1:-} != --close-on-connect ]]; then
    exec "$directory/$environment.command"
fi
closer="$directory/close-terminal.applescript"
window=''
if [[ ${TERM_PROGRAM:-} == Apple_Terminal ]] && session=$(/usr/bin/tty); then
    window=$(/usr/bin/osascript "$closer" "$session" 2>/dev/null)
fi

printf '%s VPN 연결: 요청 시 Mac 로그인 암호와 OTP를 입력하세요.\n' "$environment"
"$directory/vpn" "$environment" --require-daemon
vpn_result=$?
if (( vpn_result != 0 )); then
    printf 'VPN command exit: %s\n' "$vpn_result"
    read 'vpn_done?메시지를 확인한 뒤 Enter를 누르고 창을 닫으세요: '
    exit "$vpn_result"
fi

if [[ $window == <-> ]]; then
    # Detach before the login shell exits so the helper can wait for an idle window.
    /usr/bin/nohup /usr/bin/osascript "$closer" "$session" "$window" \
        </dev/null >/dev/null 2>&1 &!
fi
exit 0
