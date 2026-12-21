# Changelog

## Unreleased

- Read the OTP SMS on another Mac through Herdr (`hc exec`) when `~/.config/naver-cloud-vpn/sms-host` or `NAVER_VPN_SMS_HOST` names that Mac. `vpn --status` reports `sms.source` and, for another Mac, `sms.ready`. A quick failure is retried each second; a timeout stops autofill for that wait.

## 0.3.3 — 2026-12-17

- `dev.command` and `audit.command` close their Terminal window after a verified daemon connection, like the menu bar app. After an error the message stays up to 2 minutes, then the window closes.
- Opening a connect window while another one still waits for the OTP brings the waiting window to the front and closes the new one, instead of stacking windows that each fail with "another VPN transition is in progress". The waiting window is found by its `AIDT-VPN-WAITING` title, which a window showing a failure drops, so a retry after a failure is not blocked.
- An unanswered OTP prompt gives up after 180 seconds, so a forgotten window no longer holds the switch lock indefinitely.
- When this Mac has received no SMS (iMessage does not count) for a day, say that iPhone Text Message Forwarding must be on for automatic OTP entry.

## 0.3.2 — 2026-12-15

- Clean up a failed start correctly while an approved NAVER app connection is also running: only this start's daemon is waited for or stopped, and its private files and pending record are removed instead of kept, so the next start is not blocked.
- Menu bar app 1.3.2 bundles these scripts.

## 0.3.1 — 2026-12-15

- Fail a start that cannot succeed sooner: 10 seconds without an identifiable daemon after its launcher returns, or 50 seconds without any answer from the VPN server, instead of always waiting up to 90 seconds. The OTP wait is not counted and the 90-second overall limit stays. The 50 seconds leave room for the profiles' three 10-second TCP attempts.
- Report `AUTH_FAILED` as an authentication rejection, not as "exited before connecting": the daemon log is read before the process check. The message claims no reason, nothing is retried, and OpenVPN gets up to 5 seconds to exit by itself before it is stopped.
- Name the cause class of other failed starts, including a failed launcher, without printing log text. Pushed-option warnings and log lines from before the server's first answer no longer decide the cause.
- Print `STATE <name> (+N.Ns)` progress lines while starting.
- Keep waiting when the management connection drops or times out during startup, and read a daemon log that holds bytes that are not UTF-8.
- Menu bar app 1.3.1 bundles these scripts.

## 0.3.0 — 2026-12-15

- Read the new environment's OTP before stopping the current tunnel when switching between dev and audit. A cancelled or empty OTP, or a rejected ID/password, now keeps the current VPN connected. A wrong OTP is still found only by OpenVPN after the old tunnel stops. Sudo is rechecked after the OTP so a slow SMS cannot expire it mid-switch.
- Document optional Touch ID for sudo through `/etc/pam.d/sudo_local`, and why each switch still needs one SMS OTP.
- Add an optional root launcher (`root/install.sh`): no Mac password for connecting or switching. It runs a signature-checked root-owned copy of OpenVPN with dev/audit profiles pinned at install; only the ID and OTP travel, on stdin.
- Fill the OTP from the forwarded NAVER SMS in Messages when Terminal has Full Disk Access; typing still works and remains the fallback.
- Menu bar app 1.3 bundles these scripts.

## 0.2.0 — 2026-12-02

- Close the macOS menu bar app's VPN Terminal window automatically after a verified daemon connection. Keep the window open for errors and legacy foreground connections.
- Show verified VPN connection state and development/audit environment in the menu bar.
- Add persistent per-state colors, environment-name visibility, refresh intervals, and reset settings.
- Show failed or timed-out status checks explicitly rather than preserving stale connected status.

- Add an optional macOS menu bar app with development/audit Terminal shortcuts.
- Bundle the existing VPN commands and provide a reproducible local build; credentials and OTP remain in the existing Terminal flow.

## 0.1.0 — 2026-10-13

Initial release for existing NAVER Cloud SSL VPN profiles on macOS.

- Switch between dev and audit, with one VPN active at a time.
- Run OpenVPN as a native daemon that stays connected after Terminal closes.
- Inspect with `--status`, stop with `--disconnect`, and migrate foreground connections with `--reconnect`.
- Reuse an already connected environment without another login, OTP, or restart.
- Store ID/password in private local files and remove temporary OTP files after startup or failure.
- Require verified TLS, strict app signatures, and PID/start/config ownership before controlling a tunnel.

If the NAVER app owns the management connection, disconnect once in that app before using the wrapper. Reboot or server session expiry can require reconnection and a fresh OTP; automatic startup and restoration of a failed switch are not provided.

Validation: 59 unit tests and the skill validator passed. A real dev daemon survived Terminal closure, and its target database identity was checked independently.
