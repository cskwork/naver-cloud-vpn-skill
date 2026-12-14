# Changelog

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
