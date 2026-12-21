# NAVER Cloud VPN skill

Connect or switch existing NAVER Cloud SSL VPN profiles on macOS from Terminal. A successful connection runs as a native OpenVPN daemon, so **closing Terminal keeps the selected VPN connected**. The wrapper runs **dev or audit, one at a time**.

## Requirements

- macOS, Python 3.10 or newer, and the installed, signed NAVER Cloud SSL VPN app.
- Existing VPN profiles and valid credentials. The convenience wrapper defaults to dev `vpn2361` and audit `vpn2203`; production is excluded.
- Terminal access for the initial ID/password setup, sudo authorization, and OTP. There are no pip dependencies or services installed at boot. Two optional steps remove typing: a root launcher that needs no Mac password, and SMS OTP auto-fill (see below).

The bundled app version 1.1.3 and OpenVPN 2.5.7 informed this implementation. Other app versions must pass the same signature, signer, profile, and protocol checks.

## Install and run

```bash
git clone https://github.com/cskwork/naver-cloud-vpn-skill.git
cd naver-cloud-vpn-skill
python3 scripts/vpn.py --setup
python3 scripts/vpn.py audit
python3 scripts/vpn.py --status
python3 scripts/vpn.py dev
python3 scripts/vpn.py --disconnect
```

`--setup` saves separate local credential files for both environments without authenticating. Use `dev --setup` or `audit --setup` to save just one. Missing credentials are also prompted for on first connection. All secrets are entered directly in Terminal, never in chat or command arguments. If sudo displays `Password:`, enter your **Mac login password**, not the VPN password (or touch Touch ID when enabled). Enter the fresh OTP at `OTP:`.

Wait for `CONNECTED <environment> daemon` before closing Terminal. This requires a verified process and management PID, management state `CONNECTED`, and OpenVPN's initialization-complete marker. A launcher exit code of zero alone does not count.

The same environment can be requested again without another OTP or restart. Switching environments asks for the new OTP first, then stops the old VPN and starts the new one. Explicitly disconnect with `--disconnect`; it needs no credential read, OTP, or sudo prompt. An optional environment, such as `audit --disconnect`, refuses to stop a different active environment.

For a connection created by an older foreground version, `--status` reports `mode: foreground`. Keep its Terminal open until an authorized reconnect migrates it:

```bash
python3 scripts/vpn.py dev --reconnect
```

To install as an agent skill, place the repository under your agent's skills directory. `SKILL.md` is the entry point. The Python commands also work independently of an agent.

## macOS menu bar app

The optional native app puts **VPN** in the menu bar. Choose development or audit to open its connection command in Apple Terminal. Passwords and OTP stay in Terminal. The VPN window closes automatically after a verified daemon connection, including when that environment is already connected as a daemon. A failed connection or a legacy foreground tunnel leaves the window open with its message. Your regular Terminal profiles keep their existing settings.

The menu bar app requires macOS 13 or newer. Building it requires Xcode Command Line Tools.

```bash
# Requires Xcode Command Line Tools (xcode-select --install)
zsh app/build.sh
open "build/AIDT VPN.app"
```

To install, copy `build/AIDT VPN.app` into `~/Applications` using Finder. Move any existing app aside before replacing it. The build script also refuses to overwrite an existing build output.

The app bundles this repository's VPN scripts; no agent skill installation or original checkout is needed after copying the app. Python 3.10+, the signed NAVER VPN app, and existing profiles are still required. Credentials remain outside the bundle in `~/.config/naver-cloud-vpn/`. This is a locally ad-hoc signed build, not a notarized downloadable release.

The menu bar shows a colored dot and the current development (`개발`) or audit (`심사`) environment. Green means a verified `CONNECTED` response, gray means disconnected, orange means startup/connection in progress, and red means status could not be confirmed. Unknown or failed checks never count as connected. The menu also shows a text status and checks the connected environment, so color is not the only signal.

Under **표시 설정**, choose each state's color from six colors, toggle environment names, and choose a 5/10/30/60-second refresh interval (default: 10 seconds). Settings persist locally; **기본 설정 복원** resets them. **지금 새로고침** performs an immediate read-only check. The tooltip shows the last check time. Status polling does not authenticate or switch VPNs; it uses the existing `--status` command. A failed/timed-out check shows red, including when another client owns the VPN management socket. Status checks share the local transition lock: while a transition runs, polling skips the management socket and shows connecting. A transition waits up to 3 seconds for a brief status check before failing explicitly if still busy.

Quitting the app does not disconnect the VPN. Login auto-start is optional through macOS System Settings → General → Login Items. Hold Command and drag the menu bar item to reposition it.

Build validation checks the bundle signature, four status renderings, preference persistence/reset, and bundled command paths. Run `zsh app/test.sh` for status-decoding and probe tests. Run `"build/AIDT VPN.app/Contents/MacOS/AIDTVPN" --check-live` to check the actual read-only status path. To check real Terminal dispatch without switching VPN, run `"build/AIDT VPN.app/Contents/MacOS/AIDTVPN" --check-terminal /absolute/path/to/safe.command` with a harmless executable script. A successful dispatch is not VPN connection proof.

## Optional: no Mac password (root launcher)

`root/install.sh` installs a small root launcher and one sudoers rule, so connecting and switching never ask for the Mac password:

```bash
sudo bash root/install.sh      # rerun after a NAVER Cloud SSL VPN app or profile update
sudo bash root/uninstall.sh    # disconnect first; then the Mac password is asked again
```

- The NAVER app bundle is user-writable, so the launcher never runs it. Install copies OpenVPN and its five libraries into root-owned `/usr/local/libexec/aidt-vpn/bin`, then checks each copy's NAVER code signature (team `RX8JGWX6RU`) before and at every start.
- The sudoers rule (`/etc/sudoers.d/aidt-vpn`) allows only `/usr/local/libexec/aidt-vpn/aidt-vpn-root`, without a password, for the installing account. The launcher runs under macOS system Python in isolated mode.
- Install also pins the dev (`vpn2361`) and audit (`vpn2203`) profiles root-owned under `/usr/local/libexec/aidt-vpn/profiles`, after an allowlist check that reads lines and the `<ca>` block the way OpenVPN does. One NAVER Cloud remote is required; plugins, scripts, file-path options, other devices, and other management ports are refused.
- At start the launcher takes only the environment name and, on stdin, the VPN ID and OTP. It writes root-owned copies under `/usr/local/libexec/aidt-vpn/run` and starts OpenVPN as a daemon. It runs one such daemon at a time.
- Install points the launcher at the resolved, root-owned system Python, and refuses a user-writable one such as a drag-installed Xcode.
- When NAVER sends a profile that differs from the pinned one, the wrapper warns and still uses the pinned profile. Rerun install if the connection then fails.
- The wrapper uses the launcher only when `sudo -n aidt-vpn-root check` passes; otherwise it keeps the sudo prompt.
- Residual risk: install trusts the NAVER-signed (team `RX8JGWX6RU`) OpenVPN files in the app bundle and the two profiles as they are at install time, since both are user-writable until copied. Install prints each pinned remote and CA SHA-256 fingerprint; check them, and install only from an app you trust.
- If a launcher VPN is running but its record is lost, `vpn` refuses to touch it and prints the stop command (`signal SIGTERM` on management port 7501).

## Optional: SMS OTP auto-fill

For the dev/audit wrapper (`scripts/vpn.py`): with iPhone Text Message Forwarding on, the NAVER VPN SMS also arrives in Messages on the Mac. Give Terminal **Full Disk Access** (System Settings → Privacy & Security → Full Disk Access) so the wrapper can read `~/Library/Messages/chat.db`:

- After the OTP request, it waits up to 90 seconds for a message received after that request that contains `VPN` and a 6-digit code, and fills that code. It never prints message text.
- You can still type the OTP and press Enter while it waits. Without Full Disk Access, or when no SMS arrives, it asks for the OTP as before.
- Full Disk Access applies to everything run in Terminal, not only this wrapper.

When the SMS arrives on a different Mac than the one that connects, read it there through Herdr. Write that Mac's Herdr machine name (as `hc ls --all` shows it) to `~/.config/naver-cloud-vpn/sms-host`, or set `NAVER_VPN_SMS_HOST`:

```bash
echo macbookpro > ~/.config/naver-cloud-vpn/sms-host
```

- The wrapper runs a read-only `sqlite3` query on that Mac with `hc exec`, so that Mac needs Full Disk Access for Herdr Core instead of this Mac's Terminal.
- `vpn --status` adds `"sms": {"source": "<machine>", "ready": true|false}`. `ready` is false when Herdr does not list that Mac as connected. Without the setting it shows `{"source": "local"}`.
- If that Mac does not answer within 10 seconds, autofill stops for this wait and you type the OTP.

## Optional: Touch ID for sudo

macOS keeps `/etc/pam.d/sudo_local` across system updates. On a Mac with a Touch ID sensor (a MacBook, or a Mac mini/Studio with a Magic Keyboard with Touch ID and an enrolled finger), you can approve the sudo step with Touch ID instead of typing the Mac password. Run once in Terminal:

```bash
sed -e 's/^#auth/auth/' /etc/pam.d/sudo_local.template | sudo tee /etc/pam.d/sudo_local
```

This applies to every `sudo` on the Mac. Over SSH, or inside tmux or screen, sudo falls back to the password.

## Why each switch needs a fresh OTP

The NAVER servers push no reusable session token, so every OpenVPN login needs a new SMS OTP. Both environments also push the same `10.0.0.0/16` route and reuse the same private addresses, so only one tunnel can carry that route at a time. Switching therefore always means one new OTP.

## Initial NAVER app disconnect

OpenVPN permits a single management client. If the NAVER app is connected, click **Disconnect once in that app**, then run the wrapper. The wrapper refuses an occupied management connection before requesting sudo or changing the VPN. It does not automate the GUI or take over its socket. Later wrapper-owned connections can be switched through their verified management connection.

## Local files and failure behavior

Configuration lives under `~/.config/naver-cloud-vpn/`, outside this repository. Credential files and runtime profile/log files are `0600`; their directories are private. OTP files are deleted after startup or failure. A successful daemon retains its private profile/log and ownership record until verified disconnect, which removes them.

A legacy app-generated authentication file can invalidate the app's sealed resources. The wrapper accepts only that exact extra-file diagnostic before disconnect, moves the file without reading it into a private backup directory, and requires full deep, strict signature verification before launching anything. It never disables signature or TLS verification.

Startup is bounded, and waiting for or typing the OTP is not counted. After the launcher returns, the daemon must be identifiable within 10 seconds, the VPN server must answer within 50 seconds (management state `AUTH` or later, or a handshake line in the daemon log), and the whole start must finish within 90 seconds. The dev and audit profiles allow three TCP attempts of up to 10 seconds each, so a slow but working server can first answer near 40 seconds; a server that never answers makes OpenVPN exit by itself about then, and that exit is reported at once. While starting, `STATE <name> (+N.Ns)` lines show OpenVPN's progress and when each state began. A failure names its cause class (authentication, DNS, TLS, network, OpenVPN error, no answer, stalled) without printing log text, and nothing is retried. `AUTH_FAILED` carries no proven reason, so the message names none: rerun once with a newly received OTP, and if it is refused again check whether the saved ID and password changed and, if so, save them again with `vpn <env> --setup`. After `AUTH_FAILED` OpenVPN gets up to 5 seconds to exit by itself before it is stopped. Cleanup is otherwise graceful and bounded as before. Unknown, production, ambiguous, or multiple OpenVPN processes are refused. Stops use the PID-verified local management command `signal SIGTERM`, never a force kill. A failed stop or uncertain launcher preserves its ownership record and private files and blocks another launch; status reports a pending or unknown state. Resolve that reported process before retrying.

When switching, the ID/password check and OTP prompt run while the previous tunnel still works, so a cancelled or empty OTP, or a rejected ID/password, keeps it connected. Only OpenVPN checks the OTP itself, after the old tunnel stops, so a wrong or expired OTP leaves both disconnected; automatic restoration is not provided. Closing Terminal after successful daemon startup does not deliberately disconnect it, but server session expiry, sleep, or network loss may still do so. Reconnection can require another OTP.

Status separates process presence, mode, and management state. Tunnel initialization does not prove which backend environment a private address reaches; check that service separately if necessary.

## Generic existing-profile connector

For other profile aliases, use `scripts/naver_vpn.py`. Create a private `0600` file at `~/.config/naver-cloud-vpn/.env`:

```dotenv
NAVER_VPN_PROFILE=Exact installed profile alias
NAVER_VPN_USERNAME=your-id
NAVER_VPN_PASSWORD=your-password
```

```bash
python3 scripts/naver_vpn.py --check --profile "Exact installed profile alias"
python3 scripts/naver_vpn.py --auth-check
sudo -v
python3 scripts/naver_vpn.py --connect
```

`--check` reads no credentials and does not authenticate. `--auth-check` sends ID/password to the TLS-verified VPN endpoint; run it only when credential verification is intended. This generic `--connect` remains foreground and disconnects when its Terminal session ends. Use the dev/audit wrapper for native daemon behavior.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests cover credential privacy, profile and signature checks, production refusal, PID/start/config ownership, management protocol, concurrent transitions, daemon readiness, startup interruption and timeout cleanup, bounded startup failures with a fake clock (no answer, slow third TCP attempt, early exit, failed launcher, authentication rejection, lost management) and their messages, pending launch fences, explicit disconnect, and a synthetic detached process that survives its launcher. They make no real VPN authentication request.
