"""Native OpenVPN daemon startup; no Python supervisor remains after success."""

from __future__ import annotations

import contextlib
from dataclasses import replace
import json
import os
import re
import secrets
import signal
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Iterator

import naver_vpn as vpn
import sms_otp


START_TIMEOUT = 90
# The dev/audit profiles allow 3 TCP attempts (connect-retry-max 3) of up to 10 s each (connect-timeout 10)
# with ~5 s between them, so a slow but working server can first answer near 40 s. A server that never
# answers makes OpenVPN exit by itself near 40 s, which is reported at once. Past this limit without any
# answer the start is failed. Counted after the OTP is in hand, so the OTP or SMS wait never uses it up.
CONTACT_TIMEOUT = 50
# The launcher returns only after OpenVPN forked its daemon, so an unlisted daemon has exited.
IDENTIFY_TIMEOUT = 10
# OpenVPN exits by itself after AUTH_FAILED (no auth-retry); let it, rather than racing its teardown.
AUTH_EXIT_WAIT = 5
# Management states reached only after the server answered (OpenVPN management-notes).
CONTACT_STATES = {"AUTH", "AUTH_PENDING", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES", "CONNECTED"}
CONTACT_MARKERS = ("TLS: Initial packet from", "VERIFY OK", "Peer Connection Initiated", "PUSH: Received control message")
# Any rejection decides the cause; otherwise the cause seen last in the log does, then the management reason.
# Only the cause name is reported: log text itself is never printed.
AUTH_MARKERS = ("AUTH_FAILED", "auth-failure")
FAILURE_CAUSES = (
    ("fatal", ("Options error", "Cannot open TUN", "Cannot allocate TUN")),
    ("resolve", ("Cannot resolve host", "RESOLVE: Cannot")),
    ("tls", ("TLS Error", "TLS handshake failed", "tls-error")),
    ("network", ("Connection refused", "No route to host", "Network is unreachable", "Operation timed out",
                 "Connection timed out", "Connection reset", "connection-reset", "times unsuccessful")),
)
GUIDANCE = {
    "resolve": "VPN 서버 주소를 찾지 못했습니다(DNS). 인터넷 연결을 확인한 뒤 다시 실행하세요.",
    "tls": "VPN 서버와 TLS 협상에 실패했습니다. 네트워크나 방화벽을 확인한 뒤 다시 실행하세요.",
    "network": "VPN 서버에 연결하지 못했습니다(거부 또는 시간 초과). 네트워크를 확인한 뒤 다시 실행하세요.",
    "fatal": "OpenVPN이 설정 또는 가상 네트워크 장치 오류로 멈췄습니다. 다른 VPN을 끊고 다시 실행하고, "
             "반복되면 sudo bash root/install.sh 로 런처를 다시 설치하세요.",
    "silent": "VPN 서버가 제한 시간 안에 인증 단계로 응답하지 않았습니다. 네트워크나 다른 VPN을 확인한 뒤 "
              "다시 실행하세요.",
    "stalled": "VPN 서버가 응답했지만 인증·설정 교환이 제한 시간 안에 끝나지 않았습니다. 다시 실행하세요.",
    "unknown": "로그에서 원인을 분류하지 못했습니다. 다시 실행하고, 반복되면 vpn --status 결과를 확인하세요.",
}
# AUTH_FAILED carries no proven reason (a wrong value, a lock, a policy), so none is named here.
AUTH_GUIDANCE = ("VPN 서버가 인증을 거부했습니다(AUTH_FAILED). 거부 사유는 확인되지 않습니다. 자동으로 다시 "
                 "시도하지 않았습니다. 같은 값으로 반복하지 말고 한 번만 다시 실행하세요(OTP는 새로 받은 값). "
                 "다시 거부되면 저장된 ID·비밀번호가 바뀌지 않았는지 확인하고, 바뀌었다면 Terminal에서 "
                 "vpn {environment} --setup 으로 다시 저장하세요.")


def failure_cause(text: str, reason: str = "") -> str | None:
    # Unknown pushed options are warnings OpenVPN connects through, not failures.
    text = "\n".join(line for line in text.splitlines() if "[PUSH-OPTIONS]" not in line)
    if reason in AUTH_MARKERS or any(marker in text for marker in AUTH_MARKERS):
        return "auth"
    seen = {cause: max(text.rfind(marker) for marker in markers) for cause, markers in FAILURE_CAUSES}
    latest = max(seen, key=seen.__getitem__)
    if seen[latest] >= 0:
        return latest
    for cause, markers in FAILURE_CAUSES:
        if reason and reason in markers:
            return cause
    return "fatal" if "Exiting due to fatal error" in text else None


def auth_rejection(environment: str) -> vpn.ApiError:
    return vpn.ApiError("VPN daemon authentication was rejected: " + AUTH_GUIDANCE.format(environment=environment))


def startup_failure(environment: str, summary: str, text: str, reason: str = "",
                    fallback: str = "unknown") -> vpn.VpnError:
    cause = failure_cause(text, reason) or fallback
    if cause == "auth":
        return auth_rejection(environment)
    return vpn.RuntimeSafetyError(f"{summary}: {GUIDANCE[cause]}")


def read_daemon_log(path: Path, max_bytes: int = 2 * 1024 * 1024) -> str:
    """The daemon log under the same ownership checks as other private files.

    Undecodable bytes (a line read mid-write, a non-UTF-8 server message) become U+FFFD instead of
    failing the start; the text is only searched for markers and is never printed.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        raise vpn.ConfigError("daemon log could not be opened safely") from error
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) & 0o077):
            raise vpn.ConfigError("daemon log is not a private user-owned file")
        data = os.read(descriptor, max_bytes + 1)
    finally:
        os.close(descriptor)
    if len(data) > max_bytes:
        raise vpn.ConfigError("daemon log is too large")
    return data.decode("utf-8", "replace")


def management_state(control) -> tuple[str, str]:
    """Current OpenVPN state and its reason token, e.g. ("RECONNECTING", "tls-error").

    Uses only the management stream and line reader that vpn.ManagementControl has always had, so this
    module also works with an older vpn.py already loaded by a running command.
    """
    control.stream.sendall(b"state\r\n")
    deadline = time.monotonic() + 2
    total = 0
    current = ("", "")
    for _ in range(16):
        line = control.line(deadline)
        total += len(line) + 1
        if total > 8192:
            break
        if line == b"END":
            return current
        fields = line.split(b",")
        if not line.startswith(b">") and len(fields) >= 2 and re.fullmatch(rb"[A-Z_]{1,32}", fields[1]):
            reason = fields[2] if len(fields) > 2 and re.fullmatch(rb"[A-Za-z0-9_-]{0,64}", fields[2]) else b""
            current = (fields[1].decode("ascii"), reason.decode("ascii"))
    raise vpn.RuntimeSafetyError("VPN management state response was invalid")


def private_file(prefix: str, suffix: str, content: bytes = b"") -> Path:
    vpn.ensure_private_runtime(vpn.RUNTIME_DIR)
    descriptor, value = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=vpn.RUNTIME_DIR)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        Path(value).unlink(missing_ok=True)
        raise
    return Path(value)


def daemon_command(config: Path, authentication: Path, log: Path) -> list[str]:
    return vpn.build_openvpn_command(vpn.OPENVPN, config, authentication) + [
        "--daemon", "--log", str(log)
    ]


def obtain_secret(credentials: vpn.Credentials, profile: vpn.ProfileInfo, version: str,
                  manager: ModuleType) -> tuple[vpn.AuthResult, str]:
    """Run the ID/password API step and read the OTP; changes no tunnel or file."""
    requested = time.time() - 2  # The SMS can only arrive after this request; allow small clock skew.
    result = vpn.authenticate(vpn.HttpsTransport(), profile, credentials, vpn.collect_metadata(version))
    secret = credentials.password
    if result.otp_required:
        manager.require_terminal()
        secret = sms_otp.read_or_prompt(requested)
    if not secret or any(character in secret for character in "\r\n\x00"):
        raise vpn.ConfigError("authentication secret was empty or invalid")
    return result, secret


@contextlib.contextmanager
def root_auth(token: str) -> Iterator[Path]:
    """The root launcher's OTP file for this start; the launcher is always asked to remove it."""
    try:
        yield vpn.ROOT_RUN_DIR / f"auth-{token}.txt"
    finally:
        try:
            vpn.root_helper("forget-auth", token)
        except vpn.RuntimeSafetyError:
            print("WARNING: the root-owned OTP file could not be removed; vpn --disconnect removes it",
                  file=sys.stderr)


def warn_if_profile_changed(environment: str, content: bytes) -> None:
    """The launcher always uses the profile pinned at install; say so when NAVER sent another one."""
    def lines(data: bytes) -> list[str]:
        return [line.rstrip() for line in data.decode("utf-8", "replace").strip().splitlines()]
    try:
        pinned = (vpn.ROOT_PROFILES_DIR / f"{environment}.ovpn").read_bytes()
    except OSError:
        pinned = b""
    if lines(pinned) != lines(content):
        print("WARNING: NAVER가 보낸 VPN 프로필이 설치 때 고정한 것과 다릅니다. 연결이 안 되면 "
              "sudo bash root/install.sh 를 다시 실행하세요.", file=sys.stderr, flush=True)


def send_request(child: subprocess.Popen, username: str, secret: str) -> None:
    payload = json.dumps({"username": username, "secret": secret})
    try:
        child.stdin.write(payload.encode("utf-8"))
    except BrokenPipeError:
        pass  # The launcher refused before reading; its exit status reports the failure.
    finally:
        with contextlib.suppress(BrokenPipeError):
            child.stdin.close()


def connect_daemon(environment: str, credentials: vpn.Credentials,
                   profile: vpn.ProfileInfo, version: str, manager: ModuleType,
                   prepared: tuple[vpn.AuthResult, str] | None = None) -> int:
    result, secret = prepared or obtain_secret(credentials, profile, version, manager)
    content = result.profile_bytes if result.profile_bytes is not None else profile.text.encode("utf-8")
    vpn.parse_profile_text(content.decode("utf-8"), profile.path)
    # root/install.sh: the launcher writes root-owned copies, so no Mac password is needed.
    token = secrets.token_hex(12) if vpn.root_helper_ready() else None
    if token:
        warn_if_profile_changed(environment, content)
    config = (vpn.ROOT_RUN_DIR / f"profile-{token}.ovpn" if token
              else private_file("profile-", ".ovpn", content))
    log = None
    owned = None
    control = None
    success = False
    intent = None
    child = None
    launch_attempted = False
    try:
        log = vpn.ROOT_RUN_DIR / f"daemon-{token}.log" if token else private_file("daemon-", ".log")
        secret_file = (root_auth(token) if token
                       else vpn.auth_file(vpn.RUNTIME_DIR, credentials.username, secret))
        with vpn.termination_guard(), secret_file as authentication:
            # Persist exact paths before a root child can outlive this invocation.
            # Read-only status can recover its real PID/start identity from ps.
            intent = manager.Connection(0, environment, "pending", str(config), str(authentication),
                                        True, "daemon", str(log))
            manager.save_state(intent)
            deadline = time.monotonic() + START_TIMEOUT
            print("CONNECTING", flush=True)
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK,
                                                   {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
            try:
                launch_attempted = True
                command = (["/usr/bin/sudo", "-n", str(vpn.ROOT_HELPER), "start", environment, token] if token
                           else daemon_command(config, authentication, log))
                child = subprocess.Popen(command,
                                         stdin=subprocess.PIPE if token else subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL,
                                         preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask))
                intent = replace(intent, launcher_pid=child.pid,
                                 launcher_started=manager.capture(["/bin/ps", "-p", str(child.pid), "-o", "lstart="]))
                manager.save_state(intent)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
            if token:
                send_request(child, credentials.username, secret)
            try:
                code = child.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as error:
                raise vpn.RuntimeSafetyError("OpenVPN daemon launcher timed out") from error
            if code != 0:
                try:
                    launch_log = read_daemon_log(log)  # A non-root OpenVPN can stop before it forks.
                except (vpn.VpnError, OSError):
                    launch_log = ""  # A refusing root launcher may not have created the log.
                raise startup_failure(environment, "OpenVPN daemon launcher failed", launch_log)
            launched = time.monotonic()
            current = ("", "")  # Last management state and reason; names only, never secrets.
            contacted = False
            contact_offset = 0  # Log lines from before the server's first answer do not explain later failures.
            text = ""

            def since_contact(content: str) -> str:
                return content[contact_offset:] if contacted else content

            def exited() -> vpn.VpnError:
                return startup_failure(environment, "OpenVPN daemon exited before connecting",
                                       since_contact(read_daemon_log(log)), current[1])

            def rejected() -> vpn.VpnError:
                # OpenVPN is already exiting; let it, so cleanup finds it gone instead of racing its teardown.
                # Only this start's daemon counts: processes() also lists an approved NAVER app connection.
                settle = time.monotonic() + AUTH_EXIT_WAIT
                while time.monotonic() < settle and (
                        owned in manager.processes(owned) if owned is not None
                        # Not identified yet: count only managed daemons (the pending record), never an app connection.
                        else any(found.managed for found in manager.processes(manager.load_state()))):
                    time.sleep(0.2)
                return auth_rejection(environment)

            while time.monotonic() < deadline:
                text = read_daemon_log(log)
                if failure_cause(text, current[1]) == "auth":
                    raise rejected()
                if owned is None:
                    try:
                        owned = manager.record_connection(environment, config, log=log)
                    except vpn.RuntimeSafetyError as error:
                        if str(error) != "new OpenVPN process could not be identified":
                            raise
                        if time.monotonic() - launched >= IDENTIFY_TIMEOUT:
                            raise exited() from error
                        time.sleep(0.2)
                        continue
                if manager.processes(owned) != [owned]:
                    raise exited()
                if control is None:
                    try:
                        control = manager.management_control(owned)
                    except vpn.RuntimeSafetyError as error:
                        if not str(error).startswith("NAVER VPN 앱"):
                            raise
                if control is not None:
                    try:
                        ready = control.connected() and "Initialization Sequence Completed" in text
                        state = current if ready else management_state(control)
                    except (OSError, EOFError):
                        # An exiting daemon closes management; the next process check explains it.
                        control.close()
                        control = None
                        current = (current[0], "")  # A reason is trusted only while management answers.
                    else:
                        if ready:
                            control.verify_pid(owned.pid)
                            if manager.processes(owned) != [owned]:
                                raise vpn.RuntimeSafetyError("VPN daemon identity changed during startup")
                            if token is None:
                                authentication.unlink(missing_ok=True)  # root_auth removes the launcher's copy on exit.
                            success = True
                            print(f"CONNECTED {environment} daemon", flush=True)
                            return 0
                        if state != current:
                            current = state
                            if current[0] != "CONNECTED":  # Only the final line may say CONNECTED: the
                                # .command banner lets the user close the terminal after it.
                                print(f"STATE {' '.join(filter(None, current))} "
                                      f"(+{time.monotonic() - launched:.1f}s)", flush=True)
                        if current[1] in AUTH_MARKERS:
                            raise rejected()
                if not contacted and (current[0] in CONTACT_STATES
                                      or any(marker in text for marker in CONTACT_MARKERS)):
                    contacted = True
                    found = [text.find(marker) for marker in CONTACT_MARKERS if marker in text]
                    contact_offset = min(found) if found else len(text)
                if not contacted and time.monotonic() - launched >= CONTACT_TIMEOUT:
                    raise startup_failure(
                        environment,
                        f"VPN server did not answer within {CONTACT_TIMEOUT} seconds (state {current[0] or 'unknown'})",
                        text, current[1], fallback="silent")
                time.sleep(0.2)
            raise startup_failure(
                environment,
                f"VPN daemon did not reach CONNECTED within {START_TIMEOUT} seconds (state {current[0] or 'unknown'})",
                since_contact(text), current[1], fallback="stalled" if contacted else "silent")
    finally:
        if control is not None:
            control.close()
        if not success:
            # sudo can still be preparing to exec OpenVPN. Its liveness must be
            # resolved before absence of an OpenVPN PID permits file cleanup.
            launcher_alive = False
            if child is not None and child.poll() is None:
                try:
                    child.wait(timeout=3)
                except (subprocess.TimeoutExpired, OSError):
                    launcher_alive = True
            # Even a failed launcher can leave a child. Identify it before cleanup.
            if owned is None and log is not None:
                try:
                    owned = manager.record_connection(environment, config, log=log)
                except (vpn.VpnError, OSError):
                    pass
            stopped = False
            if owned is not None:
                cleanup_control = None
                try:
                    # processes() also lists an approved NAVER app connection; only this daemon needs a stop.
                    if owned in manager.processes(owned):
                        cleanup_control = manager.management_control(owned)
                        manager.stop_connection(owned, cleanup_control)
                    else:
                        manager.cleanup_connection(owned)
                    stopped = True
                except (vpn.VpnError, OSError, EOFError):
                    print("ERROR: daemon cleanup could not be verified; ownership and private files retained; use --disconnect",
                          file=sys.stderr)
                finally:
                    if cleanup_control is not None:
                        cleanup_control.close()
            else:
                try:
                    # Only a managed daemon matching the pending record can be this start's; an app
                    # connection that processes() also lists is not, and must not keep its files.
                    stopped = (not launch_attempted or (child is not None and not launcher_alive
                               and not any(found.managed for found in manager.processes(manager.load_state()))))
                except (vpn.VpnError, OSError):
                    print("ERROR: daemon process inspection failed; private startup files retained", file=sys.stderr)
            if stopped:
                if intent is not None:
                    manager.cleanup_connection(intent)
                if token is None:
                    config.unlink(missing_ok=True)
                    if log is not None:
                        log.unlink(missing_ok=True)
            if launcher_alive:
                print("ERROR: launcher is still running; startup ownership and private files retained; no force kill attempted",
                      file=sys.stderr)
            elif launch_attempted and child is None:
                print("ERROR: launcher startup is uncertain; pending ownership and private files retained",
                      file=sys.stderr)
