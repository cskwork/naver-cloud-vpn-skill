"""Fill the NAVER Cloud VPN OTP from an SMS that iPhone Text Message Forwarding put on this Mac.

Reading ~/Library/Messages/chat.db needs Full Disk Access for the app running the command
(Terminal). Without it, or when no matching SMS arrives, the user types the OTP as before.
Only messages received after the OTP request are read, and their text is never printed.

When the SMS arrives on another Mac, name that Mac's Herdr machine (as `hc ls --all` shows it)
in ~/.config/naver-cloud-vpn/sms-host or NAVER_VPN_SMS_HOST. The messages are then read there
with `hc exec`, and that Mac needs Full Disk Access for Herdr Core instead.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import select
import shutil
import sqlite3
import subprocess
import sys
import termios
import time
from pathlib import Path
from typing import Callable, Iterator, TextIO

CHAT_DB = Path.home() / "Library/Messages/chat.db"
APPLE_EPOCH = 978307200  # chat.db dates count nanoseconds from 2001-01-01 UTC.
WAIT_SECONDS = 90
PROMPT_SECONDS = 180  # Typing window after the SMS wait; a forgotten prompt must not hold the switch lock.
STALE_SECONDS = 24 * 3600  # No SMS at all on this Mac for a day: Text Message Forwarding is likely off.
REQUIRED_WORD = "vpn"  # NAVER account login codes and other SMS do not mention VPN.
CODE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
SMS_HOST_FILE = Path.home() / ".config/naver-cloud-vpn/sms-host"
HOST_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
REMOTE_SECONDS = 10  # One hc exec round trip; a lost link must not freeze the OTP wait.
READY_SECONDS = 3  # vpn --status callers wait about 5 seconds in total.
REMOTE_SCRIPT = ('exec /usr/bin/sqlite3 -readonly -json -cmd ".timeout 1000" '
                 '"$HOME/Library/Messages/chat.db" "$1"')
HC_TIMED_OUT = 124  # hc exec exit code when --timeout ends the remote command.


class RemoteUnavailable(OSError):
    """The SMS Mac could not be reached or its messages could not be read."""

    def __init__(self, reason: str, *, timed_out: bool = False):
        super().__init__(reason)
        self.timed_out = timed_out


def sms_host() -> str | None:
    """Herdr machine that receives the SMS, or None to read this Mac's messages."""
    value = os.environ.get("NAVER_VPN_SMS_HOST")
    if value is None:
        try:
            value = SMS_HOST_FILE.read_text(encoding="utf-8")
        except (OSError, ValueError):
            return None
    value = value.strip()
    return value if HOST_NAME.fullmatch(value) else None


def hc_binary() -> str:
    return shutil.which("hc") or str(Path.home() / ".local/bin/hc")


def remote_query(host: str, query: str) -> list[dict]:
    """Rows of a read-only chat.db query run on `host` through Herdr; raises RemoteUnavailable."""
    command = [hc_binary(), "exec", "--on", host, "--timeout", str(REMOTE_SECONDS), "--",
               "/bin/sh", "-c", REMOTE_SCRIPT, "sh", query]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                timeout=REMOTE_SECONDS + 5, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise RemoteUnavailable(f"hc exec failed: {type(error).__name__}",
                                timed_out=isinstance(error, subprocess.TimeoutExpired)) from None
    output = result.stdout.strip()
    if result.returncode != 0:
        raise RemoteUnavailable(f"hc exec exit {result.returncode}",
                                timed_out=result.returncode == HC_TIMED_OUT)
    if not output:
        return []
    try:
        rows = json.loads(output)
    except ValueError:
        raise RemoteUnavailable("unexpected hc exec output") from None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise RemoteUnavailable("unexpected hc exec output")
    return rows


def remote_ready(host: str) -> bool:
    """True when Herdr lists `host` as connected, so its messages can be read now."""
    try:
        result = subprocess.run([hc_binary(), "ls", "--all"], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=READY_SECONDS, check=False)
        machines = json.loads(result.stdout).get("machines") or []
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        return False
    return any(isinstance(row, dict) and row.get("name") == host and row.get("state") == "connected"
               for row in machines)


def source_status() -> dict[str, object]:
    """Where the OTP SMS is read; `ready` is reported only for a remote Mac."""
    host = sms_host()
    if host is None:
        return {"source": "local"}
    return {"source": host, "ready": remote_ready(host)}


def message_text(text: object, body: object) -> str:
    """Plain text of a message; newer macOS keeps it only in the archived attributedBody."""
    if isinstance(text, str) and text:
        return text
    if not isinstance(body, (bytes, bytearray)):
        return ""
    data = bytes(body)
    start = data.find(b"NSString")
    plus = data.find(b"+", start) if start >= 0 else -1
    if 0 <= plus < len(data) - 1:
        index = plus + 1
        length = data[index]
        index += 1
        if length == 0x81:
            length = int.from_bytes(data[index:index + 2], "little")
            index += 2
        elif length == 0x82:
            length = int.from_bytes(data[index:index + 4], "little")
            index += 4
        decoded = data[index:index + length].decode("utf-8", "ignore")
        if decoded:
            return decoded
    return data.decode("utf-8", "ignore")


def find_code(since: float, database: Path | None = None) -> str | None:
    """Newest VPN one-time code received after `since` (Unix time); raises if unreadable."""
    threshold = int((since - APPLE_EPOCH) * 1_000_000_000)
    host = sms_host() if database is None else None
    if host is not None:
        rows = [(row.get("text"), bytes.fromhex(row.get("body") or ""))
                for row in remote_query(host, "SELECT text, hex(attributedBody) AS body FROM message "
                                        f"WHERE is_from_me = 0 AND date >= {threshold} ORDER BY date DESC LIMIT 20")]
        return code_in(rows)
    database = CHAT_DB if database is None else database
    connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=1)
    try:
        rows = connection.execute(
            "SELECT text, attributedBody FROM message WHERE is_from_me = 0 AND date >= ? "
            "ORDER BY date DESC LIMIT 20", (threshold,)).fetchall()
    finally:
        connection.close()
    return code_in(rows)


def code_in(rows: list[tuple[object, object]]) -> str | None:
    """First VPN one-time code in (text, attributedBody) rows, newest first."""
    for text, body in rows:
        content = message_text(text, body)
        if REQUIRED_WORD in content.lower() and (match := CODE.search(content)):
            return match.group(1)
    return None


def newest_incoming(database: Path | None = None) -> float | None:
    """Unix time of the newest SMS this Mac received (iMessage does not prove forwarding), or None."""
    host = sms_host() if database is None else None
    if host is not None:
        rows = remote_query(host, "SELECT max(date) AS date FROM message WHERE is_from_me = 0 AND service = 'SMS'")
        date = rows[0].get("date") if rows else None
        return None if date is None else float(date) / 1_000_000_000 + APPLE_EPOCH
    database = CHAT_DB if database is None else database
    connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=1)
    try:
        (date,) = connection.execute("SELECT max(date) FROM message WHERE is_from_me = 0 AND service = 'SMS'").fetchone()
    finally:
        connection.close()
    return None if date is None else date / 1_000_000_000 + APPLE_EPOCH


def warn_if_forwarding_stale(now: float) -> None:
    """Say why no SMS can arrive when this Mac has received nothing for a day."""
    with contextlib.suppress(sqlite3.Error, OSError, TypeError, ValueError):
        newest = newest_incoming()
        if newest is None or now - newest > STALE_SECONDS:
            last = "없음" if newest is None else time.strftime("%m-%d %H:%M", time.localtime(newest))
            where = sms_host() or "이 Mac"
            print(f"{where}에 최근 받은 문자가 없습니다(마지막 {last}). iPhone '설정 > 메시지 > 문자 메시지 전달'에서 "
                  f"{where}을(를) 켜야 자동 입력됩니다.", flush=True)


def timed_prompt(text: str, *, seconds: float = PROMPT_SECONDS, stream: TextIO | None = None) -> str:
    """Like getpass, but gives up after `seconds` so an unattended window releases the VPN lock."""
    source: TextIO = sys.stdin if stream is None else stream
    print(f"{text}", end="", flush=True)
    with no_echo(source):
        ready, _, _ = select.select([source], [], [], seconds)
        typed = source.readline().strip() if ready else ""
    print(flush=True)
    if not ready:
        print(f"OTP 입력 시간({int(seconds)}초)이 지나 연결을 취소했습니다. 다시 실행하세요.", flush=True)
    return typed


@contextlib.contextmanager
def no_echo(stream: TextIO) -> Iterator[None]:
    """Hide typed digits while waiting, the same way getpass does."""
    try:
        descriptor = stream.fileno()
        saved = termios.tcgetattr(descriptor)
    except (OSError, ValueError, termios.error):
        yield
        return
    quiet = list(saved)
    quiet[3] &= ~termios.ECHO
    termios.tcsetattr(descriptor, termios.TCSADRAIN, quiet)
    try:
        yield
    finally:
        termios.tcflush(descriptor, termios.TCIFLUSH)  # Drop digits typed without Enter.
        termios.tcsetattr(descriptor, termios.TCSADRAIN, saved)


def read_or_prompt(since: float, *, wait_seconds: float = WAIT_SECONDS, stream: TextIO | None = None,
                   prompt: Callable[[str], str] = timed_prompt,
                   clock: Callable[[], float] = time.monotonic) -> str:
    source: TextIO = sys.stdin if stream is None else stream
    try:
        code = find_code(since)
    except (sqlite3.Error, OSError) as error:
        if isinstance(error, RemoteUnavailable):
            reason = f"Herdr로 {sms_host()}의 문자를 읽지 못했습니다(연결 끊김이나 권한)"
        else:
            reason = ("터미널에 '전체 디스크 접근 권한'이 없습니다" if "authorization denied" in str(error)
                      or "unable to open" in str(error) else "메시지 DB를 읽지 못했습니다")
        print(f"SMS 자동 입력 불가: {reason}. OTP를 직접 입력하세요.", flush=True)
        return prompt("OTP: ")
    warn_if_forwarding_stale(time.time())
    print(f"SMS 인증번호를 기다립니다(최대 {int(wait_seconds)}초). 직접 입력하려면 OTP를 치고 Enter를 누르세요.",
          flush=True)
    deadline = clock() + wait_seconds
    polling = True
    with no_echo(source):
        while code is None and clock() < deadline:
            ready, _, _ = select.select([source], [], [], 1.0)
            if ready:
                typed = source.readline().strip()
                print(flush=True)
                if typed:
                    return typed
                break
            if not polling:
                continue
            try:
                code = find_code(since)
            except RemoteUnavailable as error:
                # A hung link blocks each poll for the hc timeout; keep the typing window
                # responsive and stop asking that Mac. A quick failure is retried next second.
                if error.timed_out:
                    polling = False
                    print(f"{sms_host()}의 응답이 없어 문자 자동 입력을 멈췄습니다. OTP를 직접 입력하세요.", flush=True)
            except (sqlite3.Error, OSError):
                pass
    if code is not None:
        print("SMS 인증번호를 자동으로 넣었습니다.", flush=True)
        return code
    if clock() >= deadline:
        print("SMS 인증번호를 찾지 못했습니다. OTP를 직접 입력하세요.", flush=True)
    return prompt("OTP: ")
