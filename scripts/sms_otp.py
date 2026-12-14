"""Fill the NAVER Cloud VPN OTP from an SMS that iPhone Text Message Forwarding put on this Mac.

Reading ~/Library/Messages/chat.db needs Full Disk Access for the app running the command
(Terminal). Without it, or when no matching SMS arrives, the user types the OTP as before.
Only messages received after the OTP request are read, and their text is never printed.
"""

from __future__ import annotations

import contextlib
import getpass
import re
import select
import sqlite3
import sys
import termios
import time
from pathlib import Path
from typing import Callable, Iterator, TextIO

CHAT_DB = Path.home() / "Library/Messages/chat.db"
APPLE_EPOCH = 978307200  # chat.db dates count nanoseconds from 2001-01-01 UTC.
WAIT_SECONDS = 90
REQUIRED_WORD = "vpn"  # NAVER account login codes and other SMS do not mention VPN.
CODE = re.compile(r"(?<!\d)(\d{6})(?!\d)")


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
    database = CHAT_DB if database is None else database
    threshold = int((since - APPLE_EPOCH) * 1_000_000_000)
    connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=1)
    try:
        rows = connection.execute(
            "SELECT text, attributedBody FROM message WHERE is_from_me = 0 AND date >= ? "
            "ORDER BY date DESC LIMIT 20", (threshold,)).fetchall()
    finally:
        connection.close()
    for text, body in rows:
        content = message_text(text, body)
        if REQUIRED_WORD in content.lower() and (match := CODE.search(content)):
            return match.group(1)
    return None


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
                   prompt: Callable[[str], str] = getpass.getpass,
                   clock: Callable[[], float] = time.monotonic) -> str:
    source: TextIO = sys.stdin if stream is None else stream
    try:
        code = find_code(since)
    except (sqlite3.Error, OSError) as error:
        reason = ("터미널에 '전체 디스크 접근 권한'이 없습니다" if "authorization denied" in str(error)
                  or "unable to open" in str(error) else "메시지 DB를 읽지 못했습니다")
        print(f"SMS 자동 입력 불가: {reason}. OTP를 직접 입력하세요.", flush=True)
        return prompt("OTP: ")
    print(f"SMS 인증번호를 기다립니다(최대 {int(wait_seconds)}초). 직접 입력하려면 OTP를 치고 Enter를 누르세요.",
          flush=True)
    deadline = clock() + wait_seconds
    with no_echo(source):
        while code is None and clock() < deadline:
            ready, _, _ = select.select([source], [], [], 1.0)
            if ready:
                typed = source.readline().strip()
                print(flush=True)
                if typed:
                    return typed
                break
            with contextlib.suppress(sqlite3.Error, OSError):
                code = find_code(since)
    if code is not None:
        print("SMS 인증번호를 자동으로 넣었습니다.", flush=True)
        return code
    if clock() >= deadline:
        print("SMS 인증번호를 찾지 못했습니다. OTP를 직접 입력하세요.", flush=True)
    return prompt("OTP: ")
