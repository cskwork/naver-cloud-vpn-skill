from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import sms_otp


def archived(text: str) -> bytes:
    """A typedstream attributedBody like the one Messages stores when `text` is NULL."""
    encoded = text.encode("utf-8")
    length = bytes([len(encoded)]) if len(encoded) < 0x80 else b"\x81" + len(encoded).to_bytes(2, "little")
    return (b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08"
            b"NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+" + length + encoded
            + b"\x86\x84\x02iI\x01\x0c\x92\x84\x84\x84\x0cNSDictionary\x00")


class SmsOtpTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "chat.db"
        with sqlite3.connect(self.database) as connection:
            connection.execute("CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, "
                               "attributedBody BLOB, date INTEGER, is_from_me INTEGER, service TEXT DEFAULT 'SMS')")
        self.since = time.time() - 60
        patch = mock.patch.object(sms_otp, "CHAT_DB", self.database)
        patch.start()
        self.addCleanup(patch.stop)
        # Tests read this Mac's messages unless a test names an SMS Mac itself.
        host_file = mock.patch.object(sms_otp, "SMS_HOST_FILE", Path(self.temporary.name) / "sms-host")
        host_file.start()
        self.addCleanup(host_file.stop)
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("NAVER_VPN_SMS_HOST", None)

    def add(self, *, text=None, body=None, offset=10.0, from_me=0, service="SMS"):
        date = int((self.since + offset - sms_otp.APPLE_EPOCH) * 1_000_000_000)
        with sqlite3.connect(self.database) as connection:
            connection.execute("INSERT INTO message (text, attributedBody, date, is_from_me, service) "
                               "VALUES (?, ?, ?, ?, ?)", (text, body, date, from_me, service))

    def stream(self, typed: str = ""):
        read, write = os.pipe()
        os.write(write, typed.encode())
        os.close(write) if typed else self.addCleanup(os.close, write)
        handle = os.fdopen(read, "r")
        self.addCleanup(handle.close)
        return handle

    def test_newest_naver_code_is_read_from_text_or_archived_body(self):
        self.add(text="[네이버 클라우드] SSL VPN 인증번호 [111111]", offset=-30)  # Before the request.
        self.add(text="NAVER Cloud VPN 222222", offset=5, from_me=1)          # Sent by this Mac.
        self.add(text="[은행] 인증번호 333333", offset=6)                       # Not a VPN message.
        self.add(text="NAVER Cloud SSL VPN OTP 444444", offset=7)
        self.add(body=archived("[네이버 클라우드 플랫폼] SSL VPN 인증번호 [555555]입니다."), offset=8)
        self.add(text="[네이버] 로그인 인증번호 [666666]", offset=9)                 # Not a VPN code.
        self.assertEqual(sms_otp.find_code(self.since), "555555")

    def test_long_archived_body_uses_two_byte_length(self):
        text = "[네이버 클라우드 플랫폼] " + "안내 " * 40 + "SSL VPN 인증번호 [123456]"
        self.assertEqual(sms_otp.message_text(None, archived(text)), text)

    def test_unreadable_messages_fall_back_to_typing(self):
        prompt = mock.Mock(return_value="654321")
        with mock.patch.object(sms_otp, "CHAT_DB", Path(self.temporary.name) / "missing" / "chat.db"), \
             mock.patch("builtins.print"):
            self.assertEqual(sms_otp.read_or_prompt(self.since, stream=self.stream(), prompt=prompt), "654321")
        prompt.assert_called_once_with("OTP: ")

    def test_arriving_sms_is_used_without_prompt(self):
        self.add(text="NAVER Cloud VPN 인증번호 777777")
        prompt = mock.Mock(side_effect=AssertionError("prompted"))
        with mock.patch("builtins.print"):
            self.assertEqual(sms_otp.read_or_prompt(self.since, stream=self.stream(), prompt=prompt), "777777")

    def test_typed_code_wins_and_empty_enter_or_timeout_prompts(self):
        prompt = mock.Mock(return_value="999999")
        with mock.patch("builtins.print"):
            self.assertEqual(sms_otp.read_or_prompt(self.since, stream=self.stream("888888\n"), prompt=prompt),
                             "888888")
            prompt.assert_not_called()
            self.assertEqual(sms_otp.read_or_prompt(self.since, stream=self.stream("\n"), prompt=prompt), "999999")
            self.assertEqual(sms_otp.read_or_prompt(self.since, wait_seconds=0, stream=self.stream(),
                                                    prompt=prompt), "999999")
        self.assertEqual(prompt.call_count, 2)

    def test_unattended_prompt_gives_up_and_typed_prompt_returns_code(self):
        with mock.patch("builtins.print"):
            self.assertEqual(sms_otp.timed_prompt("OTP: ", seconds=0.05, stream=self.stream()), "")
            self.assertEqual(sms_otp.timed_prompt("OTP: ", seconds=1, stream=self.stream("123456\n")), "123456")

    def test_stale_forwarding_is_reported(self):
        self.add(text="old", offset=-3 * 86400)
        self.add(text="imessage", offset=0, service="iMessage")  # iMessage does not prove SMS forwarding.
        with mock.patch("builtins.print") as printed:
            sms_otp.warn_if_forwarding_stale(time.time())
        self.assertIn("문자 메시지 전달", printed.call_args.args[0])
        self.add(text="recent", offset=0)
        with mock.patch("builtins.print") as printed:
            sms_otp.warn_if_forwarding_stale(time.time())
        printed.assert_not_called()



def completed(stdout="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr="")


class RemoteSmsTests(unittest.TestCase):
    """The SMS arrives on another Mac and is read there through `hc exec`."""

    stream = SmsOtpTests.stream

    def setUp(self):
        SmsOtpTests.setUp(self)
        sms_otp.SMS_HOST_FILE.write_text("macbookpro\n", encoding="utf-8")

    def test_host_comes_from_environment_first_then_file_and_bad_names_are_ignored(self):
        self.assertEqual(sms_otp.sms_host(), "macbookpro")
        os.environ["NAVER_VPN_SMS_HOST"] = "studio"
        self.assertEqual(sms_otp.sms_host(), "studio")
        os.environ["NAVER_VPN_SMS_HOST"] = "-x; rm"
        self.assertIsNone(sms_otp.sms_host())

    def test_code_is_read_on_the_sms_mac_from_text_or_archived_body(self):
        rows = [{"text": "[은행] 인증번호 333333", "body": ""},
                {"text": None, "body": archived("[네이버 클라우드 플랫폼] SSL VPN 인증번호 [555555]").hex()}]
        with mock.patch.object(sms_otp.subprocess, "run", return_value=completed(json.dumps(rows))) as run:
            self.assertEqual(sms_otp.find_code(self.since), "555555")
        command = run.call_args.args[0]
        self.assertEqual(command[1:6], ["exec", "--on", "macbookpro", "--timeout", "10"])
        self.assertEqual(command[command.index("--") + 1:command.index("--") + 3], ["/bin/sh", "-c"])
        threshold = int((self.since - sms_otp.APPLE_EPOCH) * 1_000_000_000)
        self.assertIn(f"date >= {threshold}", command[-1])

    def test_no_rows_means_no_code_yet(self):
        with mock.patch.object(sms_otp.subprocess, "run", return_value=completed("")):
            self.assertIsNone(sms_otp.find_code(self.since))

    def test_unreachable_sms_mac_falls_back_to_typing(self):
        prompt = mock.Mock(return_value="654321")
        failed = completed('{"error":{"kind":"unavailable"}}', returncode=1)
        with mock.patch.object(sms_otp.subprocess, "run", return_value=failed), \
             mock.patch("builtins.print") as printed:
            self.assertEqual(sms_otp.read_or_prompt(self.since, stream=self.stream(), prompt=prompt), "654321")
        prompt.assert_called_once_with("OTP: ")
        self.assertIn("macbookpro", printed.call_args_list[0].args[0])

    def test_sms_arriving_on_the_sms_mac_is_used_without_prompt(self):
        answers = [completed(""), completed(json.dumps([{"date": 1}])),
                   completed(json.dumps([{"text": "NAVER Cloud VPN 인증번호 777777", "body": None}]))]
        prompt = mock.Mock(side_effect=AssertionError("prompted"))
        with mock.patch.object(sms_otp.subprocess, "run", side_effect=answers), mock.patch("builtins.print"):
            self.assertEqual(sms_otp.read_or_prompt(self.since, stream=self.stream(), prompt=prompt), "777777")

    def test_link_lost_during_wait_stops_remote_polling(self):
        answers = [completed(""), completed(json.dumps([{"date": 1}])), completed("", returncode=124)]
        prompt = mock.Mock(return_value="123456")
        with mock.patch.object(sms_otp.subprocess, "run", side_effect=answers) as run, \
             mock.patch("builtins.print") as printed:
            self.assertEqual(sms_otp.read_or_prompt(self.since, wait_seconds=2.5, stream=self.stream(),
                                                    prompt=prompt), "123456")
        self.assertEqual(run.call_count, 3)
        self.assertTrue(any("자동 입력을 멈췄습니다" in call.args[0] for call in printed.call_args_list))

    def test_quick_failure_during_wait_is_retried(self):
        answers = [completed(""), completed(json.dumps([{"date": 1}])), completed("", returncode=1),
                   completed(json.dumps([{"text": "NAVER Cloud VPN 인증번호 777777", "body": None}]))]
        prompt = mock.Mock(side_effect=AssertionError("prompted"))
        with mock.patch.object(sms_otp.subprocess, "run", side_effect=answers), mock.patch("builtins.print"):
            self.assertEqual(sms_otp.read_or_prompt(self.since, wait_seconds=5, stream=self.stream(),
                                                    prompt=prompt), "777777")

    def test_unreadable_host_file_means_no_sms_mac(self):
        sms_otp.SMS_HOST_FILE.write_bytes(b"\xff\xfe")
        self.assertIsNone(sms_otp.sms_host())

    def test_status_reports_whether_the_sms_mac_is_connected(self):
        listing = {"machines": [{"name": "macbookpro", "state": "connected"},
                                {"name": "studio", "state": "needs_login"}]}
        with mock.patch.object(sms_otp.subprocess, "run", return_value=completed(json.dumps(listing))):
            self.assertEqual(sms_otp.source_status(), {"source": "macbookpro", "ready": True})
            os.environ["NAVER_VPN_SMS_HOST"] = "studio"
            self.assertEqual(sms_otp.source_status(), {"source": "studio", "ready": False})
        with mock.patch.object(sms_otp.subprocess, "run", side_effect=OSError("no hc")):
            self.assertEqual(sms_otp.source_status()["ready"], False)
        sms_otp.SMS_HOST_FILE.unlink()
        os.environ.pop("NAVER_VPN_SMS_HOST")
        self.assertEqual(sms_otp.source_status(), {"source": "local"})


if __name__ == "__main__":
    unittest.main()
