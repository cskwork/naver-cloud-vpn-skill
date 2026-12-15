"""Bounded startup failure: offline, with a fake clock, synthetic logs and mocked processes.

Nothing here starts OpenVPN, opens a network socket, runs sudo, or reads real credentials:
the launcher, process table, management connection, stop, authentication API and OTP reader are
mocks, private paths point into a TemporaryDirectory, and the only socket is an in-process pair.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field, replace
import io
from types import SimpleNamespace
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import typing
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import naver_vpn as core
import vpn as manager
import vpn_daemon as daemon
from test_naver_vpn import SAFE_PROFILE

SECRET = "synthetic-secret-canary"
OTP = "654321"
LOG_CANARY = "synthetic-log-line-canary"
REFUSED = "TCP: connect to [AF_INET]192.0.2.1:12361 failed: Connection refused\n"
TIMED_OUT = "TCP: connect to [AF_INET]192.0.2.1:12361 failed: Operation timed out\n"
ANSWERED = "TLS: Initial packet from [AF_INET]192.0.2.1:12361\n"
DONE = "Initialization Sequence Completed\n"
NO_ANSWER = "응답하지 않았습니다"
STALLED = "끝나지 않았습니다"


@dataclass
class Scenario:
    """Daemon behaviour as a function of seconds since the launcher returned."""
    log: typing.Callable[[float], str | bytes] = lambda t: ""
    state: typing.Callable[[float], tuple[str, str]] = lambda t: ("CONNECTING", "")
    alive: typing.Callable[[float], bool] = lambda t: True
    connected: typing.Callable[[float], bool] = lambda t: False
    identified: typing.Callable[[float], bool] = lambda t: True
    management_error: typing.Callable[[float], type[BaseException] | None] = lambda t: None
    # Other approved OpenVPN processes that processes() also lists, e.g. a NAVER app connection.
    others: typing.Callable[[float], list] = lambda t: []


@dataclass
class Run:
    code: int | None = None
    error: BaseException | None = None
    failed_after: float = -1.0
    stdout: str = ""
    stderr: str = ""
    launches: int = 0
    stops: list = field(default_factory=list)
    paths: dict = field(default_factory=dict)
    management_opened: int = 0
    management_closed: int = 0
    auth_calls: int = 0
    otp_calls: int = 0


class FakeClock:
    def __init__(self, tick):
        self.now = 5000.0
        self.tick = tick

    def monotonic(self):
        return self.now

    def time(self):
        return 1_800_000_000.0 + self.now

    def sleep(self, seconds):
        self.now += seconds
        self.tick()


class FastFailTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        for patch in (
            mock.patch.object(core, "RUNTIME_DIR", self.root / "runtime"),
            mock.patch.object(manager, "CONFIG_DIR", self.root / "config"),
            mock.patch.object(manager, "STATE_FILE", self.root / "config/connection.json"),
            mock.patch.object(core, "root_helper_ready", return_value=False),
            mock.patch.object(daemon.sms_otp, "CHAT_DB", self.root / "missing-chat.db"),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.profile = core.parse_profile_text(SAFE_PROFILE, Path("vpn2361.ovpn"))
        self.credentials = core.Credentials("vpn2361", "synthetic-user", SECRET)

    def start(self, scenario: Scenario, *, otp_required=True, otp_delay=0.0, prepared=False,
              launcher_code=0) -> Run:
        run = Run()
        launch_time: list[float | None] = [None]
        stopped = [False]

        def elapsed():
            return 0.0 if launch_time[0] is None else clock.now - launch_time[0]

        def write_log():
            if "log" in run.paths and launch_time[0] is not None:
                content = scenario.log(elapsed())
                if isinstance(content, bytes):
                    run.paths["log"].write_bytes(content)
                else:
                    run.paths["log"].write_text(content)

        clock = FakeClock(write_log)

        def popen(command, **_kwargs):
            run.launches += 1
            for name, option in (("auth", "--auth-user-pass"), ("config", "--config"), ("log", "--log")):
                run.paths[name] = Path(command[command.index(option) + 1])
            self.assertNotIn(SECRET, " ".join(command))
            launch_time[0] = clock.now
            write_log()
            return mock.Mock(pid=12345, wait=mock.Mock(return_value=launcher_code),
                             poll=mock.Mock(return_value=launcher_code))

        def alive():
            return launcher_code == 0 and not stopped[0] and scenario.alive(elapsed())

        def record(_environment, _config, **_kwargs):
            if not (alive() and scenario.identified(elapsed())):
                raise core.RuntimeSafetyError("new OpenVPN process could not be identified")
            owned = replace(manager.load_state(), pid=4321, started="Mon Oct 12 10:00:00 2026")
            manager.save_state(owned)
            return owned

        class Control:
            def __init__(self):
                run.management_opened += 1

            def _guard(self):
                failure = scenario.management_error(elapsed())
                if failure is not None:
                    raise failure()

            def connected(self):
                self._guard()
                return scenario.connected(elapsed())

            def state(self):
                self._guard()
                return scenario.state(elapsed())

            def verify_pid(self, pid):
                assert pid == 4321

            def close(self):
                run.management_closed += 1

        def stop(owned, _control):
            run.stops.append(elapsed())
            stopped[0] = True
            manager.cleanup_connection(owned)

        def read_otp(_since):
            clock.now += otp_delay  # A slow SMS or a slow typist: before CONNECTING.
            return OTP

        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(core, "authenticate", return_value=core.AuthResult(otp_required)) as auth, \
             mock.patch.object(core, "collect_metadata", return_value=object()), \
             mock.patch.object(daemon.sms_otp, "read_or_prompt", side_effect=read_otp) as otp, \
             mock.patch.object(manager, "require_terminal"), \
             mock.patch.object(daemon, "time", clock), \
             mock.patch.object(subprocess, "Popen", side_effect=popen), \
             mock.patch.object(manager, "capture", return_value="launcher-start"), \
             mock.patch.object(manager, "record_connection", side_effect=record), \
             mock.patch.object(manager, "processes",
                               side_effect=lambda state: ([state] if alive() else []) + scenario.others(elapsed())), \
             mock.patch.object(manager, "management_control", side_effect=lambda _owned: Control()), \
             mock.patch.object(daemon, "management_state", side_effect=lambda control: control.state()), \
             mock.patch.object(manager, "stop_connection", side_effect=stop), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            arguments = (core.AuthResult(otp_required), OTP if otp_required else SECRET) if prepared else None
            try:
                run.code = daemon.connect_daemon("dev", self.credentials, self.profile, "1.1.3", manager, arguments)
            except core.VpnError as error:
                run.error = error
                run.failed_after = elapsed()
            run.auth_calls, run.otp_calls = auth.call_count, otp.call_count
        run.stdout, run.stderr = output.getvalue(), errors.getvalue()
        for text in (run.stdout, run.stderr, str(run.error or "")):
            self.assertNotIn(SECRET, text)
            self.assertNotIn(OTP, text)
            self.assertNotIn(LOG_CANARY, text)
        return run

    def fresh(self):
        self.setUp()  # New private directories for another run inside one test.

    def assert_cleaned(self, run: Run):
        self.assertFalse(run.paths["auth"].exists(), "OTP file must not outlive a failed start")
        self.assertFalse(run.paths["config"].exists())
        self.assertFalse(run.paths["log"].exists())
        self.assertIsNone(manager.load_state())
        self.assertEqual(run.management_opened, run.management_closed, "management sockets left open")
        self.assertNotIn("ERROR", run.stderr)

    # --- success paths are kept ----------------------------------------------------------

    def test_normal_connection_reports_states_with_elapsed_time_then_connected(self):
        def state(t):
            return ("WAIT", "") if t < 1 else ("AUTH", "") if t < 3 else ("GET_CONFIG", "") if t < 5 else ("CONNECTED", "SUCCESS")
        run = self.start(Scenario(log=lambda t: LOG_CANARY + "\n" + (DONE if t >= 6 else ""),
                                  state=state, connected=lambda t: t >= 5))
        self.assertEqual(run.code, 0)
        self.assertIsNone(run.error)
        self.assertEqual(run.launches, 1)
        self.assertEqual(run.stops, [])
        self.assertRegex(run.stdout, r"STATE AUTH \(\+1\.\ds\)")
        self.assertIn("CONNECTED dev daemon", run.stdout)
        self.assertNotIn("STATE CONNECTED", run.stdout, "only the verified final line may say CONNECTED")
        self.assertEqual(manager.load_state().pid, 4321)

    def test_third_tcp_attempt_answering_near_forty_seconds_still_connects(self):
        # connect-timeout 10 x connect-retry-max 3 with 5 s waits: the last attempt can answer near 40 s.
        run = self.start(Scenario(
            log=lambda t: TIMED_OUT * min(2, int(t // 15)) + (ANSWERED if t >= 41 else "") + (DONE if t >= 85 else ""),
            state=lambda t: ("TCP_CONNECT", "") if t < 41 else ("AUTH", ""),
            connected=lambda t: t >= 85))
        self.assertEqual(run.code, 0, run.error)
        self.assertEqual(run.stops, [])

    def test_contact_seen_only_in_log_counts_while_management_times_out(self):
        run = self.start(Scenario(
            log=lambda t: (ANSWERED if t >= 2 else "") + (DONE if t >= 60 else ""),
            state=lambda t: ("WAIT", ""), connected=lambda t: t >= 60,
            management_error=lambda t: TimeoutError if t < 59 else None))
        self.assertEqual(run.code, 0, run.error)

    def test_late_identification_within_limit_still_connects(self):
        run = self.start(Scenario(log=lambda t: DONE if t >= 12 else "",
                                  state=lambda t: ("AUTH", ""), connected=lambda t: t >= 12,
                                  identified=lambda t: t >= 8))
        self.assertEqual(run.code, 0, run.error)

    def test_pushed_option_warning_does_not_break_or_mislabel_a_connection(self):
        push = "Options error: Unrecognized option or missing parameter(s) in [PUSH-OPTIONS]:1: block-outside-dns\n"
        run = self.start(Scenario(log=lambda t: ANSWERED + push + (DONE if t >= 5 else ""),
                                  state=lambda t: ("GET_CONFIG", ""), connected=lambda t: t >= 5))
        self.assertEqual(run.code, 0, run.error)
        self.fresh()
        run = self.start(Scenario(log=lambda t: ANSWERED + push, state=lambda t: ("GET_CONFIG", "")))
        self.assertIn(STALLED, str(run.error))
        self.assertNotIn("install.sh", str(run.error))

    def test_otp_wait_is_not_counted_against_startup_limits(self):
        # Five minutes at the OTP prompt happen before CONNECTING and must not expire the start.
        run = self.start(Scenario(log=lambda t: DONE if t >= 4 else "",
                                  state=lambda t: ("AUTH", "") if t < 4 else ("CONNECTED", "SUCCESS"),
                                  connected=lambda t: t >= 4), otp_delay=300)
        self.assertEqual(run.code, 0, run.error)
        self.assertEqual(run.otp_calls, 1)

    # --- authentication rejection --------------------------------------------------------

    def auth_failure_cases(self):
        exits_with_log = Scenario(log=lambda t: LOG_CANARY + "\n" + ANSWERED + (
                                      "AUTH: Received control message: AUTH_FAILED\n"
                                      "SIGTERM[soft,auth-failure] received, process exiting\n" if t >= 3 else ""),
                                  state=lambda t: ("AUTH", ""), alive=lambda t: t < 3)
        reason_then_exit = Scenario(state=lambda t: ("AUTH", "") if t < 3 else ("EXITING", "auth-failure"),
                                    alive=lambda t: t < 4)
        return {"log then exit": exits_with_log, "management reason, exits a second later": reason_then_exit}

    def test_auth_failure_is_prompt_generic_never_retried_and_cleaned(self):
        messages = set()
        for name, scenario in self.auth_failure_cases().items():
            for otp_required in (True, False):
                for prepared in (False, True):
                    with self.subTest(case=name, otp_required=otp_required, prepared=prepared):
                        self.fresh()
                        run = self.start(scenario, otp_required=otp_required, prepared=prepared)
                        self.assertIsInstance(run.error, core.ApiError)
                        self.assertLess(run.failed_after, 5, "a rejection must not wait for a startup limit")
                        self.assertEqual(run.launches, 1, "a rejected login must never be retried automatically")
                        self.assertEqual(run.auth_calls, 0 if prepared else 1)
                        self.assertEqual(run.otp_calls, 1 if otp_required and not prepared else 0)
                        self.assertEqual(run.stops, [], "OpenVPN exits by itself; no racing stop")
                        self.assert_cleaned(run)
                        messages.add(str(run.error))
        self.assertEqual(len(messages), 1, "OTP use must not change what is claimed about the cause")

    def test_auth_message_claims_no_cause_and_points_to_setup_in_cli_order(self):
        message = str(self.start(self.auth_failure_cases()["log then exit"]).error)
        self.assertIn("거부 사유는 확인되지 않습니다", message)
        self.assertIn("자동으로 다시 시도하지 않았습니다", message)
        self.assertIn("vpn dev --setup", message)
        for claim in ("OTP를 거부", "비밀번호를 거부", "어느 값", "통과", "가능성이 큽니다", "틀렸"):
            self.assertNotIn(claim, message)

    def test_rejected_daemon_that_does_not_exit_is_stopped_after_the_wait(self):
        run = self.start(Scenario(state=lambda t: ("AUTH", "") if t < 3 else ("EXITING", "auth-failure")))
        self.assertIsInstance(run.error, core.ApiError)
        self.assertEqual(len(run.stops), 1, "a daemon still running after the wait is stopped gracefully")
        self.assertGreaterEqual(run.stops[0], 3 + daemon.AUTH_EXIT_WAIT)
        self.assert_cleaned(run)

    def test_other_approved_vpn_processes_neither_hold_nor_block_cleanup_of_a_rejected_start(self):
        # A NAVER app connection that processes() also lists must not hold a rejected start for the whole wait,
        # nor be taken for this start's daemon at cleanup, whether or not the daemon was identified yet.
        app = SimpleNamespace(managed=False)
        cases = {
            "identified": Scenario(log=lambda t: ANSWERED + ("AUTH_FAILED\n" if t >= 3 else ""),
                                   state=lambda t: ("AUTH", ""), alive=lambda t: t < 3,
                                   others=lambda t: [app] if t >= 3 else []),
            "not identified": Scenario(log=lambda t: "AUTH_FAILED\n" if t >= 1 else "",
                                       identified=lambda t: False, alive=lambda t: t < 1.5,
                                       others=lambda t: [app] if t >= 1 else []),
        }
        for name, scenario in cases.items():
            with self.subTest(case=name):
                self.fresh()
                run = self.start(scenario)
                self.assertIsInstance(run.error, core.ApiError)
                self.assertLess(run.failed_after, 3.5)
                self.assertEqual(run.stops, [], "the app connection is not this start's daemon")
                self.assert_cleaned(run)

    def test_rejection_before_identification_waits_for_the_daemon_to_exit(self):
        # Seen before the daemon was identified: wait on the pending record, so cleanup does not race the exit.
        run = self.start(Scenario(log=lambda t: "AUTH_FAILED\n" if t >= 1 else "",
                                  identified=lambda t: False, alive=lambda t: t < 3))
        self.assertIsInstance(run.error, core.ApiError)
        self.assertGreaterEqual(run.failed_after, 3)
        self.assertLess(run.failed_after, 1 + daemon.AUTH_EXIT_WAIT)
        self.assertEqual(run.stops, [])
        self.assert_cleaned(run)

    # --- other failures: bounded, explained, never borrowing the authentication message --

    def test_non_auth_failures_are_not_misclassified_with_or_without_otp(self):
        cases = {
            "tls exit": (Scenario(log=lambda t: "TLS Error: TLS handshake failed\n" if t >= 2 else "",
                                  state=lambda t: ("WAIT", ""), alive=lambda t: t < 2), "TLS 협상"),
            "retries exhausted": (Scenario(log=lambda t: TIMED_OUT * min(3, int(t // 13)) + (
                                               "All connections have been connect-retry-max (3) times unsuccessful, "
                                               "exiting\n" if t >= 40 else ""),
                                           state=lambda t: ("TCP_CONNECT", ""), alive=lambda t: t < 40),
                                  "연결하지 못했습니다"),
            "refused until the limit": (Scenario(log=lambda t: REFUSED * int(t // 5),
                                                 state=lambda t: ("TCP_CONNECT", "")), "연결하지 못했습니다"),
            "restart reason": (Scenario(state=lambda t: ("RECONNECTING", "tls-error") if t >= 1 else ("WAIT", ""),
                                        alive=lambda t: t < 6), "TLS 협상"),
            "benign auth words": (Scenario(log=lambda t: "WARNING: --auth-nocache with --auth-user-pass\n"
                                                         "AUTH_PENDING received\n",
                                           state=lambda t: ("WAIT", "")), NO_ANSWER),
        }
        for name, (scenario, guidance) in cases.items():
            for otp_required in (True, False):
                with self.subTest(case=name, otp_required=otp_required):
                    self.fresh()
                    run = self.start(scenario, otp_required=otp_required)
                    self.assertIsInstance(run.error, core.RuntimeSafetyError)
                    self.assertNotIsInstance(run.error, core.ApiError)
                    self.assertNotIn("AUTH_FAILED", str(run.error))
                    self.assertNotIn("--setup", str(run.error))
                    self.assertIn(guidance, str(run.error))
                    self.assertEqual(run.launches, 1)
                    self.assert_cleaned(run)

    def test_retries_exhausted_by_openvpn_are_reported_when_it_exits(self):
        run = self.start(Scenario(log=lambda t: TIMED_OUT * min(3, int(t // 13)) + (
                                      "All connections have been connect-retry-max (3) times unsuccessful, exiting\n"
                                      if t >= 40 else ""),
                                  state=lambda t: ("TCP_CONNECT", ""), alive=lambda t: t < 40))
        self.assertIn("OpenVPN daemon exited before connecting", str(run.error))
        self.assertLess(run.failed_after, 41)

    def test_failure_cause_table(self):
        table = [
            ("", "", None),
            (DONE, "SUCCESS", None),
            ("--auth-nocache\nauth-user-pass\nAUTH_PENDING", "", None),
            ("AUTH: Received control message: AUTH_FAILED", "", "auth"),
            ("", "auth-failure", "auth"),
            ("TLS Error: TLS key negotiation failed to occur within 60 seconds", "", "tls"),
            ("", "tls-error", "tls"),
            ("", "connection-reset", "network"),
            ("RESOLVE: Cannot resolve host address: x", "", "resolve"),
            ("Connection reset\nCannot open TUN/TAP dev /dev/utun", "", "fatal"),  # The latest cause wins.
            ("Cannot open TUN/TAP dev\nConnection refused", "", "network"),
            ("Cannot open TUN/TAP dev", "tls-error", "fatal"),  # The log beats a possibly stale reason.
            ("Exiting due to fatal error", "", "fatal"),
            ("TLS Error\nExiting due to fatal error", "", "tls"),  # A specific cause beats the generic exit line.
            ("Options error: Unrecognized option [PUSH-OPTIONS]:1: block-outside-dns", "", None),
            ("Options error: --foo is not a known option", "", "fatal"),
            ("All connections have been connect-retry-max (3) times unsuccessful, exiting", "", "network"),
            ("Opened utun device utun4", "", None),
        ]
        for text, reason, expected in table:
            with self.subTest(text=text, reason=reason):
                self.assertEqual(daemon.failure_cause(text, reason), expected)

    def test_silent_server_fails_at_contact_limit_and_stops_daemon(self):
        run = self.start(Scenario(state=lambda t: ("WAIT", "")))
        self.assertIsInstance(run.error, core.RuntimeSafetyError)
        self.assertIn(f"did not answer within {daemon.CONTACT_TIMEOUT} seconds (state WAIT)", str(run.error))
        self.assertIn(NO_ANSWER, str(run.error))
        self.assertGreaterEqual(run.failed_after, daemon.CONTACT_TIMEOUT)
        self.assertLess(run.failed_after, daemon.CONTACT_TIMEOUT + 1)
        self.assertLess(daemon.CONTACT_TIMEOUT, daemon.START_TIMEOUT)
        self.assertEqual(len(run.stops), 1)
        self.assert_cleaned(run)

    def test_answered_then_stalled_is_not_blamed_on_earlier_refusals(self):
        run = self.start(Scenario(log=lambda t: REFUSED * min(2, int(t // 5)) + (ANSWERED if t >= 12 else ""),
                                  state=lambda t: ("TCP_CONNECT", "") if t < 12 else ("AUTH", "")))
        self.assertIn(f"did not reach CONNECTED within {daemon.START_TIMEOUT} seconds (state AUTH)", str(run.error))
        self.assertIn(STALLED, str(run.error))
        self.assertNotIn("연결하지 못했습니다", str(run.error))
        self.assertLess(run.failed_after, daemon.START_TIMEOUT + 1)
        self.assertEqual(len(run.stops), 1)
        self.assert_cleaned(run)

    def test_reason_seen_before_management_was_lost_does_not_override_the_log(self):
        run = self.start(Scenario(
            log=lambda t: ANSWERED + ("Cannot open TUN/TAP dev /dev/utun: synthetic\n" if t >= 5 else ""),
            state=lambda t: ("RECONNECTING", "tls-error") if t < 3 else ("ASSIGN_IP", ""),
            management_error=lambda t: EOFError if t >= 3 else None, alive=lambda t: t < 5))
        self.assertIn("설정 또는 가상 네트워크 장치", str(run.error))
        self.assertNotIn("TLS 협상", str(run.error))

    def test_daemon_gone_before_identification_fails_fast_with_cause(self):
        run = self.start(Scenario(log=lambda t: "Options error: synthetic\nExiting due to fatal error\n",
                                  alive=lambda t: False))
        self.assertIn("OpenVPN daemon exited before connecting", str(run.error))
        self.assertIn("설정 또는 가상 네트워크 장치", str(run.error))
        self.assertGreaterEqual(run.failed_after, daemon.IDENTIFY_TIMEOUT)
        self.assertLess(run.failed_after, daemon.IDENTIFY_TIMEOUT + 1)
        self.assertEqual(run.stops, [])
        self.assert_cleaned(run)

    def test_failed_launcher_reports_the_cause_its_log_holds(self):
        run = self.start(Scenario(log=lambda t: "Options error: --synthetic is not a known option\n"),
                         launcher_code=1)
        self.assertIn("OpenVPN daemon launcher failed", str(run.error))
        self.assertIn("설정 또는 가상 네트워크 장치", str(run.error))
        self.assert_cleaned(run)

    def test_unclassified_exit_keeps_the_original_summary(self):
        run = self.start(Scenario(log=lambda t: LOG_CANARY, state=lambda t: ("WAIT", ""), alive=lambda t: t < 2))
        self.assertIn("OpenVPN daemon exited before connecting", str(run.error))
        self.assertIn("분류하지 못했습니다", str(run.error))
        self.assertLess(run.failed_after, 3)
        self.assert_cleaned(run)

    def test_management_closing_during_exit_is_explained_not_a_traceback(self):
        run = self.start(Scenario(log=lambda t: "TLS Error: TLS handshake failed\n" if t >= 2 else "",
                                  state=lambda t: ("WAIT", ""), management_error=lambda t: EOFError if t >= 1.5 else None,
                                  alive=lambda t: t < 2))
        self.assertIsInstance(run.error, core.RuntimeSafetyError)
        self.assertIn("TLS 협상", str(run.error))
        self.assert_cleaned(run)

    def test_undecodable_log_bytes_neither_crash_nor_hide_a_rejection(self):
        run = self.start(Scenario(log=lambda t: b"\xff\xfe partial \xed\x95" + (b"\nAUTH_FAILED\n" if t >= 2 else b""),
                                  state=lambda t: ("AUTH", ""), alive=lambda t: t < 2))
        self.assertIsInstance(run.error, core.ApiError)

    def test_root_launcher_auth_failure_is_cleaned_through_the_launcher(self):
        run_dir = self.root / "root-run"
        run_dir.mkdir(mode=0o700)
        launcher = mock.Mock()
        stdin = io.BytesIO()
        stdin.close = lambda: None
        launched = []
        def popen(command, **_kwargs):
            launched.append(command)
            log = run_dir / f"daemon-{command[-1]}.log"
            log.write_text("AUTH_FAILED\n")
            log.chmod(0o600)
            return mock.Mock(pid=12345, wait=mock.Mock(return_value=0), poll=mock.Mock(return_value=0), stdin=stdin)
        with mock.patch.object(core, "root_helper_ready", return_value=True), \
             mock.patch.object(core, "ROOT_RUN_DIR", run_dir), \
             mock.patch.object(core, "ROOT_PROFILES_DIR", self.root / "pinned"), \
             mock.patch.object(core, "root_helper", launcher), \
             mock.patch.object(core, "authenticate", return_value=core.AuthResult(True)), \
             mock.patch.object(core, "collect_metadata", return_value=object()), \
             mock.patch.object(daemon.sms_otp, "read_or_prompt", return_value=OTP), \
             mock.patch.object(manager, "require_terminal"), \
             mock.patch.object(subprocess, "Popen", side_effect=popen), \
             mock.patch.object(manager, "capture", return_value="launcher-start"), \
             mock.patch.object(manager, "record_connection",
                               side_effect=core.RuntimeSafetyError("new OpenVPN process could not be identified")), \
             mock.patch.object(manager, "processes", return_value=[]), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
             self.assertRaises(core.ApiError):
            daemon.connect_daemon("dev", self.credentials, self.profile, "1.1.3", manager)
        token = launched[0][-1]
        self.assertEqual(len(launched), 1)
        self.assertIn(mock.call("cleanup", token), launcher.call_args_list)
        self.assertIn(mock.call("forget-auth", token), launcher.call_args_list)
        self.assertIsNone(manager.load_state())


class ManagementStateTests(unittest.TestCase):
    """The parser lives in vpn_daemon and uses only what vpn.ManagementControl has always offered."""

    def control_for(self, reply: bytes):
        client, server = socket.socketpair()  # In-process pair: no network.
        def serve():
            with server:
                if server.recv(64) == b"state\r\n":
                    server.sendall(reply)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        control = manager.ManagementControl(client)
        self.addCleanup(control.close)
        return control

    def test_state_reads_name_and_reason_skipping_notifications(self):
        control = self.control_for(b">LOG:1,I,synthetic\r\n1700000000,RECONNECTING,tls-error,,,,,\r\nEND\r\n")
        self.assertEqual(daemon.management_state(control), ("RECONNECTING", "tls-error"))

    def test_state_drops_unexpected_reason_text(self):
        control = self.control_for(b"1700000000,EXITING,free text; not a token,,\r\nEND\r\n")
        self.assertEqual(daemon.management_state(control), ("EXITING", ""))

    def test_state_without_end_is_invalid(self):
        control = self.control_for(b"1700000000,WAIT,,\r\n" * 17)
        with self.assertRaises(core.RuntimeSafetyError):
            daemon.management_state(control)


class SetupCommandTests(unittest.TestCase):
    """The --setup advice in error messages must match what the parser really accepts."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        for patch in (mock.patch.object(manager, "CONFIG_DIR", root / "config"),
                      mock.patch.object(manager, "STATE_FILE", root / "config/connection.json")):
            patch.start()
            self.addCleanup(patch.stop)

    def test_environment_and_setup_flag_parse_in_either_order(self):
        for argv in (["audit", "--setup"], ["--setup", "audit"]):
            with self.subTest(argv=argv), \
                 mock.patch.object(manager, "processes", return_value=[]), \
                 mock.patch.object(manager, "installation_preflight", return_value="valid"), \
                 mock.patch.object(manager, "setup") as setup, \
                 mock.patch.object(core, "authenticate") as authenticate, \
                 mock.patch.object(manager, "authorize_sudo") as sudo, \
                 mock.patch.object(manager, "stop_connection") as stop, \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(manager.main(argv), 0)
                setup.assert_called_once_with("audit")
                authenticate.assert_not_called()
                sudo.assert_not_called()
                stop.assert_not_called()
                self.assertEqual(output.getvalue().strip(), "SETUP_OK audit")


if __name__ == "__main__":
    unittest.main()
