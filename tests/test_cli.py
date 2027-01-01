import contextlib
import errno
import io
import json
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

from portpilot.cli import (
    Listener, Probe, check_port, listeners, main, parse_lsof, parse_netstat,
    parse_ss, parse_tasklist,
)


class ProbeTests(unittest.TestCase):
    def test_listener_holds_ipv4_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            port = sock.getsockname()[1]
            self.assertIn(check_port(port, "ipv4").status, ("in-use", "unknown") if sys.platform == "win32" else ("in-use",))
        self.assertEqual(check_port(port, "ipv4").status, "available")

    def test_ipv6_when_available(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                sock.bind(("::1", 0))
                sock.listen()
                port = sock.getsockname()[1]
                self.assertIn(check_port(port, "ipv6").status, ("in-use", "unknown") if sys.platform == "win32" else ("in-use",))
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        self.assertEqual(check_port(port, "ipv6").status, "available")

    @patch("portpilot.cli.socket.socket", side_effect=OSError(errno.EACCES, "denied"))
    def test_permission_failure_not_in_use(self, _):
        self.assertEqual(check_port(80, "ipv4").status, "unknown")

    @patch("portpilot.cli.socket.socket", side_effect=OSError(errno.EAFNOSUPPORT, "not supported"))
    def test_family_failure_unavailable(self, _):
        self.assertEqual(check_port(80, "ipv6").status, "unavailable")


class ParserTests(unittest.TestCase):
    def test_windows_netstat_tasklist(self):
        names = parse_tasklist('"python.exe","42","Console","1","12,345 K"\n"other.exe","43","Console","1","0 K"')
        actual = parse_netstat(
            "TCP  127.0.0.1:3000  0.0.0.0:0  LISTENING  42\n"
            "TCP  [::]:8080  [::]:0  LISTENING  43\n"
            "TCP  127.0.0.1:443  127.0.0.1:9999  ESTABLISHED  42\n"
            "UDP  0.0.0.0:53  *:*  42", names)
        self.assertEqual(actual, [Listener("127.0.0.1", 3000, 42, "python.exe"), Listener("::", 8080, 43, "other.exe")])

    def test_linux_ss(self):
        actual = parse_ss(
            'LISTEN 0 128 127.0.0.1:3000 0.0.0.0:* users:(("python3",pid=42,fd=3),("node",pid=43,fd=5))\n'
            'LISTEN 0 4096 [::]:8080 [::]:*\n')
        self.assertEqual(actual, [Listener("127.0.0.1", 3000, 42, "python3"), Listener("127.0.0.1", 3000, 43, "node"), Listener("::", 8080)])

    def test_macos_lsof(self):
        actual = parse_lsof("p42\ncpython\nf3\nn127.0.0.1:3000\nf4\nn[::1]:8080\np43\ncnode\nf9\nn*:5173\n")
        self.assertEqual(actual, [Listener("127.0.0.1", 3000, 42, "python"), Listener("::1", 8080, 42, "python"), Listener("*", 5173, 43, "node")])

    @patch("portpilot.cli._run")
    def test_windows_runs_both_families(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, "TCP 127.0.0.1:3000 0.0.0.0:0 LISTENING 42", ""),
            subprocess.CompletedProcess([], 0, "TCP [::1]:3000 [::]:0 LISTENING 43", ""),
            subprocess.CompletedProcess([], 0, '"node.exe","42"\n', ""),
        ]
        rows, warnings, ok = listeners("win32")
        self.assertTrue(ok)
        self.assertEqual(len(rows), 2)
        self.assertTrue(warnings)
        self.assertEqual(run.call_args_list[1].args[0], ["netstat", "-ano", "-p", "tcpv6"])

    @patch("portpilot.cli._run", side_effect=FileNotFoundError())
    def test_missing_native_tool(self, _):
        rows, warnings, ok = listeners("linux")
        self.assertEqual(rows, [])
        self.assertFalse(ok)
        self.assertTrue(warnings)

    @patch("portpilot.cli._run")
    def test_empty_lsof(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, "", "")
        self.assertEqual(listeners("darwin"), ([], [], True))


class CliTests(unittest.TestCase):
    @patch("portpilot.cli.check_port")
    def test_json_and_busy_exit(self, probe):
        probe.side_effect = [
            Probe(3000, "ipv4", "127.0.0.1", "in-use"),
            Probe(3000, "ipv6", "::1", "unavailable"),
        ]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["check", "3000", "--json"]), 1)
        self.assertEqual(len(json.loads(out.getvalue())["checks"]), 2)

    @patch("portpilot.cli.check_port", return_value=Probe(3000, "ipv4", "127.0.0.1", "available"))
    def test_all_available_exit(self, _):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["check", "3000", "--family", "ipv4"]), 0)

    @patch("portpilot.cli.check_port", return_value=Probe(3000, "ipv4", "127.0.0.1", "unknown"))
    def test_unknown_exit(self, _):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["check", "3000", "--family", "ipv4"]), 2)

    @patch("portpilot.cli.listeners", return_value=([Listener("127.0.0.1", 3000), Listener("::1", 8080)], [], True))
    def test_filter_json(self, _):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["list", "3000", "--json"]), 0)
        value = json.loads(out.getvalue())
        self.assertTrue(value["enumeration_succeeded"])
        self.assertEqual([x["port"] for x in value["listeners"]], [3000])

    def test_invalid_port_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main(["check", "65536"])
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
