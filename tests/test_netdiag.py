import argparse
import http.server
import json
import os
import socket
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import netdiag


class ParsePortsTests(unittest.TestCase):
    def test_single_and_list(self):
        self.assertEqual(netdiag.parse_ports("22,80,443"), [22, 80, 443])

    def test_range_and_mixed_dedupe(self):
        self.assertEqual(netdiag.parse_ports("80,8000-8002,8001"),
                         [80, 8000, 8001, 8002])

    def test_invalid_rejected(self):
        for bad in ("abc", "0", "70000", "100-50", "1-70000", ""):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                netdiag.parse_ports(bad)


class DnsTests(unittest.TestCase):
    def test_ip_target_skips_dns(self):
        check = netdiag.check_dns("127.0.0.1")
        self.assertEqual(check["status"], "skip")
        self.assertEqual(check["data"]["addresses"], ["127.0.0.1"])

    def test_localhost_resolves(self):
        check = netdiag.check_dns("localhost")
        self.assertEqual(check["status"], "ok")
        self.assertTrue(check["data"]["addresses"])

    def test_unresolvable_fails(self):
        with mock.patch.object(
                netdiag.socket, "getaddrinfo",
                side_effect=socket.gaierror("Name or service not known")):
            check = netdiag.check_dns("no-such-host.invalid")
        self.assertEqual(check["status"], "fail")


class PingParseTests(unittest.TestCase):
    def test_linux_output(self):
        output = ("3 packets transmitted, 3 received, 0% packet loss, "
                  "time 2003ms\n"
                  "rtt min/avg/max/mdev = 1.100/2.200/3.300/0.900 ms")
        stats = netdiag.parse_ping_output(output)
        self.assertEqual(stats["packet_loss_percent"], 0)
        self.assertEqual(stats["avg_rtt_ms"], 2.2)

    def test_partial_loss(self):
        output = ("3 packets transmitted, 2 received, 33% packet loss\n"
                  "rtt min/avg/max/mdev = 5.0/9.5/14.0/4.5 ms")
        stats = netdiag.parse_ping_output(output)
        self.assertEqual(stats["packet_loss_percent"], 33)
        self.assertEqual(stats["avg_rtt_ms"], 9.5)

    def test_windows_output(self):
        output = ("Packets: Sent = 3, Received = 3, Lost = 0 "
                  "(0% loss),\nMinimum = 1ms, Maximum = 4ms, "
                  "Average = 2ms")
        stats = netdiag.parse_ping_output(output)
        self.assertEqual(stats["packet_loss_percent"], 0)
        self.assertEqual(stats["avg_rtt_ms"], 2)

    def test_total_loss(self):
        stats = netdiag.parse_ping_output(
            "3 packets transmitted, 0 received, 100% packet loss")
        self.assertEqual(stats["packet_loss_percent"], 100)
        self.assertIsNone(stats["avg_rtt_ms"])

    def test_ping_missing_binary_skips(self):
        with mock.patch.object(netdiag.subprocess, "run",
                               side_effect=FileNotFoundError):
            check = netdiag.check_ping("127.0.0.1")
        self.assertEqual(check["status"], "skip")

    def test_ping_ok_via_mock(self):
        fake = mock.Mock(stdout="0% packet loss\n"
                                "rtt min/avg/max/mdev = 1/2/3/0 ms",
                         stderr="")
        with mock.patch.object(netdiag.subprocess, "run",
                               return_value=fake):
            check = netdiag.check_ping("127.0.0.1")
        self.assertEqual(check["status"], "ok")
        self.assertIn("avg RTT 2 ms", check["detail"])


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        body = b"<html><title>ok</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_tcp_open_port(self):
        entry = netdiag.check_tcp_port("127.0.0.1", self.port, timeout=2)
        self.assertEqual(entry["state"], "open")
        self.assertIsNotNone(entry["connect_ms"])

    def test_tcp_closed_port(self):
        # Bind then release a port so nothing listens on it.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = sock.getsockname()[1]
        entry = netdiag.check_tcp_port("127.0.0.1", free_port, timeout=2)
        self.assertEqual(entry["state"], "closed")

    def test_tcp_check_summary(self):
        check = netdiag.check_tcp("127.0.0.1", [self.port], timeout=2)
        self.assertEqual(check["status"], "ok")
        self.assertEqual(check["data"]["open_ports"], [self.port])

    def test_http_ok(self):
        check = netdiag.check_http(f"http://127.0.0.1:{self.port}/",
                                   timeout=5)
        self.assertEqual(check["status"], "ok")
        self.assertEqual(check["data"]["status_code"], 200)
        self.assertTrue(check["data"]["server"])

    def test_http_redirect_chain(self):
        check = netdiag.check_http(
            f"http://127.0.0.1:{self.port}/redirect", timeout=5)
        self.assertEqual(check["status"], "ok")
        self.assertEqual(len(check["data"]["chain"]), 2)
        self.assertIn("1 redirect(s)", check["detail"])

    def test_http_redirect_loop_warns(self):
        check = netdiag.check_http(f"http://127.0.0.1:{self.port}/loop",
                                   timeout=5)
        self.assertEqual(check["status"], "warn")

    def test_http_connection_refused_fails(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = sock.getsockname()[1]
        check = netdiag.check_http(f"http://127.0.0.1:{free_port}/",
                                   timeout=2)
        self.assertEqual(check["status"], "fail")


class CertExpiryTests(unittest.TestCase):
    def _not_after(self, days_from_now):
        moment = datetime.now(timezone.utc) + timedelta(days=days_from_now)
        return moment.strftime("%b %d %H:%M:%S %Y GMT")

    def test_days_remaining_future(self):
        days = netdiag.cert_days_remaining(self._not_after(90))
        self.assertIn(days, (89, 90))

    def test_days_remaining_expired(self):
        days = netdiag.cert_days_remaining(self._not_after(-10))
        self.assertLess(days, 0)

    def test_unparseable_date(self):
        self.assertIsNone(netdiag.cert_days_remaining("not a date"))
        self.assertIsNone(netdiag.cert_days_remaining(""))


class VerdictTests(unittest.TestCase):
    def _check(self, name, status):
        return netdiag.result(name, status, "detail")

    def test_all_ok_exit_zero(self):
        text, code = netdiag.verdict([self._check("dns", "ok"),
                                      self._check("tcp", "ok")])
        self.assertEqual(code, 0)
        self.assertIn("all checks passed", text)

    def test_warn_still_exit_zero(self):
        text, code = netdiag.verdict([self._check("ping", "warn")])
        self.assertEqual(code, 0)
        self.assertIn("warnings", text)

    def test_fail_exit_one(self):
        text, code = netdiag.verdict([self._check("dns", "ok"),
                                      self._check("tcp", "fail")])
        self.assertEqual(code, 1)
        self.assertIn("tcp", text)

    def test_skip_does_not_fail(self):
        _, code = netdiag.verdict([self._check("ping", "skip")])
        self.assertEqual(code, 0)


class ReportShapeTests(unittest.TestCase):
    def test_json_report_shape(self):
        report = netdiag.run_diagnostics(
            "127.0.0.1", [9], timeout=0.5, do_ping=False)
        decoded = json.loads(json.dumps(report))
        self.assertEqual(decoded["tool"], "netdiag")
        self.assertEqual(decoded["target"], "127.0.0.1")
        names = [c["check"] for c in decoded["checks"]]
        self.assertEqual(names,
                         ["local", "dns", "ping", "tcp", "http", "tls"])
        for check in decoded["checks"]:
            self.assertIn(check["status"],
                          ("ok", "warn", "fail", "skip"))
            self.assertIn("detail", check)
        self.assertIn("verdict", decoded)
        self.assertIn(decoded["exit_code"], (0, 1))

    def test_text_report_contains_verdict(self):
        report = netdiag.run_diagnostics(
            "127.0.0.1", [9], timeout=0.5, do_ping=False)
        text = netdiag.format_text(report)
        self.assertIn("NetDiag report for 127.0.0.1", text)
        self.assertIn("Verdict:", text)

    def test_local_context_never_crashes(self):
        info = netdiag.local_context()
        self.assertIn("hostname", info)
        self.assertIn("local_ip", info)
        self.assertIn("default_gateway", info)

    def test_version_is_set(self):
        self.assertRegex(netdiag.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
