import argparse
import base64
import http.server
import io
import json
import os
import socket
import sys
import threading
import time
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
        if self.path in ("/badport", "/ftp", "/creds"):
            location = {
                "/badport": "http://127.0.0.1:99999/",
                "/ftp": "ftp://127.0.0.1:9/",
                "/creds": "http://user:secretpass@127.0.0.1:%d/"
                          % self.server.server_address[1],
            }[self.path]
            self.send_response(302)
            self.send_header("Location", location)
            self.end_headers()
            return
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


    def test_http_redirect_to_invalid_port_fails_not_crashes(self):
        check = netdiag.check_http(
            f"http://127.0.0.1:{self.port}/badport", timeout=5)
        self.assertEqual(check["status"], "fail")

    def test_http_redirect_to_non_http_scheme_fails(self):
        check = netdiag.check_http(
            f"http://127.0.0.1:{self.port}/ftp", timeout=5)
        self.assertEqual(check["status"], "fail")
        self.assertIn("Unsupported URL scheme", check["detail"])

    def test_http_redirect_credentials_not_in_report(self):
        check = netdiag.check_http(
            f"http://127.0.0.1:{self.port}/creds", timeout=5)
        self.assertEqual(check["status"], "ok")
        self.assertNotIn("secretpass", json.dumps(check))

    def test_tcp_invalid_timeout_is_error_state(self):
        for bad in (-1, float("nan"), float("inf")):
            entry = netdiag.check_tcp_port("127.0.0.1", self.port,
                                           timeout=bad)
            self.assertEqual(entry["state"], "error", msg=bad)


class HttpMalformedUrlTests(unittest.TestCase):
    def test_malformed_urls_fail_not_crash(self):
        for url in ("http://127.0.0.1:99999/", "http://127.0.0.1:abc/",
                    "http://[::1/", "http://127.0.0.1:0/",
                    "gopher://127.0.0.1/", "http:///"):
            check = netdiag.check_http(url, timeout=0.5)
            self.assertEqual(check["status"], "fail", msg=url)

    def test_idn_hostname_uses_punycode(self):
        response = mock.Mock(status=200)
        response.getheader.return_value = ""
        conn = mock.Mock()
        conn.getresponse.return_value = response
        with mock.patch.object(netdiag.http.client, "HTTPConnection",
                               return_value=conn) as factory:
            check = netdiag.check_http("http://münchen.invalid/",
                                       timeout=1)
        self.assertEqual(check["status"], "ok")
        self.assertEqual(factory.call_args[0][0],
                         "xn--mnchen-3ya.invalid")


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



# Self-signed localhost cert (CN=localhost, O=TestOrg, C=RO,
# notAfter Dec 17 2036), DER only -- no private key.
_TEST_CERT_DER = base64.b64decode(
    "MIIDRzCCAi+gAwIBAgIUOagCfeikHoRz6j6KbtVinlnYtNIwDQYJKoZIhvcNAQEL"
    "BQAwMzESMBAGA1UEAwwJbG9jYWxob3N0MRAwDgYDVQQKDAdUZXN0T3JnMQswCQYD"
    "VQQGEwJSTzAeFw0yNjEyMjAxMDM3NTBaFw0zNjEyMTcxMDM3NTBaMDMxEjAQBgNV"
    "BAMMCWxvY2FsaG9zdDEQMA4GA1UECgwHVGVzdE9yZzELMAkGA1UEBhMCUk8wggEi"
    "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC59oz5od1BOj0XXEwX9F3Z8WqP"
    "DWlD1MJQVadgqkJWXtRojq6GXZxXLzbWRQfI2t3Xb1I/+rtm3ooC5mHHOBYJ"
    "Lq8CsUVxMgBqdL1LKZYUjvyCJ19ocvak+CVN6qgTuZBe+j5FeZuXFMMig6QvpXK0"
    "Mhgg4HjjBNTKwwa7tGIn7gRjw5u+8QVfwZRpfd//hI4BD91pwkZtomDjTUg+SxyH"
    "98rE6mrJQXHuVKM7DhxDQMsoIZtP0akaLmPKzNP/W/xkJJ84aIl9ImCgqpIaJ6Ca"
    "MyaYBOgYTyFIW7BjXaZcJd541s/cvTHb/8+P"
    "FZu++f69RgQIbyRKkstMAKt+bzQ1AgMBAAGjUzBRMB0GA1UdDgQWBBQR5tIW074N"
    "cto6VgupYUiXc5oh0DAfBgNVHSMEGDAWgBQR5tIW074Ncto6VgupYUiXc5oh0DAP"
    "BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCa1rHfCE3OaTs2fose"
    "rOXklLGfj9aVd4HU22FyPH3sBb1yh4AtHkM3J1I5/qdYSf+ijAFP1eSOm/w/uKRn"
    "on+I+MCzvL3jwhPjUwkjNNioCS6oy37LhnBw8YaY32S2QH25JS9iwwI73y+MYpzo"
    "YwyFus09Mc1nz23Y9yn5peI9a+Abid9ZYb2bqeJxVTVdSIZG7ShnqL4jXBvSbbxp"
    "6VXasJFc+0YP7V8RTj3slLbfJ9gUAcHBr0u2cddeAOKgGVy3J1RM/IhXtchkEwHy"
    "1D+EhX/uYNaBb7TD6m6MbBq9hZWTEq76MKFyZRxRfDR5cJ6m6xG+cDNP+G/XlQrm"
    "xgLD")


class CertDerTests(unittest.TestCase):
    def test_decode_cert_der(self):
        cert = netdiag._decode_cert_der(_TEST_CERT_DER)
        self.assertIn(("commonName", "localhost"), cert["subject"][0])
        self.assertIn("TestOrg", str(cert["issuer"]))
        self.assertEqual(cert["notAfter"], "Dec 17 10:37:50 2036 GMT")
        days = netdiag.cert_days_remaining(
            cert["notAfter"],
            now=datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertGreater(days, 3600)

    def test_decode_garbage_returns_empty(self):
        self.assertEqual(netdiag._decode_cert_der(b""), {})
        self.assertEqual(netdiag._decode_cert_der(b"not a cert"), {})
        self.assertEqual(
            netdiag._decode_cert_der(_TEST_CERT_DER[:40]), {})

    def test_check_tls_inspects_unverified_cert(self):
        # getpeercert() is {} under CERT_NONE; check_tls must fall
        # back to the binary cert instead of always warning.
        tls = mock.MagicMock()
        tls.getpeercert.side_effect = [{}, _TEST_CERT_DER]
        tls.version.return_value = "TLSv1.3"
        context = mock.MagicMock()
        context.wrap_socket.return_value.__enter__.return_value = tls
        with mock.patch.object(netdiag.ssl, "create_default_context",
                               return_value=context), \
                mock.patch.object(netdiag.socket, "create_connection"):
            check = netdiag.check_tls("127.0.0.1", 443, timeout=1)
        self.assertEqual(check["status"], "ok")
        self.assertIn("commonName=localhost", check["data"]["subject"])
        self.assertIsNotNone(check["data"]["days_remaining"])


class ValidateTargetTests(unittest.TestCase):
    def test_accepted(self):
        for target, expected in (
                ("127.0.0.1", "127.0.0.1"), ("::1", "::1"),
                ("[::1]", "::1"), ("localhost", "localhost"),
                ("localhost.", "localhost."),
                ("server-1.local", "server-1.local"),
                ("_dmarc.local", "_dmarc.local"),
                ("münchen.local", "münchen.local")):
            self.assertEqual(netdiag.validate_target(target), expected,
                             msg=target)

    def test_rejected(self):
        for target in ("", "  ", "http://127.0.0.1", "127.0.0.1:8080",
                       "user@host", "host/path", "host?x=1", "a b",
                       "a\tb", "\x1b[31mhost", "-bad.local",
                       "bad-.local", "a..b", "[127.0.0.1]",
                       "a" * 64 + ".local"):
            self.assertIsNone(netdiag.validate_target(target),
                              msg=repr(target))


class RegressionTests(unittest.TestCase):
    def test_parse_ports_huge_range_rejected_fast(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            netdiag.parse_ports("1-65535")
        with self.assertRaises(argparse.ArgumentTypeError):
            netdiag.parse_ports("1-600,601-1200")
        self.assertEqual(len(netdiag.parse_ports("1-1024")), 1024)

    def test_dns_bad_label_fails_not_crashes(self):
        for host in ("a" * 64 + ".localhost", "a..localhost"):
            check = netdiag.check_dns(host)
            self.assertEqual(check["status"], "fail", msg=host)

    def test_ping_avg_only_output(self):
        fake = mock.Mock(
            stdout="rtt min/avg/max/mdev = 1/2/3/0 ms", stderr="")
        with mock.patch.object(netdiag.subprocess, "run",
                               return_value=fake):
            check = netdiag.check_ping("127.0.0.1")
        self.assertEqual(check["status"], "ok")
        self.assertIn("avg RTT 2 ms", check["detail"])

    def test_ping_not_permitted_skips(self):
        fake = mock.Mock(
            stdout="", stderr="ping: socket: Operation not permitted")
        with mock.patch.object(netdiag.subprocess, "run",
                               return_value=fake):
            check = netdiag.check_ping("127.0.0.1")
        self.assertEqual(check["status"], "skip")

    def test_main_usage_errors_exit_two(self):
        for argv in (["127.0.0.1:8080"], ["http://127.0.0.1"],
                     ["127.0.0.1", "--timeout", "nan"],
                     ["127.0.0.1", "--timeout", "0"],
                     ["127.0.0.1", "--ports", "1-65535"],
                     ["127.0.0.1", "--ports", "0"],
                     []):
            with self.assertRaises(SystemExit, msg=str(argv)) as ctx:
                with mock.patch("sys.stderr"):
                    netdiag.main(argv)
            self.assertEqual(ctx.exception.code, 2, msg=str(argv))

    def test_ipv6_target_http_check(self):
        class Server6(http.server.HTTPServer):
            address_family = socket.AF_INET6
        try:
            server = Server6(("::1", 0), _Handler)
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            report = netdiag.run_diagnostics(
                "::1", [port], timeout=1, do_ping=False,
                force_http=True)
        finally:
            server.shutdown()
            server.server_close()
        http_check = [c for c in report["checks"]
                      if c["check"] == "http"][0]
        self.assertEqual(http_check["status"], "ok")
        self.assertEqual(report["exit_code"], 0)


class OnlyTests(unittest.TestCase):
    """--only: run just the named checks, verdict from those alone."""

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

    @staticmethod
    def _free_port():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    @staticmethod
    def _names(report):
        return [c["check"] for c in report["checks"]]

    def test_parse_only_canonical_order_dedupe_and_case(self):
        self.assertEqual(netdiag.parse_only("tcp, DNS ,tcp"),
                         ["dns", "tcp"])
        self.assertEqual(netdiag.parse_only("local"), ["local"])
        self.assertEqual(
            netdiag.parse_only("tls,http,tcp,ping,dns,local"),
            list(netdiag.CHECK_NAMES))

    def test_parse_only_unknown_name_is_clear(self):
        with self.assertRaises(argparse.ArgumentTypeError) as ctx:
            netdiag.parse_only("dns,bogus")
        message = str(ctx.exception)
        self.assertIn("Unknown check 'bogus'", message)
        self.assertIn("Valid checks:", message)
        for name in netdiag.CHECK_NAMES:
            self.assertIn(name, message)

    def test_parse_only_empty_is_clear(self):
        for bad in ("", " ", ",", " , "):
            with self.assertRaises(argparse.ArgumentTypeError,
                                   msg=repr(bad)) as ctx:
                netdiag.parse_only(bad)
            self.assertIn("Valid checks:", str(ctx.exception))

    def test_main_unknown_only_exits_two_with_message(self):
        stderr = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr):
            with self.assertRaises(SystemExit) as ctx:
                netdiag.main(["127.0.0.1", "--only", "dns,bogus"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("Unknown check 'bogus'", stderr.getvalue())
        self.assertIn("Valid checks:", stderr.getvalue())

    def test_run_diagnostics_rejects_bad_only(self):
        for bad in (["bogus"], [], ["dns", "nope"]):
            with self.assertRaises(ValueError, msg=str(bad)):
                netdiag.run_diagnostics(
                    "127.0.0.1", [80], timeout=0.5, only=bad)

    def test_only_local_runs_nothing_else(self):
        others = ("check_dns", "check_ping", "check_tcp",
                   "check_http", "check_tls")
        with mock.patch.object(
                netdiag, "check_local",
                return_value=netdiag.result("local", "ok", "host x")), \
                mock.patch.multiple(netdiag, **{
                    name: mock.DEFAULT for name in others}) as mocks:
            report = netdiag.run_diagnostics(
                "127.0.0.1", [80, 443], timeout=0.5, only=["local"])
        self.assertEqual(self._names(report), ["local"])
        self.assertEqual(report["only"], ["local"])
        self.assertEqual(report["exit_code"], 0)
        self.assertIn("selected checks passed (local)",
                      report["verdict"])
        for name in others:
            mocks[name].assert_not_called()

    def test_only_dns_verdict_ignores_unrun_tcp(self):
        # Port 9 would fail the tcp check; it is not selected, so
        # the run still passes on the dns skip alone.
        report = netdiag.run_diagnostics(
            "127.0.0.1", [9], timeout=0.5, only=["dns"])
        self.assertEqual(self._names(report), ["dns"])
        self.assertEqual(report["checks"][0]["status"], "skip")
        self.assertEqual(report["exit_code"], 0)
        self.assertIn("selected checks passed (dns)",
                      report["verdict"])

    def test_only_tcp_closed_port_fails_alone(self):
        report = netdiag.run_diagnostics(
            "127.0.0.1", [self._free_port()], timeout=0.5,
            only=["tcp"])
        self.assertEqual(self._names(report), ["tcp"])
        self.assertEqual(report["checks"][0]["status"], "fail")
        self.assertEqual(report["exit_code"], 1)
        self.assertIn("tcp", report["verdict"])

    def test_only_dns_unresolvable_fails_alone(self):
        with mock.patch.object(
                netdiag.socket, "getaddrinfo",
                side_effect=socket.gaierror("Name or service not known")):
            report = netdiag.run_diagnostics(
                "no-such-host.invalid", [80, 443], timeout=0.5,
                only=["dns"])
        self.assertEqual(self._names(report), ["dns"])
        self.assertEqual(report["exit_code"], 1)

    def test_only_http_against_local_server(self):
        # A single --ports value is the HTTP port to probe.
        report = netdiag.run_diagnostics(
            "127.0.0.1", [self.port], timeout=1, only=["http"])
        self.assertEqual(self._names(report), ["http"])
        self.assertEqual(report["checks"][0]["status"], "ok")
        self.assertEqual(report["checks"][0]["data"]["status_code"],
                         200)
        self.assertEqual(report["exit_code"], 0)

    def test_only_http_attempted_even_if_tcp_closed(self):
        tcp_fail = netdiag.result("tcp", "fail", "80/closed",
                                  ports=[], open_ports=[])
        http_ok = netdiag.result("http", "ok", "HTTP 200")
        with mock.patch.object(netdiag, "check_tcp",
                               return_value=tcp_fail), \
                mock.patch.object(netdiag, "check_http",
                                  return_value=http_ok) as http_mock:
            report = netdiag.run_diagnostics(
                "127.0.0.1", [80], timeout=0.5, only=["tcp", "http"])
        http_mock.assert_called_once()
        self.assertEqual(http_mock.call_args[0][0],
                         "http://127.0.0.1")
        self.assertEqual(self._names(report), ["tcp", "http"])
        # Verdict fails on tcp alone; http passing does not hide it.
        self.assertEqual(report["exit_code"], 1)
        self.assertIn("problem in: tcp", report["verdict"])

    def test_only_tls_attempted_and_single_port_picked(self):
        tls_ok = netdiag.result("tls", "ok", "Certificate valid")
        with mock.patch.object(netdiag, "check_tls",
                               return_value=tls_ok) as tls_mock:
            report = netdiag.run_diagnostics(
                "127.0.0.1", [8443], timeout=0.5, only=["tls"])
            self.assertEqual(tls_mock.call_args[0][1], 8443)
            netdiag.run_diagnostics(
                "127.0.0.1", [80, 443], timeout=0.5, only=["tls"])
            self.assertEqual(tls_mock.call_args[0][1], 443)
        self.assertEqual(self._names(report), ["tls"])
        self.assertEqual(report["exit_code"], 0)

    def test_only_ping_with_no_ping_skips(self):
        with mock.patch.object(netdiag, "check_ping") as ping_mock:
            report = netdiag.run_diagnostics(
                "127.0.0.1", [80], timeout=0.5, do_ping=False,
                only=["ping"])
        ping_mock.assert_not_called()
        self.assertEqual(self._names(report), ["ping"])
        self.assertEqual(report["checks"][0]["status"], "skip")
        self.assertEqual(report["exit_code"], 0)

    def test_only_excludes_http_despite_force_http(self):
        with mock.patch.object(netdiag, "check_http") as http_mock:
            report = netdiag.run_diagnostics(
                "127.0.0.1", [80], timeout=0.5, force_http=True,
                only=["dns"])
        http_mock.assert_not_called()
        self.assertEqual(self._names(report), ["dns"])

    def test_main_only_with_json_format(self):
        stdout = io.StringIO()
        with mock.patch.object(sys, "stdout", stdout):
            code = netdiag.main(["127.0.0.1", "--only", "dns",
                                 "--format", "json"])
        self.assertEqual(code, 0)
        decoded = json.loads(stdout.getvalue())
        self.assertEqual(decoded["version"], netdiag.__version__)
        self.assertEqual(decoded["only"], ["dns"])
        self.assertEqual([c["check"] for c in decoded["checks"]],
                         ["dns"])
        self.assertIn("selected checks passed", decoded["verdict"])

    def test_main_only_text_report(self):
        stdout = io.StringIO()
        with mock.patch.object(sys, "stdout", stdout):
            code = netdiag.main(["127.0.0.1", "--only", "local",
                                 "--no-banner"])
        self.assertEqual(code, 0)
        out = stdout.getvalue()
        self.assertIn("LOCAL", out)
        self.assertNotIn("DNS    ", out)
        self.assertIn("selected checks passed (local)", out)

    def test_verdict_wording_for_subset_and_full_selection(self):
        ok = netdiag.result("dns", "ok", "resolved")
        text, code = netdiag.verdict([ok], only=["dns"])
        self.assertEqual(code, 0)
        self.assertIn("selected checks passed (dns)", text)
        text, code = netdiag.verdict(
            [ok], only=list(netdiag.CHECK_NAMES))
        self.assertEqual(code, 0)
        self.assertIn("all checks passed", text)

    def test_default_run_still_all_checks(self):
        report = netdiag.run_diagnostics(
            "127.0.0.1", [9], timeout=0.5, do_ping=False)
        self.assertIsNone(report["only"])
        self.assertEqual(self._names(report),
                         list(netdiag.CHECK_NAMES))


class _FakeStream:
    """Writable stream with a controllable isatty()/encoding."""

    def __init__(self, tty=False, encoding="utf-8"):
        self._buffer = io.StringIO()
        self._tty = tty
        self.encoding = encoding

    def write(self, text):
        return self._buffer.write(text)

    def getvalue(self):
        return self._buffer.getvalue()

    def isatty(self):
        return self._tty


def _sample_report():
    checks = [netdiag.result("local", "ok", "host test"),
              netdiag.result("dns", "skip", "no lookup"),
              netdiag.result("ping", "warn", "slow"),
              netdiag.result("tcp", "fail", "closed")]
    text, code = netdiag.verdict(checks)
    return {"tool": "netdiag", "version": netdiag.__version__,
            "target": "127.0.0.1", "timestamp": "2026-12-20T00:00:00+00:00",
            "checks": checks, "verdict": text, "exit_code": code}


class BannerTests(unittest.TestCase):
    def test_banner_shape(self):
        banner = netdiag.render_banner()
        lines = banner.splitlines()
        self.assertTrue(4 <= len(lines) <= 6, lines)
        self.assertTrue(banner.isascii())
        self.assertNotIn("\x1b", banner)
        self.assertIn(netdiag.__version__, banner)

    def test_shown_on_interactive_text_run(self):
        self.assertTrue(netdiag.should_show_banner(
            _FakeStream(tty=True), environ={}))

    def test_suppressed_when_piped(self):
        self.assertFalse(netdiag.should_show_banner(
            _FakeStream(tty=False), environ={}))

    def test_suppressed_for_json(self):
        self.assertFalse(netdiag.should_show_banner(
            _FakeStream(tty=True), output_format="json", environ={}))

    def test_suppressed_by_no_banner_and_quiet(self):
        stream = _FakeStream(tty=True)
        self.assertFalse(netdiag.should_show_banner(
            stream, no_banner=True, environ={}))
        self.assertFalse(netdiag.should_show_banner(
            stream, quiet=True, environ={}))

    def test_suppressed_by_no_color_even_empty(self):
        stream = _FakeStream(tty=True)
        for env in ({"NO_COLOR": "1"}, {"NO_COLOR": ""}):
            self.assertFalse(netdiag.should_show_banner(
                stream, environ=env), msg=env)

    def test_stream_without_isatty_is_not_interactive(self):
        self.assertFalse(netdiag.should_show_banner(
            object(), environ={}))

    def _run_main(self, argv, stream, env=None):
        # No network: diagnostics are stubbed with a fixed report.
        with mock.patch.object(netdiag, "run_diagnostics",
                               return_value=_sample_report()), \
                mock.patch.object(sys, "stdout", stream), \
                mock.patch.dict(os.environ, env or {}, clear=True):
            code = netdiag.main(argv)
        return code, stream.getvalue()

    def test_main_shows_banner_on_tty(self):
        code, out = self._run_main(["127.0.0.1"], _FakeStream(tty=True))
        self.assertEqual(code, 1)  # sample report has a failed check
        self.assertIn(netdiag._BANNER_LINES[1], out)
        self.assertIn("NetDiag report for 127.0.0.1", out)

    def test_main_no_banner_flag(self):
        _, out = self._run_main(["127.0.0.1", "--no-banner"],
                                _FakeStream(tty=True))
        self.assertNotIn(netdiag._BANNER_LINES[1], out)
        self.assertIn("Verdict:", out)

    def test_main_no_banner_when_piped(self):
        _, out = self._run_main(["127.0.0.1"], _FakeStream(tty=False))
        self.assertNotIn(netdiag._BANNER_LINES[1], out)
        self.assertNotIn("\x1b", out)

    def test_main_no_banner_or_colour_with_no_color(self):
        _, out = self._run_main(["127.0.0.1"], _FakeStream(tty=True),
                                env={"NO_COLOR": "1"})
        self.assertNotIn(netdiag._BANNER_LINES[1], out)
        self.assertNotIn("\x1b", out)

    def test_main_json_is_clean_on_tty(self):
        code, out = self._run_main(
            ["127.0.0.1", "--format", "json"], _FakeStream(tty=True))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["tool"], "netdiag")
        self.assertNotIn("\x1b", out)


class TerminalUiTests(unittest.TestCase):
    def test_colour_only_on_tty_without_no_color(self):
        self.assertTrue(netdiag._use_color(
            _FakeStream(tty=True), environ={}))
        self.assertFalse(netdiag._use_color(
            _FakeStream(tty=False), environ={}))
        self.assertFalse(netdiag._use_color(
            _FakeStream(tty=True), environ={"NO_COLOR": ""}))
        self.assertFalse(netdiag._use_color(
            _FakeStream(tty=True), environ={"TERM": "dumb"}))

    def test_unicode_detection_by_encoding(self):
        self.assertTrue(netdiag._stream_supports_unicode(
            _FakeStream(encoding="utf-8")))
        self.assertFalse(netdiag._stream_supports_unicode(
            _FakeStream(encoding="cp1252")))
        self.assertFalse(netdiag._stream_supports_unicode(
            _FakeStream(encoding="no-such-codec")))

    def test_text_report_symbols_and_alignment(self):
        text = netdiag.format_text(_sample_report())
        self.assertNotIn("\x1b", text)
        self.assertIn("─" * 60, text)
        for symbol, name, status in (("✓", "LOCAL", "ok"),
                                     ("–", "DNS", "skip"),
                                     ("!", "PING", "warn"),
                                     ("✗", "TCP", "fail")):
            self.assertIn(f" {symbol}  {name:<6} {status:<4}  ", text)

    def test_ascii_fallback_is_pure_ascii(self):
        text = netdiag.format_text(_sample_report(), ascii_only=True)
        self.assertTrue(text.isascii(), text)
        self.assertIn("-" * 60, text)
        self.assertIn("Verdict: FAIL - problem in: tcp", text)
        for symbol, name in (("+", "LOCAL"), ("-", "DNS"),
                             ("!", "PING"), ("x", "TCP")):
            self.assertIn(f" {symbol}  {name:<6} ", text)

    def test_colour_report_has_escapes_but_same_words(self):
        text = netdiag.format_text(_sample_report(), color=True)
        self.assertIn("\x1b[32m✓\x1b[0m", text)
        self.assertIn("\x1b[31m✗\x1b[0m", text)
        self.assertIn("Verdict:", text)
        self.assertIn("FAIL", text)



class QuietTests(unittest.TestCase):
    def test_quiet_shows_only_warn_fail_and_verdict(self):
        text = netdiag.format_text(_sample_report(), quiet=True)
        lines = text.splitlines()
        self.assertEqual(len(lines), 3)  # ping warn, tcp fail, verdict
        self.assertIn("PING", lines[0])
        self.assertIn("TCP", lines[1])
        self.assertTrue(lines[2].startswith("Verdict: FAIL"))
        self.assertNotIn("LOCAL", text)
        self.assertNotIn("NetDiag report", text)

    def test_quiet_clean_run_is_one_line(self):
        checks = [netdiag.result("dns", "ok", "fine"),
                  netdiag.result("tcp", "ok", "open")]
        text, code = netdiag.verdict(checks)
        report = {"target": "example.com", "timestamp": "t",
                  "checks": checks, "verdict": text, "exit_code": code}
        out = netdiag.format_text(report, quiet=True)
        self.assertEqual(out, "Verdict: OK \u2014 all checks passed")

    def test_main_quiet_suppresses_banner_and_report(self):
        stream = _FakeStream(tty=True)
        with mock.patch.object(netdiag, "run_diagnostics",
                               return_value=_sample_report()), \
                mock.patch.object(sys, "stdout", stream), \
                mock.patch.dict(os.environ, {}, clear=True):
            code = netdiag.main(["127.0.0.1", "--quiet"])
        out = stream.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn(netdiag._BANNER_LINES[1], out)
        self.assertNotIn("NetDiag report", out)
        self.assertIn("Verdict:", out)


class ParallelTcpTests(unittest.TestCase):
    def test_ports_checked_concurrently_in_order(self):
        ports = list(range(2000, 2012))
        lock = threading.Lock()
        active = peak = 0

        def slow_port(host, port, timeout=2.0):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            # Later ports finish first; order must still hold.
            time.sleep(0.02 * (2012 - port) / 12)
            with lock:
                active -= 1
            return {"port": port, "state": "closed",
                    "connect_ms": None}

        start = time.perf_counter()
        with mock.patch.object(netdiag, "check_tcp_port", slow_port):
            check = netdiag.check_tcp("127.0.0.1", ports, timeout=2)
        elapsed = time.perf_counter() - start
        self.assertEqual([e["port"] for e in check["data"]["ports"]],
                         ports)
        self.assertGreater(peak, 1)
        # Sequential would take ~0.13s of sleeps alone.
        self.assertLess(elapsed, 0.1)
        self.assertEqual(check["status"], "fail")


if __name__ == "__main__":
    unittest.main()


class AuditRegressionTests(unittest.TestCase):
    """Regressions from the 2026-12-28 audit."""

    def test_check_tls_not_yet_valid_cert_fails(self):
        future = (datetime.now(timezone.utc) + timedelta(days=30))
        cert = {
            "issuer": ((("commonName", "Lab CA"),),),
            "subject": ((("commonName", "lab.example"),),),
            "notBefore": future.strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": (future + timedelta(days=365)).strftime(
                "%b %d %H:%M:%S %Y GMT"),
        }
        tls = mock.MagicMock()
        tls.getpeercert.return_value = cert
        tls.version.return_value = "TLSv1.3"
        context = mock.MagicMock()
        context.wrap_socket.return_value.__enter__.return_value = tls
        with mock.patch.object(netdiag.ssl, "create_default_context",
                               return_value=context), \
                mock.patch.object(netdiag.socket, "create_connection"):
            check = netdiag.check_tls("127.0.0.1", 443, timeout=1)
        self.assertEqual(check["status"], "fail")
        self.assertIn("not valid until", check["detail"])

    def test_macos_ping_wait_is_milliseconds(self):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return mock.Mock(
                stdout="3 packets transmitted, 3 received, "
                       "0% packet loss\n"
                       "round-trip min/avg/max = 1.0/2.0/3.0 ms",
                stderr="")

        with mock.patch.object(netdiag.platform, "system",
                               return_value="Darwin"), \
                mock.patch.object(netdiag.subprocess, "run",
                                  side_effect=fake_run):
            netdiag.check_ping("192.0.2.1", timeout=2.0)
        self.assertEqual(captured["cmd"][:5],
                         ["ping", "-c", "3", "-W", "2000"])
