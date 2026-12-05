import io
import os
import socket
import ssl
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from blocklist_engine import parse_blocklist_text
from live_checks import safe_http_probe


class ProbeTransportTests(unittest.TestCase):
    def setUp(self):
        self.resolve = self.enterContext(patch("live_checks.socket.getaddrinfo"))
        self.create_socket = self.enterContext(patch("live_checks.socket.socket"))
        self.wire = self.create_socket.return_value
        self.resolve.return_value = [self.record("93.184.216.34")]

    @staticmethod
    def record(ip):
        return (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0))

    def test_head_uses_validated_address_and_tls_hostname(self):
        context = ssl.create_default_context()
        with (
            patch("live_checks.ssl.create_default_context", return_value=context),
            patch.object(context, "wrap_socket", return_value=self.wire) as wrap,
            patch("http.client.HTTPResponse.read", side_effect=AssertionError("Unexpected body read")),
        ):
            self.wire.makefile.return_value = io.BytesIO(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"
            )
            result = safe_http_probe("https://example.test/path?view=summary#ignored")

        self.assertEqual(result, {
            "ok": True, "status_code": 200, "content_type": "text/plain", "final_host": "example.test", "redirects": 0,
        })
        self.resolve.assert_called_once_with("example.test.", 443, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.wire.connect.assert_called_once_with(("93.184.216.34", 443))
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        wrap.assert_called_once_with(self.wire, server_hostname="example.test")
        sent = self.wire.sendall.call_args.args[0]
        self.assertTrue(sent.startswith(b"HEAD /path?view=summary HTTP/1.1\r\n"))
        self.assertIn(b"\r\nHost: example.test\r\n", sent)
        self.wire.close.assert_called_once()

    def test_mixed_public_and_nonpublic_answers_do_not_connect(self):
        for address in ("10.0.0.2", "127.0.0.1", "224.0.0.1", "192.0.0.8"):
            with self.subTest(address=address):
                self.resolve.return_value = [self.record("93.184.216.34"), self.record(address)]
                result = safe_http_probe("http://example.test/")
                self.assertEqual(result["error"], "non_public_address")
                self.create_socket.assert_not_called()

    def test_redirect_resolves_again_and_blocks_nonpublic_destination(self):
        self.resolve.side_effect = ([self.record("93.184.216.34")], [self.record("10.0.0.2")])
        self.wire.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 302 Found\r\nLocation: http://other.example.test/\r\n\r\n"
        )
        result = safe_http_probe("http://example.test/")
        self.assertEqual(result["error"], "non_public_address")
        self.assertEqual([call.args[0] for call in self.resolve.call_args_list], ["example.test.", "other.example.test."])
        self.wire.connect.assert_called_once_with(("93.184.216.34", 80))
        self.wire.close.assert_called_once()

    def test_relative_redirects_are_capped(self):
        self.wire.makefile.side_effect = [
            io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: /another\r\n\r\n") for _ in range(3)
        ]
        self.assertEqual(safe_http_probe("http://example.test/")["error"], "redirect_limit")
        self.assertEqual(self.resolve.call_count, 3)
        self.assertEqual(self.wire.connect.call_count, 3)
        self.assertEqual(self.wire.close.call_count, 3)

    def test_unsupported_targets_are_rejected_before_dns(self):
        for target in (
            "ftp://example.test/", "https://example.test:444/", "https://name@example.test/", "http://[::1]/",
        ):
            with self.subTest(target=target):
                self.assertEqual(safe_http_probe(target)["error"], "unsupported_target")
        self.resolve.assert_not_called()
        self.create_socket.assert_not_called()

    def test_tls_verification_failure_closes_socket_without_retry(self):
        with patch("live_checks.ssl.create_default_context") as context:
            context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError("untrusted fixture")
            self.assertEqual(safe_http_probe("https://example.test/")["error"], "connection_failed")
        self.wire.close.assert_called_once()
        self.wire.sendall.assert_not_called()
        self.create_socket.assert_called_once()


class ProbePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as directory:
            with (
                patch.dict(os.environ, {
                    "BLOCKLIST_PATH": str(Path(directory) / "blocklist.txt"),
                    "MALICIOUS_URL_DATASET": str(Path(directory) / "dataset.txt"),
                }),
                patch("requests.get", return_value=SimpleNamespace(status_code=503)),
            ):
                os.environ.pop("ENABLE_HTTP_PROBE", None)
                from app import create_app

                cls.app = create_app()
        cls.app.config.update(TESTING=True, BLOCKLIST=parse_blocklist_text("flagged.example.test"))

    def setUp(self):
        self.enabled = self.app.config["ENABLE_HTTP_PROBE"]
        self.addCleanup(self.app.config.__setitem__, "ENABLE_HTTP_PROBE", self.enabled)
        self.client = self.app.test_client()
        self.probe = self.enterContext(patch("app.safe_http_probe", return_value={"ok": True, "status_code": 200}))
        self.providers = self.enterContext(patch("live_checks.run_live_checks", side_effect=AssertionError("Provider path reached")))

    def scan(self, payload=None, **request_options):
        response = self.client.post("/api/scan", json={"url": "https://example.test/", **(payload or {})}, **request_options)
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def test_probes_are_off_by_default(self):
        self.assertFalse(self.enabled)
        self.assertEqual(self.scan({"probe_http": True})["live"]["probe"]["reason"], "disabled")
        self.probe.assert_not_called()

    def test_requires_explicit_opt_in_and_preserves_passive_scoring(self):
        self.app.config["ENABLE_HTTP_PROBE"] = True
        baseline = self.scan()
        self.assertEqual(self.scan({"probe_http": "true", "live": True, "virustotal": True, "ai": True}), baseline)
        with patch.dict(os.environ, {"URLHAUS_AUTH_KEY": "unused-fixture"}):
            result = self.scan({"probe_http": True}, headers={"Origin": "http://localhost"})
        self.assertEqual(result.pop("live"), {"probe": {"ok": True, "status_code": 200}})
        self.assertEqual(result, baseline)
        self.probe.assert_called_once_with("https://example.test/")
        self.providers.assert_not_called()

    def test_probe_requires_loopback_client_and_host_with_matching_origin(self):
        self.app.config["ENABLE_HTTP_PROBE"] = True
        for options in (
            {"environ_overrides": {"REMOTE_ADDR": "192.0.2.10"}},
            {"base_url": "http://not-local.example.test"},
            {"headers": {"Origin": "https://different.example.test"}},
        ):
            with self.subTest(options=options):
                self.assertEqual(self.scan({"probe_http": True}, **options)["live"]["probe"]["reason"], "local_only")
        self.probe.assert_not_called()

    def test_probe_skips_blocklisted_url(self):
        self.app.config["ENABLE_HTTP_PROBE"] = True
        result = self.scan({"url": "https://flagged.example.test/", "probe_http": True})
        self.assertEqual(result["live"]["probe"]["reason"], "blocklist_hit")
        self.probe.assert_not_called()
