from __future__ import annotations

import importlib.util
import io
import subprocess
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / "skills" / "pqc-audit" / "scripts" / "probe_tls.py"
SPEC = importlib.util.spec_from_file_location("probe_tls", SCRIPT)
assert SPEC and SPEC.loader
probe_tls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe_tls)


class ProbeOneTests(unittest.TestCase):
    @patch.object(probe_tls.subprocess, "run")
    def test_requires_tls13_and_verifies_the_endpoint_identity(self, run):
        run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                b"Protocol version: TLSv1.3\n"
                b"Ciphersuite: TLS_AES_256_GCM_SHA384\n"
                b"Negotiated TLS1.3 group: X25519MLKEM768\n"
            ),
            stderr=b"",
        )

        result = probe_tls.probe_one(
            "/trusted/openssl",
            "example.com",
            443,
            None,
            groups="X25519MLKEM768",
        )

        command = run.call_args.args[0]
        self.assertIn("-tls1_3", command)
        self.assertIn("-verify_return_error", command)
        self.assertEqual(command[command.index("-verify_hostname") + 1], "example.com")
        self.assertEqual(command[command.index("-groups") + 1], "X25519MLKEM768")
        self.assertTrue(result["ok"])

    @patch.object(probe_tls.subprocess, "run")
    def test_does_not_treat_parsed_output_as_success_when_openssl_fails(self, run):
        run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout=b"Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n",
            stderr=b"certificate verify failed",
        )

        result = probe_tls.probe_one("/trusted/openssl", "example.com", 443, None)

        self.assertFalse(result["ok"])


class PqcResultTests(unittest.TestCase):
    def test_pass_requires_tls13_and_the_requested_group(self):
        self.assertTrue(
            probe_tls.supports_pqc(
                {
                    "ok": True,
                    "proto": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "group": "X25519MLKEM768",
                }
            )
        )
        self.assertFalse(
            probe_tls.supports_pqc(
                {
                    "ok": True,
                    "proto": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "group": "X25519",
                }
            )
        )
        self.assertFalse(
            probe_tls.supports_pqc(
                {
                    "ok": True,
                    "proto": "TLSv1.2",
                    "cipher": "AES256-GCM-SHA384",
                    "group": "X25519MLKEM768",
                }
            )
        )

    def test_malformed_probe_output_does_not_pass(self):
        self.assertFalse(
            probe_tls.supports_pqc(
                {"ok": False, "proto": "FAIL", "cipher": "-", "group": "classical/unknown"}
            )
        )


class MainSafetyTests(unittest.TestCase):
    def test_live_probing_requires_explicit_authorization_acknowledgement(self):
        with (
            patch.object(probe_tls.sys, "argv", ["probe_tls.py", "example.com"]),
            patch.object(probe_tls, "find_modern_openssl") as find_openssl,
            patch.object(probe_tls, "probe_one") as probe_one,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(probe_tls.main(), 2)
        find_openssl.assert_not_called()
        probe_one.assert_not_called()


if __name__ == "__main__":
    unittest.main()
