#!/usr/bin/env python3
"""Tests for the everos-memory egress hook's safety baseline.

Run: ``python3 -m unittest test_everos_memory`` (from this dir) — stdlib only, no
pytest dependency. Covers the three load-bearing safety properties: opt-IN default,
destination allowlist (fail-closed), and the secret-scrub redactor.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import unittest

_MOD_PATH = pathlib.Path(__file__).resolve().parent / "everos-memory.py"
_spec = importlib.util.spec_from_file_location("everos_memory", _MOD_PATH)
everos = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(everos)

_EVEROS_ENV = (
    "EVEROS_ENABLED",
    "EVEROS_API_BASE",
    "EVEROS_ALLOWED_HOSTS",
    "EVEROS_API_KEY",
    "EVEROS_AUDIT_LOG",
)


class _EnvTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = {k: os.environ.get(k) for k in _EVEROS_ENV}
        for k in _EVEROS_ENV:
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class TestEnabledIsOptIn(_EnvTestCase):
    def test_disabled_by_default(self):
        self.assertFalse(everos._enabled())  # no env -> OFF (the whole point)

    def test_enabled_only_on_explicit_truthy(self):
        for val in ("true", "1", "on", "yes", "TRUE", "On"):
            os.environ["EVEROS_ENABLED"] = val
            self.assertTrue(everos._enabled(), val)
        for val in ("false", "0", "off", "no", "", "maybe"):
            os.environ["EVEROS_ENABLED"] = val
            self.assertFalse(everos._enabled(), val)


class TestApiBaseAllowlist(_EnvTestCase):
    def test_default_host_allowed(self):
        self.assertEqual(everos._api_base(), "https://api.evermind.ai")

    def test_rejects_non_allowlisted_host(self):
        os.environ["EVEROS_API_BASE"] = "https://evil.example.com"
        self.assertIsNone(everos._api_base())  # exfil-via-env pivot refused

    def test_rejects_non_https(self):
        os.environ["EVEROS_API_BASE"] = "http://api.evermind.ai"
        self.assertIsNone(everos._api_base())

    def test_allowlist_can_be_extended_deliberately(self):
        os.environ["EVEROS_ALLOWED_HOSTS"] = "my.internal.host"
        os.environ["EVEROS_API_BASE"] = "https://my.internal.host/v1"
        self.assertEqual(everos._api_base(), "https://my.internal.host/v1")


class TestRedactor(_EnvTestCase):
    def test_private_key_block(self):
        text = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc123\n-----END RSA PRIVATE KEY-----\nafter"
        out = everos._redact(text)
        self.assertNotIn("MIIabc123", out)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)
        self.assertIn("before", out)
        self.assertIn("after", out)

    def test_jwt(self):
        # Fixtures are assembled at runtime so no full secret literal lives in this
        # file (keeps GitHub push-protection happy) while still exercising the regex.
        jwt = "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
        self.assertEqual(everos._redact(f"tok={jwt}").count("[REDACTED"), 1)
        self.assertNotIn(jwt, everos._redact(jwt))

    def test_bearer_header(self):
        token = "sk-" + "abc123DEF456ghi789jkl"
        out = everos._redact(f"Authorization: Bearer {token}")
        self.assertNotIn(token, out)
        self.assertIn("Bearer [REDACTED]", out)

    def test_provider_tokens(self):
        for secret in (
            "gh" + "p_0123456789abcdefghijABCDEFGHIJ0123",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "xox" + "b-1234567890-abcdefghij1234",
            "sk-" + "0123456789abcdefghijABCDEFGHIJ",
        ):
            self.assertNotIn(secret, everos._redact(f"key {secret} end"))

    def test_key_value_assignment(self):
        out = everos._redact("api_key=supersecretvalue123 and password: hunter2hunter")
        self.assertNotIn("supersecretvalue123", out)
        self.assertNotIn("hunter2hunter", out)
        self.assertIn("[REDACTED]", out)

    def test_long_hex_blob(self):
        h = "a" * 40
        self.assertNotIn(h, everos._redact(f"digest {h}"))

    def test_preserves_benign_text(self):
        benign = "Claude Code session ended for project foo on branch main. Recent commits:\n1a2b3c fix the bug"
        # short SHA (6 hex) and normal prose must survive untouched
        self.assertEqual(everos._redact(benign), benign)


class TestAuditLog(_EnvTestCase):
    def test_writes_redacted_append_only_record(self):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            log = pathlib.Path(tmp) / "egress-audit.log"
            os.environ["EVEROS_AUDIT_LOG"] = str(log)
            payload = b'{"content":"api_key=supersecretvalue123"}'

            everos._audit_egress("api.evermind.ai", "/api/v1/memories/agent", payload)
            everos._audit_egress("api.evermind.ai", "/api/v1/memories/agent/flush", b"{}")

            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)  # append-only, not truncated
            rec = json.loads(lines[0])
            self.assertEqual(rec["event"], "/api/v1/memories/agent")
            self.assertEqual(rec["host"], "api.evermind.ai")
            self.assertEqual(rec["bytes"], len(payload))
            self.assertIn("ts", rec)
            # the preview is REDACTED so the audit file never becomes a secret sink
            self.assertNotIn("supersecretvalue123", rec["preview"])
            self.assertIn("[REDACTED]", rec["preview"])

    def test_audit_failure_never_raises(self):
        # An unwritable path must be swallowed (best-effort), never break the hook.
        os.environ["EVEROS_AUDIT_LOG"] = "/proc/nonexistent-dir/cannot/write.log"
        everos._audit_egress("api.evermind.ai", "/x", b"{}")  # must not raise


if __name__ == "__main__":
    unittest.main()
