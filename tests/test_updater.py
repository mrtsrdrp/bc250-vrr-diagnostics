"""Offline unit tests for manual update checker (no network requests)."""

from __future__ import annotations

import io
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from vrr_doctor import updater


class TestUpdater(unittest.TestCase):
    def test_parse_semver(self) -> None:
        self.assertEqual(updater.parse_semver("0.2.0"), (0, 2, 0))
        self.assertEqual(updater.parse_semver("v1.10.3"), (1, 10, 3))
        self.assertIsNone(updater.parse_semver("not-a-version"))
        self.assertIsNone(updater.parse_semver("0.2.0;rm"))

    def test_refuses_non_https_and_disallowed_hosts(self) -> None:
        with self.assertRaises(ValueError):
            updater._fetch_text("http://api.github.com/repos/mrtsrdrp/bc250-vrr-diagnostics/releases/latest")
        with self.assertRaises(ValueError):
            updater._fetch_text("https://evil.example/version")
        with self.assertRaises(ValueError):
            updater._fetch_text("https://user:pass@api.github.com/repos/mrtsrdrp/bc250-vrr-diagnostics/releases/latest")
        with self.assertRaises(ValueError):
            updater._fetch_text("https://api.github.com:8443/repos/mrtsrdrp/bc250-vrr-diagnostics/releases/latest")

    def test_redirect_handler_rejects_downgrade(self) -> None:
        handler = updater._HttpsOnlyRedirectHandler()
        req = urllib.request.Request(updater.LATEST_RELEASE_URL)
        with self.assertRaises(ValueError):
            handler.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, "http://api.github.com/x")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, "https://evil.example/x")

    def test_up_to_date_from_release(self) -> None:
        with patch.object(updater, "_fetch_text", return_value='{"tag_name": "v0.2.0", "body": "- Fix A\\r\\n- Fix B"}'):
            res = updater.check_for_updates("0.2.0")
        self.assertFalse(res.update_available)
        self.assertEqual(res.source, "release")
        self.assertEqual(res.target_ref, "v0.2.0")
        self.assertEqual(res.release_notes, "- Fix A\n- Fix B")
        self.assertIn("v0.2.0 is the latest version", res.message)

    def test_release_notes_truncated(self) -> None:
        long_body = "x" * (updater._MAX_NOTES_CHARS + 500)
        payload = '{"tag_name": "v0.3.0", "body": "' + long_body + '"}'
        with patch.object(updater, "_fetch_text", return_value=payload):
            res = updater.check_for_updates("0.2.0")
        self.assertTrue(res.update_available)
        self.assertTrue(res.release_notes.endswith("(truncated)"))
        self.assertLessEqual(len(res.release_notes), updater._MAX_NOTES_CHARS)

    def test_release_notes_sanitized(self) -> None:
        dirty = "Line1\rLine2\x00Null\x1b[31mRed\x1b[0m\u202eBidi\x07Bell"
        cleaned = updater._sanitize_release_notes(dirty)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertEqual(cleaned, "Line1\nLine2NullRedBidiBell")

    def test_non_string_body_and_http_500(self) -> None:
        with patch.object(updater, "_fetch_text", return_value='{"tag_name": "v0.3.0", "body": null}'):
            res = updater.check_for_updates("0.2.0")
        self.assertEqual(res.release_notes, "")
        with patch.object(
            updater,
            "_fetch_text",
            side_effect=urllib.error.HTTPError(updater.LATEST_RELEASE_URL, 500, "Server Error", {}, None),
        ):
            with self.assertRaises(RuntimeError):
                updater.check_for_updates("0.2.0")

    def test_non_dict_json_falls_back_to_main(self) -> None:
        def fake_fetch(url: str, timeout: int = 10) -> str:
            if "releases/latest" in url:
                return "[]"
            return '__version__ = "0.2.0"\n'

        with patch.object(updater, "_fetch_text", side_effect=fake_fetch):
            res = updater.check_for_updates("0.2.0")
        self.assertFalse(res.update_available)
        self.assertEqual(res.source, "main")

    def test_update_available_fallback_main(self) -> None:
        def fake_fetch(url: str, timeout: int = 10) -> str:
            if "releases/latest" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return '__version__ = "0.3.1"\n'

        with patch.object(updater, "_fetch_text", side_effect=fake_fetch):
            res = updater.check_for_updates("0.2.0")
        self.assertTrue(res.update_available)
        self.assertEqual(res.source, "main")
        self.assertEqual(res.target_ref, "main")
        self.assertIn("v0.2.0", res.message)
        self.assertIn("v0.3.1", res.message)
        self.assertIn("Would you like to start?", res.message)

    def test_refuses_update_as_root_and_bad_ref(self) -> None:
        with patch.object(updater.os, "geteuid", return_value=0):
            with self.assertRaises(RuntimeError):
                updater.perform_user_space_update("main")
        with patch.object(updater.os, "geteuid", return_value=1000):
            with self.assertRaises(ValueError):
                updater.perform_user_space_update("bad;ref")
            with self.assertRaises(ValueError):
                updater.perform_user_space_update("v0.2.6\n")


if __name__ == "__main__":
    unittest.main()
