"""Offline unit tests for manual update checker (no network requests)."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from vrr_doctor import updater


class TestUpdater(unittest.TestCase):
    def test_parse_semver(self) -> None:
        self.assertEqual(updater.parse_semver("0.2.0"), (0, 2, 0))
        self.assertEqual(updater.parse_semver("v1.10.3"), (1, 10, 3))
        self.assertIsNone(updater.parse_semver("not-a-version"))

    def test_refuses_non_https_url(self) -> None:
        with self.assertRaises(ValueError):
            updater._fetch_text("http://example.com/version")

    def test_up_to_date_from_release(self) -> None:
        with patch.object(updater, "_fetch_text", return_value='{"tag_name": "v0.2.0"}'):
            res = updater.check_for_updates("0.2.0")
        self.assertFalse(res.update_available)
        self.assertEqual(res.source, "release")
        self.assertIn("v0.2.0 is the latest version", res.message)

    def test_update_available_fallback_main(self) -> None:
        import urllib.error

        def fake_fetch(url: str, timeout: int = 10) -> str:
            if "releases/latest" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return '__version__ = "0.3.1"\n'

        with patch.object(updater, "_fetch_text", side_effect=fake_fetch):
            res = updater.check_for_updates("0.2.0")
        self.assertTrue(res.update_available)
        self.assertEqual(res.source, "main")
        self.assertIn("v0.2.0", res.message)
        self.assertIn("v0.3.1", res.message)
        self.assertIn("Would you like to start?", res.message)


if __name__ == "__main__":
    unittest.main()
