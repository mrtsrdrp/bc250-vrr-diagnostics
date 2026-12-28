"""Offline unit tests for streaming progress runner, nonce stages, and sanitization."""

from __future__ import annotations

import subprocess
import sys
import time
import unittest

from vrr_doctor.actions import _MAX_STREAM_BYTES, _clean_stage, _new_stage_prefix, _run_with_progress


class TestActionsProgress(unittest.TestCase):
    def test_clean_stage_strips_ansi_osc_bidi_and_controls(self) -> None:
        raw = (
            "\x1b[31mReading\x1b[0m"
            "\x1b]0;spoofed-title\x07"
            "\x00\r\n DPCD\u202e\u200b\ufeff\x07 "
            + ("x" * 200)
        )
        cleaned = _clean_stage(raw)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("spoofed-title", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\u200b", cleaned)
        self.assertNotIn("\ufeff", cleaned)
        self.assertTrue(cleaned.startswith("Reading DPCD"))
        self.assertLessEqual(len(cleaned), 160)

    def test_run_with_progress_nonce_streams_stages_and_preserves_spoofed_stdout(self) -> None:
        pfx = _new_stage_prefix()
        code = (
            "import sys\n"
            f"pfx = {pfx!r}\n"
            "print(pfx + 'Step 1', flush=True)\n"
            "print('@@STAGE:spoofed line from child', flush=True)\n"
            "print('payload line', flush=True)\n"
            "print('stderr note', file=sys.stderr, flush=True)\n"
        )
        stages: list[str] = []
        stdout, stderr = _run_with_progress(
            [sys.executable, "-I", "-c", code],
            timeout=10,
            progress_cb=stages.append,
            stage_prefix=pfx,
        )
        self.assertEqual(stages, ["Step 1"])
        self.assertIn("@@STAGE:spoofed line from child", stdout)
        self.assertIn("payload line", stdout)
        self.assertEqual(stderr.strip(), "stderr note")

    def test_run_with_progress_caps_single_long_line_without_newline(self) -> None:
        pfx = _new_stage_prefix()
        code = f"import sys; sys.stdout.write('A' * ({_MAX_STREAM_BYTES} + 20000)); sys.stdout.flush()"
        stdout, _ = _run_with_progress(
            [sys.executable, "-I", "-c", code], timeout=10, stage_prefix=pfx
        )
        self.assertEqual(len(stdout), _MAX_STREAM_BYTES)

    def test_run_with_progress_nonzero_raises_called_process_error(self) -> None:
        code = "import sys; print('auth failed', file=sys.stderr); sys.exit(126)"
        with self.assertRaises(subprocess.CalledProcessError) as ctx:
            _run_with_progress([sys.executable, "-I", "-c", code], timeout=10)
        self.assertEqual(ctx.exception.returncode, 126)
        self.assertIn("auth failed", ctx.exception.stderr)

    def test_run_with_progress_timeout_returns_even_with_grandchild_holding_pipe(self) -> None:
        code = (
            "import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(5)'])\n"
            "time.sleep(5)\n"
        )
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            _run_with_progress([sys.executable, "-I", "-c", code], timeout=1)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.0, f"Timeout hung too long: {elapsed:.2f}s")

    def test_run_with_progress_cb_exception_cleans_up(self) -> None:
        pfx = _new_stage_prefix()
        code = (
            "import time\n"
            f"print({pfx!r} + 'Boom', flush=True)\n"
            "time.sleep(10)\n"
        )

        def boom(_msg: str) -> None:
            raise RuntimeError("callback failed")

        t0 = time.monotonic()
        with self.assertRaises(RuntimeError):
            _run_with_progress(
                [sys.executable, "-I", "-c", code],
                timeout=10,
                progress_cb=boom,
                stage_prefix=pfx,
            )
        self.assertLess(time.monotonic() - t0, 2.0)


if __name__ == "__main__":
    unittest.main()
