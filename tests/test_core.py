"""Synthetic unit tests for vrr-doctor (contains zero personal or real monitor data)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from vrr_doctor.actions import _ROOT_READ_VALIDATE_EDID, build_bazzite_install_plan
from vrr_doctor.core import (
    ConnectorReport,
    SystemInfo,
    _check_cmdline_issues,
    _max_displayid_hfreq_khz,
    _md_safe,
    _parse_amd_vsdb,
    analyze_edid,
    build_sanitized_report,
    patch_edid_range_flag,
)


def _make_synthetic_edid(
    revision: int = 4,
    continuous_freq: bool = True,
    range_flags: int = 0x00,
    min_vfreq: int = 48,
    max_vfreq: int = 165,
    serial_ascii: str = "SYNTH-SECRET-999",
) -> bytes:
    """Build a valid 128-byte synthetic EDID 1.x block for testing."""
    data = bytearray(128)
    data[0:8] = b"\x00\xff\xff\xff\xff\xff\xff\x00"
    word = (20 << 10) | (19 << 5) | 20  # "TST"
    data[8] = (word >> 8) & 0xFF
    data[9] = word & 0xFF
    data[10:12] = (0x1234).to_bytes(2, "little")
    data[12:16] = (0xDEADBEEF).to_bytes(4, "little")  # binary serial (must never leak)
    data[18] = 1
    data[19] = revision
    data[24] = 0x3E | (0x01 if continuous_freq else 0x00)

    # Descriptor 1 (0x36): ASCII serial (must never leak)
    data[0x36:0x3A] = b"\x00\x00\x00\xff"
    sbytes = serial_ascii.encode("ascii")[:12]
    data[0x3B : 0x3B + len(sbytes)] = sbytes
    data[0x3B + len(sbytes)] = 0x0A

    # Descriptor 2 (0x48): Model name "TESTMON"
    data[0x48:0x4C] = b"\x00\x00\x00\xfc"
    data[0x4D:0x54] = b"TESTMON"
    data[0x54] = 0x0A

    # Descriptor 3 (0x5A): Display Range Limits (0xFD)
    data[0x5A:0x5E] = b"\x00\x00\x00\xfd"
    data[0x5E] = 0x00
    data[0x5F] = min_vfreq
    data[0x60] = max_vfreq
    data[0x61] = 70
    data[0x62] = 240
    data[0x63] = 80
    data[0x64] = range_flags
    data[0x65] = 0x0A

    data[0x7F] = (256 - (sum(data[:0x7F]) % 256)) % 256
    return bytes(data)


class TestVrrDoctorCore(unittest.TestCase):
    def test_analyze_and_patch_gtf_edid(self) -> None:
        raw = _make_synthetic_edid(range_flags=0x00)
        info = analyze_edid(raw)
        self.assertTrue(info.checksums_ok)
        self.assertTrue(info.patchable_range_flag)
        self.assertEqual(info.manufacturer, "TST")
        self.assertEqual(info.model_name, "TESTMON")
        self.assertEqual(info.range_desc.flags_offset, 0x64)

        patched, meta = patch_edid_range_flag(raw)
        self.assertEqual(meta["bytes_changed"], 2)
        self.assertEqual(patched[0x64], 0x01)
        self.assertEqual(sum(patched) % 256, 0)
        diff = [i for i in range(len(raw)) if raw[i] != patched[i]]
        self.assertEqual(diff, [0x64, 0x7F])

        after = analyze_edid(patched)
        self.assertTrue(after.checksums_ok)
        self.assertFalse(after.patchable_range_flag)

    def test_refuses_non_gtf_or_old_revision(self) -> None:
        for kw in (
            {"revision": 3},
            {"continuous_freq": False},
            {"range_flags": 0x04},
            {"min_vfreq": 60, "max_vfreq": 65},
        ):
            raw = _make_synthetic_edid(**kw)
            self.assertFalse(analyze_edid(raw).patchable_range_flag)
            with self.assertRaises(ValueError):
                patch_edid_range_flag(raw)

    def test_refuses_bad_checksum(self) -> None:
        raw = bytearray(_make_synthetic_edid())
        raw[10] ^= 0xFF
        self.assertFalse(analyze_edid(bytes(raw)).checksums_ok)
        with self.assertRaises(ValueError):
            patch_edid_range_flag(bytes(raw))

    def test_malformed_displayid_and_vsdb_do_not_crash(self) -> None:
        base = bytearray(_make_synthetic_edid())
        base[0x7E] = 1
        base[0x7F] = (256 - (sum(base[:0x7F]) % 256)) % 256

        # Malformed DisplayID extension with tag 0x03 near end of block
        did = bytearray(128)
        did[0] = 0x70
        did[2] = 121  # payload_len
        did[121] = 0x03
        did[122] = 0x01
        did[123] = 25  # intentionally exceeds end (126)
        self.assertIsNone(_max_displayid_hfreq_khz(bytes(base + did)))

        # Malformed CTA-861 extension where VSDB length exceeds dtd_start
        cta = bytearray(128)
        cta[0] = 0x02
        cta[2] = 10  # dtd_start
        cta[4] = (3 << 5) | 20  # tag=3, length=20 > dtd_start
        self.assertEqual(_parse_amd_vsdb(bytes(cta)), (False, None, None, None))

    def test_sanitized_report_scrubs_serials_and_cmdline_values(self) -> None:
        raw = _make_synthetic_edid(serial_ascii="TOPSECRET123")
        info = analyze_edid(raw)
        sys_info = SystemInfo(
            os_pretty="Example Linux",
            kernel_release="7.0.0-example",
            is_ostree=True,
            has_rpm_ostree=True,
            initramfs_regenerate=True,
            session_type="wayland",
            desktop="KDE",
            gpu_summary=["Example GPU"],
            cmdline_issues=_check_cmdline_issues("video=video=DP-1:SECRETVALUE"),
        )
        rep = ConnectorReport(
            card="card1",
            connector="card1-DP-1",
            short_name="DP-1",
            connector_id=1,
            enabled="enabled",
            modes_sample=["2560x1440"],
            vrr_capable=0,
            max_bpc=10,
            colorspace="BT2020_RGB",
            subconnector="Native",
            hdr_metadata_active=True,
            vrr_range_min=0,
            vrr_range_max=0,
            dpcd_rev=0x12,
            dpcd_max_downspread=0xC0,
            dpcd_ignore_msa=True,
            dpcd_ext_ignore_msa=True,
            kde_vrr_policy="Never",
            edid=info,
            edid_path="/sys/class/drm/card1-DP-1/edid",
            dp_aux_path="/dev/drm_dp_aux0",
            findings=[],
        )
        md = build_sanitized_report(sys_info, [rep])
        self.assertNotIn("TOPSECRET123", md)
        self.assertNotIn("SECRETVALUE", md)
        self.assertNotIn("deadbeef", md.lower())
        self.assertNotIn("/home/", md)
        self.assertEqual(_md_safe("foo`bar\nbaz"), "foobarbaz")

    def test_root_edid_validator_rejects_symlinks_and_bad_edid(self) -> None:
        ns: dict = {}
        exec(_ROOT_READ_VALIDATE_EDID, ns)
        read_valid = ns["_read_valid_edid"]

        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.bin"
            good.write_bytes(_make_synthetic_edid())
            self.assertEqual(len(read_valid(str(good))), 128)

            sym = Path(td) / "sym.bin"
            os.symlink(good, sym)
            with self.assertRaises(OSError):
                read_valid(str(sym))

            bad = Path(td) / "bad.bin"
            bad.write_bytes(b"not an edid" * 20)
            with self.assertRaises(ValueError):
                read_valid(str(bad))

    def test_bazzite_install_plan_checks_initramfs_regen(self) -> None:
        info = analyze_edid(_make_synthetic_edid())
        rep = ConnectorReport(
            card="card1",
            connector="card1-DP-1",
            short_name="DP-1",
            connector_id=1,
            enabled="enabled",
            modes_sample=[],
            vrr_capable=0,
            max_bpc=10,
            colorspace=None,
            subconnector="Native",
            hdr_metadata_active=False,
            vrr_range_min=None,
            vrr_range_max=None,
            dpcd_rev=None,
            dpcd_max_downspread=None,
            dpcd_ignore_msa=None,
            dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None,
            edid=info,
            edid_path="/sys/class/drm/card1-DP-1/edid",
            dp_aux_path=None,
            findings=[],
        )
        no_regen = SystemInfo("Bazzite", "7.0", True, True, False, "wayland", "KDE", [], [])
        self.assertFalse(build_bazzite_install_plan(no_regen, rep, Path("/tmp/x.bin"))["supported"])
        ok_sys = SystemInfo("Bazzite", "7.0", True, True, True, "wayland", "KDE", [], [])
        self.assertTrue(build_bazzite_install_plan(ok_sys, rep, Path("/tmp/x.bin"))["supported"])


if __name__ == "__main__":
    unittest.main()
