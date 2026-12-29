"""Synthetic unit tests for vrr-doctor (contains zero personal or real monitor data)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from vrr_doctor import __version__
from vrr_doctor.actions import _ROOT_READ_VALIDATE_EDID, build_bazzite_install_plan
from vrr_doctor.core import (
    ConnectorReport,
    SystemInfo,
    _check_cmdline_issues,
    _detect_connector_driver,
    _max_displayid_hfreq_khz,
    _md_safe,
    _parse_amd_vsdb,
    _parse_hdmi_caps,
    _parse_hdmi_forum_vsdb,
    _read_gnome_vrr_enabled,
    analyze_edid,
    apply_kernel_vrr_log,
    apply_privileged_probe,
    build_overview_items,
    build_pipeline_nodes,
    build_sanitized_report,
    carry_forward_probe,
    format_dp_link,
    format_dpcd_rev,
    parse_freesync_dmesg,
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
            edid_firmware_override_active=True,
            cmdline_issues=_check_cmdline_issues("drm.edid_firmware=DP-1:SECRETEDID video=video=DP-1:SECRETVALUE"),
        )
        rep = ConnectorReport(
            card="card1",
            connector="card1-DP-1",
            short_name="DP-1",
            connector_id=1,
            driver="amdgpu",
            enabled="enabled",
            modes_sample=["2560x1440"],
            vrr_capable=0,
            max_bpc=10,
            colorspace="BT2020_RGB",
            subconnector="Native",
            hdr_metadata_active=True,
            probe_executed=False,
            vrr_range_min=None,
            vrr_range_max=None,
            dpcd_rev=None,
            dpcd_max_downspread=None,
            dpcd_ignore_msa=None,
            dpcd_ext_ignore_msa=None,
            kde_vrr_policy="Never",
            edid=info,
            edid_path="/sys/class/drm/card1-DP-1/edid",
            dp_aux_path="/dev/drm_dp_aux0",
            findings=[],
        )
        md = build_sanitized_report(sys_info, [rep])
        self.assertNotIn("TOPSECRET123", md)
        self.assertNotIn("SECRETVALUE", md)
        self.assertNotIn("SECRETEDID", md)
        self.assertNotIn("deadbeef", md.lower())
        self.assertNotIn("/home/", md)
        self.assertEqual(_md_safe("foo`bar\nbaz"), "foobarbaz")
        self.assertIn(f"bc250-vrr-diagnostics v{__version__}", md)
        self.assertIn("**`drm.edid_firmware` cmdline active:** `yes`", md)
        self.assertIn("**Kernel driver:** `amdgpu`", md)
        self.assertIn("**Top mode:** `2560x1440`", md)
        self.assertIn("**Deep probe (debugfs/DPCD):** `not run`", md)
        self.assertIn("**Extension blocks:** `none`", md)

        # After probe runs with missing values, report marks them unavailable explicitly
        apply_privileged_probe(rep, {"dpcd_rev": True, "dpcd_max_downspread": 300})
        md_unavail = build_sanitized_report(sys_info, [rep])
        self.assertIn("**Debugfs `vrr_range`:** `unavailable`", md_unavail)
        self.assertIn("**DPCD `0x00007`:** `unavailable`", md_unavail)
        self.assertNotIn("DPCD rev (`0x00000`)", md_unavail)
        self.assertNotIn("DPCD `0x02207`", md_unavail)

        # After probe runs with values, report prints exact values
        apply_privileged_probe(
            rep,
            {
                "vrr_range_min": 48,
                "vrr_range_max": 165,
                "dpcd_rev": 0x12,
                "dpcd_max_downspread": 0xC0,
                "dpcd_ext_max_downspread": 0xC0,
            },
        )
        md_probed = build_sanitized_report(sys_info, [rep])
        self.assertIn("**Debugfs `vrr_range`:** `48-165 Hz`", md_probed)
        self.assertIn("**DPCD rev (`0x00000`):** `0x12`", md_probed)
        self.assertIn("**DPCD `0x00007`:** `0xc0` (`IGNORE_MSA_TIMING_PARAM=True`)", md_probed)
        self.assertIn("**DPCD `0x02207` (ext):** `IGNORE_MSA_TIMING_PARAM=True`", md_probed)

        # DPCD 0x00007=0x80 with valid vrr_range explains it is not an EDID bug, and warns if 0x02207 differs
        apply_privileged_probe(
            rep,
            {
                "vrr_range_min": 48,
                "vrr_range_max": 165,
                "dpcd_rev": 0x14,
                "dpcd_max_downspread": 0x80,
                "dpcd_ext_max_downspread": 0xC0,
            },
        )
        md_dpcd = build_sanitized_report(sys_info, [rep])
        self.assertIn("EDID range (48-165 Hz) is already accepted by the kernel", md_dpcd)
        self.assertIn("DPCD extended cap 0x02207 disagrees with 0x00007", md_dpcd)

        # When vrr_range is 0-0 and 0x02207 is absent/matches, omit "already accepted" sentence
        rep.dpcd_ext_ignore_msa = None
        apply_privileged_probe(rep, {"vrr_range_min": 0, "vrr_range_max": 0, "dpcd_max_downspread": 0x80})
        md_zero = build_sanitized_report(sys_info, [rep])
        self.assertNotIn("already accepted by the kernel", md_zero)
        self.assertNotIn("disagrees with 0x00007", md_zero)

        # Reverse disagreement: 0x00007=0xC0 (True) vs 0x02207=0x00 (False)
        apply_privileged_probe(rep, {"dpcd_max_downspread": 0xC0, "dpcd_ext_max_downspread": 0x00})
        md_rev = build_sanitized_report(sys_info, [rep])
        self.assertIn("0x02207 IGNORE_MSA_TIMING_PARAM=False", md_rev)

    def test_analyze_edid_records_extension_blocks(self) -> None:
        base = bytearray(_make_synthetic_edid())
        base[0x7E] = 2
        base[0x7F] = (256 - (sum(base[:0x7F]) % 256)) % 256

        cta = bytearray(128)
        cta[0] = 0x02
        cta[1] = 0x03
        cta[2] = 0x04
        cta[0x7F] = (256 - (sum(cta[:0x7F]) % 256)) % 256

        did = bytearray(128)
        did[0] = 0x70
        did[1] = 0x20
        did[0x7F] = (256 - (sum(did[:0x7F]) % 256)) % 256

        info = analyze_edid(bytes(base + cta + did))
        self.assertTrue(info.checksums_ok)
        self.assertEqual(info.extension_blocks, ["CTA-861 rev3", "DisplayID v2.0"])

        # Two CTA-861 blocks with distinct AMD VSDBs (first-match wins) + unknown tag 0xF0
        def _cta_with_amd_vsdb(min_hz: int, max_hz: int) -> bytes:
            blk = bytearray(128)
            blk[0] = 0x02
            blk[1] = 0x03
            blk[2] = 13  # dtd_start (header 4 + 9-byte VSDB)
            blk[4] = (3 << 5) | 8  # tag=3 (VSDB), payload len=8
            blk[5:8] = b"\x1a\x00\x00"  # AMD OUI (little-endian)
            blk[8] = 0x01  # version
            blk[9] = 0x01  # caps
            blk[10] = min_hz
            blk[11] = max_hz
            blk[12] = 0x00
            blk[0x7F] = (256 - (sum(blk[:0x7F]) % 256)) % 256
            return bytes(blk)

        base3 = bytearray(_make_synthetic_edid())
        base3[0x7E] = 3
        base3[0x7F] = (256 - (sum(base3[:0x7F]) % 256)) % 256
        unk = bytearray(128)
        unk[0] = 0xF0
        unk[0x7F] = (256 - (sum(unk[:0x7F]) % 256)) % 256

        info3 = analyze_edid(bytes(base3) + _cta_with_amd_vsdb(48, 165) + _cta_with_amd_vsdb(60, 120) + bytes(unk))
        self.assertTrue(info3.checksums_ok)
        self.assertTrue(info3.has_amd_vsdb)
        self.assertEqual(info3.amd_vsdb_min_hz, 48)
        self.assertEqual(info3.amd_vsdb_max_hz, 165)
        self.assertEqual(info3.extension_blocks, ["CTA-861 rev3", "CTA-861 rev3", "0xf0"])

    def test_detect_connector_driver_and_edid_fw_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            conn_dir = Path(td) / "card1-DP-1"
            (conn_dir / "device").mkdir(parents=True)
            self.assertIsNone(_detect_connector_driver(conn_dir))

            # Fallback layout: cardN-DP-1/device/driver
            fake_drv = Path(td) / "bus" / "drivers" / "amdgpu"
            fake_drv.mkdir(parents=True)
            os.symlink(fake_drv, conn_dir / "device" / "driver")
            self.assertEqual(_detect_connector_driver(conn_dir), "amdgpu")

            # Standard Linux DRM layout: cardN-DP-1/device/device/driver takes priority over device/driver
            (conn_dir / "device" / "device").mkdir(parents=True)
            fake_xe = Path(td) / "bus" / "drivers" / "xe"
            fake_xe.mkdir(parents=True)
            os.symlink(fake_xe, conn_dir / "device" / "device" / "driver")
            self.assertEqual(_detect_connector_driver(conn_dir), "xe")

            # Broken device/device/driver symlink falls back cleanly to device/driver
            (conn_dir / "device" / "device" / "driver").unlink()
            os.symlink(Path(td) / "does-not-exist", conn_dir / "device" / "device" / "driver")
            self.assertEqual(_detect_connector_driver(conn_dir), "amdgpu")

        # Verify False renders `no` and non-prefix tokens do not match
        self.assertFalse(any(t.startswith("drm.edid_firmware=") for t in "foo=drm.edid_firmware=bar".split()))
        sys_no = SystemInfo("Example Linux", "7.0", False, False, False, "wayland", "KDE", [], False, [])
        self.assertIn("**`drm.edid_firmware` cmdline active:** `no`", build_sanitized_report(sys_no, []))

    def test_carry_forward_probe_preserves_only_matching_display(self) -> None:
        edid_a = analyze_edid(_make_synthetic_edid(range_flags=0x01))
        edid_b = analyze_edid(_make_synthetic_edid(range_flags=0x00))
        sys_info = SystemInfo("Example Linux", "7.0", False, False, False, "wayland", "KDE", [], False, [])

        def _make_rep(conn: str, edid):
            return ConnectorReport(
                card="card1", connector=conn, short_name="DP-1", connector_id=1, driver="amdgpu",
                enabled="enabled", modes_sample=["3440x1440"], vrr_capable=0, max_bpc=10,
                colorspace="Default", subconnector="Native", hdr_metadata_active=False,
                probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
                dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
                kde_vrr_policy="Automatic", edid=edid, edid_path="", dp_aux_path=None, findings=[],
            )

        old = _make_rep("card1-DP-1", edid_a)
        new_unprobed = _make_rep("card1-DP-1", edid_a)
        self.assertFalse(carry_forward_probe(old, new_unprobed))

        apply_privileged_probe(
            old,
            {"vrr_range_min": 48, "vrr_range_max": 165, "dpcd_rev": 0x12, "dpcd_max_downspread": 0x80, "dpcd_ext_max_downspread": 0x80},
        )
        # Same connector + same EDID SHA-256 -> preserves probe values & marks cached
        new_same = _make_rep("card1-DP-1", edid_a)
        self.assertTrue(carry_forward_probe(old, new_same))
        self.assertTrue(new_same.probe_executed)
        self.assertTrue(new_same.probe_cached)
        self.assertEqual(new_same.dpcd_max_downspread, 0x80)
        self.assertEqual(new_same.dpcd_rev, 0x12)
        self.assertFalse(new_same.dpcd_ext_ignore_msa)
        self.assertTrue(any("kept from an earlier run" in msg for _, msg in new_same.findings))
        md_cached = build_sanitized_report(sys_info, [new_same])
        self.assertIn("cached from prior run", md_cached)
        self.assertIn("DPCD `0x00007`:** `0x80`", md_cached)

        # Fresh Deep Probe clears probe_cached and any omitted prior fields
        apply_privileged_probe(new_same, {"dpcd_rev": 0x14, "dpcd_max_downspread": 0xC0})
        self.assertFalse(new_same.probe_cached)
        self.assertIsNone(new_same.vrr_range_min)
        self.assertIsNone(new_same.vrr_range_max)
        self.assertIsNone(new_same.dpcd_ext_ignore_msa)
        self.assertFalse(any("kept from an earlier run" in msg for _, msg in new_same.findings))
        self.assertNotIn("cached from prior run", build_sanitized_report(sys_info, [new_same]))

        # Different EDID (monitor swap or RAM override) -> refuses to carry over stale values
        new_diff_edid = _make_rep("card1-DP-1", edid_b)
        self.assertFalse(carry_forward_probe(old, new_diff_edid))
        self.assertFalse(new_diff_edid.probe_executed)

        # Different connector or missing EDID (on either side) -> refuses
        self.assertFalse(carry_forward_probe(old, _make_rep("card1-DP-2", edid_a)))
        self.assertFalse(carry_forward_probe(old, _make_rep("card1-DP-1", None)))
        old_no_edid = _make_rep("card1-DP-1", None)
        apply_privileged_probe(old_no_edid, {"dpcd_max_downspread": 0x80})
        self.assertFalse(carry_forward_probe(old_no_edid, _make_rep("card1-DP-1", edid_a)))

    def test_build_overview_items_three_sections_and_help(self) -> None:
        edid = analyze_edid(_make_synthetic_edid(range_flags=0x01))
        rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3440x1440"], vrr_capable=0, max_bpc=10,
            colorspace="Default", subconnector="Native", hdr_metadata_active=False,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy="Automatic", edid=edid, edid_path="", dp_aux_path=None, findings=[],
        )

        # Before Deep Probe: basic populated, 3 probe rows + 1 log row pending
        before = build_overview_items(rep)
        basic = [i for i in before if i.section == "basic"]
        probe = [i for i in before if i.section == "probe"]
        log_sec = [i for i in before if i.section == "log"]
        self.assertTrue(len(basic) >= 5)
        self.assertEqual([i.key for i in probe], ["probe_vrr_range", "probe_dpcd_base", "probe_dpcd_ext"])
        self.assertEqual([i.key for i in log_sec], ["probe_kernel_log"])
        self.assertTrue(all(i.level == "pending" for i in probe + log_sec))
        for it in before:
            self.assertTrue(it.label and it.summary and it.what_it_is and it.what_it_means)

        # After Deep Probe with DPCD 0x80 + 48-165 Hz + ext 0x80
        apply_privileged_probe(
            rep,
            {"vrr_range_min": 48, "vrr_range_max": 165, "dpcd_rev": 0x12, "dpcd_max_downspread": 0x80, "dpcd_ext_max_downspread": 0x80},
        )
        p_map = {i.key: i for i in build_overview_items(rep) if i.section == "probe"}
        self.assertEqual(p_map["probe_vrr_range"].level, "ok")
        self.assertEqual(p_map["probe_dpcd_base"].level, "error")
        self.assertIn("OSD", p_map["probe_dpcd_base"].what_it_means)
        self.assertEqual(p_map["probe_dpcd_ext"].level, "error")

        # After OSD toggle on: all ok
        apply_privileged_probe(
            rep,
            {"vrr_range_min": 48, "vrr_range_max": 165, "dpcd_rev": 0x12, "dpcd_max_downspread": 0xC0, "dpcd_ext_max_downspread": 0xC0},
        )
        p_ok = {i.key: i for i in build_overview_items(rep) if i.section == "probe"}
        self.assertEqual(p_ok["probe_vrr_range"].level, "ok")
        self.assertEqual(p_ok["probe_dpcd_base"].level, "ok")
        self.assertEqual(p_ok["probe_dpcd_ext"].level, "ok")
        self.assertEqual(p_ok["probe_link_mode"].level, "info")
        l_pend = {i.key: i for i in build_overview_items(rep) if i.section == "log"}
        self.assertEqual(l_pend["probe_kernel_log"].level, "pending")
        apply_kernel_vrr_log(rep, {"saw_caps_line": True, "vrr_capable": 1, "min_vfreq": 48, "max_vfreq": 165})
        l_done = {i.key: i for i in build_overview_items(rep) if i.section == "log"}
        self.assertEqual(l_done["probe_kernel_log"].level, "ok")

        # Extended cap absent (normal DP 1.2) -> info; disagreement -> warn
        apply_privileged_probe(rep, {"vrr_range_min": 48, "vrr_range_max": 165, "dpcd_max_downspread": 0xC0})
        self.assertEqual({i.key: i for i in build_overview_items(rep)}["probe_dpcd_ext"].level, "info")

        apply_privileged_probe(rep, {"dpcd_max_downspread": 0x80, "dpcd_ext_max_downspread": 0xC0})
        self.assertEqual({i.key: i for i in build_overview_items(rep)}["probe_dpcd_ext"].level, "warn")

        # Non-DP connector with unreadable DPCD reports Unavailable (not "normal on DP 1.2")
        hdmi_rep = ConnectorReport(
            card="card1", connector="card1-HDMI-A-1", short_name="HDMI-A-1", connector_id=2, driver="amdgpu",
            enabled="enabled", modes_sample=["1920x1080"], vrr_capable=None, max_bpc=8,
            colorspace="Default", subconnector=None, hdr_metadata_active=False,
            probe_executed=True, vrr_range_min=0, vrr_range_max=0, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=edid, edid_path="/sys/class/drm/card1-HDMI-A-1/edid",
            dp_aux_path="/dev/drm_dp_aux0", findings=[], probe_cached=True,
        )
        hm = {i.key: i for i in build_overview_items(hdmi_rep)}
        self.assertEqual(hm["vrr_capable"].summary, "Unavailable")
        self.assertNotIn("kde_policy", hm)
        self.assertEqual(hm["probe_vrr_range"].level, "error")
        self.assertEqual(hm["probe_dpcd_base"].level, "info")
        self.assertEqual(hm["probe_dpcd_ext"].summary, "Unavailable")
        self.assertNotIn("DP 1.2", hm["probe_dpcd_ext"].summary)
        for pk in ("probe_vrr_range", "probe_dpcd_base", "probe_dpcd_ext"):
            self.assertIn("Cached from prior run", hm[pk].what_it_means)

        # Zero-PII boundary check on OverviewItem text
        for it in hm.values():
            blob = f"{it.label} {it.summary} {it.what_it_is} {it.what_it_means}"
            self.assertNotIn("/sys/class/", blob)
            self.assertNotIn("/dev/drm_dp_aux", blob)
            self.assertNotIn(edid.sha256, blob)
            self.assertNotIn(edid.model_name, blob)
            self.assertNotIn(edid.manufacturer, blob)

        # Missing EDID + PCON warning render cleanly
        rep.edid = None
        rep.subconnector = "HDMI"
        rep.short_name = "DP-1"
        missing_map = {i.key: i for i in build_overview_items(rep)}
        self.assertEqual(missing_map["edid_missing"].level, "error")
        self.assertEqual(missing_map["connection"].level, "warn")

    def test_hdmi_forum_vsdb_parser(self) -> None:
        def _cta_hf(vrr_min: int, vrr_max: int, include_max: bool = True) -> bytes:
            blk = bytearray(128)
            blk[0] = 0x02
            blk[1] = 0x03
            length = 10 if include_max else 9
            blk[2] = 4 + 1 + length
            blk[4] = (3 << 5) | length
            blk[5:8] = b"\xd8\x5d\xc4"  # HDMI Forum OUI LE
            blk[8] = 0x01  # version
            blk[13] = (vrr_min & 0x3F) | (((vrr_max >> 8) & 0x03) << 6)
            if include_max:
                blk[14] = vrr_max & 0xFF
            blk[0x7F] = (256 - (sum(blk[:0x7F]) % 256)) % 256
            return bytes(blk)

        self.assertEqual(_parse_hdmi_forum_vsdb(_cta_hf(40, 120)), (True, 40, 120))
        self.assertEqual(_parse_hdmi_forum_vsdb(_cta_hf(48, 0)), (True, 48, None))
        self.assertEqual(_parse_hdmi_forum_vsdb(_cta_hf(40, 0, include_max=False)), (True, 40, None))
        # Invalid vrr_min > 48 or vrr_max < 100, plus 10-bit max (1023), truncated/malformed blocks
        self.assertEqual(_parse_hdmi_forum_vsdb(_cta_hf(60, 120)), (False, None, None))
        self.assertEqual(_parse_hdmi_forum_vsdb(_cta_hf(40, 75)), (False, None, None))
        self.assertEqual(_parse_hdmi_forum_vsdb(_cta_hf(40, 1023)), (True, 40, 1023))
        self.assertEqual(_parse_hdmi_forum_vsdb(b"\x02\x03"), (False, None, None))

        # Native DP + HF-VSDB-only must NOT claim "AMD FreeSync VSDB is used over HDMI"
        base_dp = bytearray(_make_synthetic_edid(revision=4, range_flags=0x01))
        base_dp[0x7E] = 1
        base_dp[0x7F] = (256 - (sum(base_dp[:0x7F]) % 256)) % 256
        dp_hf_rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3840x2160"], vrr_capable=0, max_bpc=10,
            colorspace="Default", subconnector="Native", hdr_metadata_active=False,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=analyze_edid(bytes(base_dp) + _cta_hf(40, 120)),
            edid_path="", dp_aux_path=None, findings=[],
        )
        dp_hf_item = {i.key: i for i in build_overview_items(dp_hf_rep)}["edid_ext_vrr"]
        self.assertIn("HDMI Forum VRR (HF-VSDB)", dp_hf_item.what_it_means)
        self.assertNotIn("AMD FreeSync VSDB", dp_hf_item.what_it_means)

        # analyze_edid records HF-VSDB and PCON copy avoids misleading "native DisplayPort"
        base = bytearray(_make_synthetic_edid(revision=3, continuous_freq=False, range_flags=0x00))
        base[0x7E] = 1
        base[0x7F] = (256 - (sum(base[:0x7F]) % 256)) % 256
        info = analyze_edid(bytes(base) + _cta_hf(40, 120))
        self.assertTrue(info.has_hdmi_forum_vrr)
        self.assertEqual((info.hf_vrr_min_hz, info.hf_vrr_max_hz), (40, 120))
        self.assertFalse(info.patchable_range_flag)

        pcon_rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3840x2160"], vrr_capable=0, max_bpc=10,
            colorspace="BT2020_RGB", subconnector="HDMI", hdr_metadata_active=True,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=info, edid_path="", dp_aux_path=None, findings=[],
        )
        items = {i.key: i for i in build_overview_items(pcon_rep)}
        self.assertIn("HF-VSDB (40–120 Hz)", items["edid_ext_vrr"].summary)
        self.assertIn("PCON", items["edid_ext_vrr"].what_it_means)
        self.assertNotIn("ignores it on native DisplayPort", items["edid_ext_vrr"].what_it_means)

    def test_gnome_vrr_detection_and_overview_row(self) -> None:
        from unittest import mock

        with mock.patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "KDE"}):
            self.assertIsNone(_read_gnome_vrr_enabled())
        with (
            mock.patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "GNOME"}),
            mock.patch("vrr_doctor.core.shutil.which", return_value="/usr/bin/gsettings"),
            mock.patch("vrr_doctor.core.subprocess.check_output", return_value="['variable-refresh-rate']\n"),
        ):
            self.assertTrue(_read_gnome_vrr_enabled())
        with (
            mock.patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}),
            mock.patch("vrr_doctor.core.shutil.which", return_value="/usr/bin/gsettings"),
            mock.patch("vrr_doctor.core.subprocess.check_output", return_value='["variable-refresh-rate"]\n'),
        ):
            self.assertTrue(_read_gnome_vrr_enabled())
        with (
            mock.patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "GNOME"}),
            mock.patch("vrr_doctor.core.shutil.which", return_value="/usr/bin/gsettings"),
            mock.patch("vrr_doctor.core.subprocess.check_output", return_value="['not-variable-refresh-rate']\n"),
        ):
            self.assertFalse(_read_gnome_vrr_enabled())
        with (
            mock.patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "GNOME"}),
            mock.patch("vrr_doctor.core.shutil.which", return_value=None),
        ):
            self.assertIsNone(_read_gnome_vrr_enabled())

        sys_off = SystemInfo("Bazzite", "7.3", True, True, False, "wayland", "GNOME", [], False, [], gnome_vrr_enabled=False)
        edid = analyze_edid(_make_synthetic_edid(range_flags=0x01))
        rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3840x2160"], vrr_capable=0, max_bpc=10,
            colorspace="Default", subconnector="Native", hdr_metadata_active=False,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=edid, edid_path="", dp_aux_path=None, findings=[],
        )
        # Blocked by kernel -> info N/A (not a false warning)
        items = {i.key: i for i in build_overview_items(rep, sys_info=sys_off)}
        self.assertEqual(items["gnome_vrr"].level, "info")
        self.assertIn("N/A", items["gnome_vrr"].summary)
        self.assertIn("gsettings set org.gnome.mutter", items["gnome_vrr"].what_it_means)
        self.assertIn("GNOME VRR experimental feature:** `disabled`", build_sanitized_report(sys_off, [rep]))
        # Unknown kernel status says unknown (not blocked)
        rep.vrr_capable = None
        items_unk = {i.key: i for i in build_overview_items(rep, sys_info=sys_off)}
        self.assertEqual(items_unk["gnome_vrr"].level, "info")
        self.assertIn("status unknown", items_unk["gnome_vrr"].summary)
        # Kernel allows VRR -> warns that GNOME hides toggle
        rep.vrr_capable = 1
        items_ok = {i.key: i for i in build_overview_items(rep, sys_info=sys_off)}
        self.assertEqual(items_ok["gnome_vrr"].level, "warn")

    def test_parse_freesync_dmesg_sanitizes_and_carries_forward(self) -> None:
        raw = (
            "[ 10.1] host-secret amdgpu 0000:01:00.0: [drm:amdgpu_dm_update_freesync_caps [amdgpu]] "
            "VRR: enter signal=32 hdmi_vrr=0 mrange[0-0] hdmi.vrr_cap[sup=0 min=0 max=0]\n"
            "[ 10.2] host-secret amdgpu 0000:01:00.0: [drm:amdgpu_dm_update_freesync_caps [amdgpu]] "
            "VRR: caps result: vrr_capable=0 min_vfreq=0 max_vfreq=0\n"
            "[ 10.3] unrelated SECRET_HOSTNAME /home/alice/file\n"
        )
        parsed = parse_freesync_dmesg(raw)
        self.assertTrue(parsed["saw_caps_line"])
        self.assertEqual(parsed["signal"], 32)
        self.assertEqual(parsed["hdmi_vrr"], 0)
        self.assertEqual(parsed["mrange_min"], 0)
        self.assertEqual(parsed["mrange_max"], 0)
        self.assertEqual(parsed["vrr_capable"], 0)
        self.assertNotIn("host-secret", str(parsed))
        self.assertNotIn("0000:01:00.0", str(parsed))
        self.assertNotIn("SECRET_HOSTNAME", str(parsed))

        # Also accepts freesync_capable= format used on some kernel builds
        parsed_fs = parse_freesync_dmesg(
            "[ 1.0] [drm:amdgpu_dm_update_freesync_caps] VRR: caps result: freesync_capable=1 min_vfreq=48 max_vfreq=165\n"
        )
        self.assertEqual(parsed_fs["vrr_capable"], 1)
        self.assertEqual(parsed_fs["min_vfreq"], 48)
        self.assertEqual(parsed_fs["max_vfreq"], 165)

        edid = analyze_edid(_make_synthetic_edid(range_flags=0x01))
        sys_info = SystemInfo("Bazzite", "7.3", True, True, False, "wayland", "GNOME", [], False, [])
        rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3840x2160"], vrr_capable=0, max_bpc=10,
            colorspace="Default", subconnector="HDMI", hdr_metadata_active=False,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=edid, edid_path="", dp_aux_path=None, findings=[],
        )
        apply_kernel_vrr_log(rep, {**parsed, "bogus": "LEAK", "min_vfreq": True, "max_vfreq": 999999})
        self.assertNotIn("bogus", rep.kernel_vrr_log)
        self.assertNotIn("min_vfreq", rep.kernel_vrr_log)
        self.assertNotIn("max_vfreq", rep.kernel_vrr_log)
        md = build_sanitized_report(sys_info, [rep])
        self.assertIn("Kernel VRR log:", md)
        self.assertIn("signal=32", md)
        self.assertNotIn("LEAK", md)

        # Carry-forward preserves kernel_vrr_log even if probe_executed is False
        new_rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3840x2160"], vrr_capable=0, max_bpc=10,
            colorspace="Default", subconnector="HDMI", hdr_metadata_active=False,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=edid, edid_path="", dp_aux_path=None, findings=[],
        )
        self.assertTrue(carry_forward_probe(rep, new_rep))
        self.assertEqual(new_rep.kernel_vrr_log["signal"], 32)
        self.assertFalse(new_rep.probe_cached)
        self.assertTrue(new_rep.log_cached)
        # Running Deep Probe clears probe_cached but leaves log_cached True
        apply_privileged_probe(new_rep, {"dpcd_max_downspread": 0xC0})
        self.assertFalse(new_rep.probe_cached)
        self.assertTrue(new_rep.log_cached)
        # Running fresh VRR Log clears log_cached
        apply_kernel_vrr_log(new_rep, {"saw_caps_line": True, "vrr_capable": 1})
        self.assertFalse(new_rep.log_cached)

        # Negative carry-forward test: different EDID drops kernel_vrr_log too
        other_edid = analyze_edid(_make_synthetic_edid(range_flags=0x00))
        diff_rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["3840x2160"], vrr_capable=0, max_bpc=10,
            colorspace="Default", subconnector="HDMI", hdr_metadata_active=False,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy=None, edid=other_edid, edid_path="", dp_aux_path=None, findings=[],
        )
        self.assertFalse(carry_forward_probe(rep, diff_rep))
        self.assertIsNone(diff_rep.kernel_vrr_log)

    def test_dp_hdmi_link_caps_and_pipeline_nodes(self) -> None:
        # DP formatting
        self.assertEqual(format_dpcd_rev(0x12), "DP 1.2")
        self.assertEqual(format_dpcd_rev(0x14), "DP 1.4")
        self.assertEqual(format_dpcd_rev(None), "unknown")
        self.assertEqual(format_dp_link(4, 0x1E), "4 lanes × HBR3 (8.1 Gbps/lane)")
        self.assertIsNone(format_dp_link(None, 0x1E))

        # HDMI 2.1 FRL vs HDMI 2.0 TMDS vs HDMI 1.4
        def _cta_hf_frl(tmds_mhz: int, frl_code: int) -> bytes:
            blk = bytearray(128)
            blk[0] = 2; blk[1] = 3; blk[2] = 4 + 8
            blk[4] = (3 << 5) | 7
            blk[5:8] = b"\xd8\x5d\xc4"
            blk[8] = 1
            blk[9] = tmds_mhz // 5
            blk[11] = (frl_code & 0x0F) << 4
            blk[0x7F] = (256 - (sum(blk[:0x7F]) % 256)) % 256
            return bytes(blk)

        def _cta_hdmi14(tmds_mhz: int) -> bytes:
            blk = bytearray(128)
            blk[0] = 2; blk[1] = 3; blk[2] = 4 + 8
            blk[4] = (3 << 5) | 7
            blk[5:8] = b"\x03\x0c\x00"
            blk[11] = tmds_mhz // 5
            blk[0x7F] = (256 - (sum(blk[:0x7F]) % 256)) % 256
            return bytes(blk)

        self.assertEqual(_parse_hdmi_caps(_cta_hf_frl(600, 6))[2], "HDMI 2.1 FRL (48 Gbps, 4×12G)")
        self.assertEqual(_parse_hdmi_caps(_cta_hf_frl(600, 0))[2], "HDMI 2.0 (600 MHz TMDS)")
        self.assertEqual(_parse_hdmi_caps(_cta_hdmi14(340))[2], "HDMI 1.4 (340 MHz TMDS)")
        # DP 2.0/2.1 UHBR dc_link_rate values & strict type/bool/range guards
        self.assertEqual(format_dp_link(4, 0x3E8), "4 lanes × UHBR10 (10 Gbps/lane)")
        self.assertEqual(format_dp_link(4, 0x546), "4 lanes × UHBR13.5 (13.5 Gbps/lane)")
        self.assertEqual(format_dp_link(4, 0x7D0), "4 lanes × UHBR20 (20 Gbps/lane)")
        self.assertEqual(format_dp_link(1, 0x1E), "1 lane × HBR3 (8.1 Gbps/lane)")
        self.assertIsNone(format_dp_link(True, 0x1E))
        self.assertIsNone(format_dp_link(3, 0x1E))
        self.assertIsNone(format_dp_link(4, 0))
        self.assertEqual(format_dpcd_rev(True), "unknown")
        self.assertEqual(format_dpcd_rev(-1), "unknown")
        # Multi-CTA merge keeps label aligned with winning max FRL / TMDS
        base_m = bytearray(_make_synthetic_edid(revision=4, continuous_freq=True, range_flags=0x01)[:128])
        base_m[0x7E] = 2
        base_m[0x7F] = (256 - (sum(base_m[:0x7F]) % 256)) % 256
        multi_frl = analyze_edid(bytes(base_m) + _cta_hf_frl(600, 6) + _cta_hf_frl(600, 4))
        self.assertEqual(multi_frl.hdmi_max_frl_rate, 6)
        self.assertEqual(multi_frl.hdmi_spec_label, "HDMI 2.1 FRL (48 Gbps, 4×12G)")
        multi_tmds = analyze_edid(bytes(base_m) + _cta_hf_frl(600, 0) + _cta_hf_frl(450, 0))
        self.assertEqual(multi_tmds.hdmi_max_tmds_mhz, 600)
        self.assertEqual(multi_tmds.hdmi_spec_label, "HDMI 2.0 (600 MHz TMDS)")

        # Pipeline nodes: patchable EDID -> amber Monitor, OS -> N/A when vrr_capable != 1
        edid_patch = analyze_edid(_make_synthetic_edid(revision=4, continuous_freq=True, range_flags=0x00))
        rep = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["2560x1440"], vrr_capable=0, max_bpc=10,
            colorspace="BT2020_RGB", subconnector="Native", hdr_metadata_active=True,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy="Never", edid=edid_patch, edid_path="", dp_aux_path=None, findings=[],
        )
        nm = {n.key: n for n in build_pipeline_nodes(rep)}
        self.assertEqual((nm["monitor"].status, nm["monitor"].value), ("warn", "Fix Avail"))
        self.assertEqual((nm["cable"].status, nm["cable"].source), ("na", "probe"))
        self.assertEqual((nm["kernel"].status, nm["kernel"].value), ("error", "Blocked"))
        self.assertEqual((nm["os"].status, nm["os"].value), ("na", "N/A"))
        # Overview KDE row must NOT warn "Never" while vrr_capable != 1
        om = {i.key: i for i in build_overview_items(rep)}
        self.assertEqual(om["kde_policy"].level, "info")

        # Unfixable EDID 1.3 + PCON -> red Monitor, amber PCON Cable when DPCD OK, red OSD Off when DPCD=0x80
        edid_13 = analyze_edid(_make_synthetic_edid(revision=3, continuous_freq=False, range_flags=0x00))
        rep.edid = edid_13
        rep.subconnector = "HDMI"
        apply_privileged_probe(rep, {"dpcd_rev": 0x12, "dpcd_ext_rev": 0x14, "dpcd_max_downspread": 0x80})
        nm_pcon_off = {n.key: n for n in build_pipeline_nodes(rep)}
        self.assertEqual((nm_pcon_off["cable"].value, nm_pcon_off["cable"].status, nm_pcon_off["cable"].source), ("OSD Off", "error", "probe"))
        # Also validate vrr_range_min/max rejects bool/str, accepts clean ints
        apply_privileged_probe(rep, {"vrr_range_min": True, "vrr_range_max": 165})
        self.assertIsNone(rep.vrr_range_min)
        apply_privileged_probe(rep, {"vrr_range_min": "48", "vrr_range_max": 165})
        self.assertIsNone(rep.vrr_range_min)
        apply_privileged_probe(rep, {"dpcd_rev": 0x12, "dpcd_ext_rev": 0x14, "dpcd_max_downspread": 0xC1, "dp_link_lanes": 4, "dp_link_rate_code": 0x1E})
        nm2 = {n.key: n for n in build_pipeline_nodes(rep)}
        self.assertEqual((nm2["monitor"].status, nm2["cable"].value, nm2["cable"].status), ("error", "PCON", "warn"))
        sys_info = SystemInfo("Bazzite", "7.3.9", True, True, True, "wayland", "KDE", [], False, [])
        md = build_sanitized_report(sys_info, [rep])
        self.assertIn("DPCD rev (`0x00000`):** `0x12` (DP 1.2)", md)
        self.assertIn("DPCD ext rev (`0x02200`):** `0x14` (DP 1.4)", md)
        self.assertIn("Live GPU link (`link_settings`):** `4 lanes × HBR3 (8.1 Gbps/lane)`", md)
        self.assertIn("Downstream HDMI link (past PCON):** `unknown / not exposed`", md)

        # Carry-forward copies dpcd_ext_rev, dp_link_lanes, dp_link_rate_code on match only
        cf_same = ConnectorReport(
            card="card1", connector="card1-DP-1", short_name="DP-1", connector_id=1, driver="amdgpu",
            enabled="enabled", modes_sample=["2560x1440"], vrr_capable=0, max_bpc=10,
            colorspace="BT2020_RGB", subconnector="HDMI", hdr_metadata_active=True,
            probe_executed=False, vrr_range_min=None, vrr_range_max=None, dpcd_rev=None,
            dpcd_max_downspread=None, dpcd_ignore_msa=None, dpcd_ext_ignore_msa=None,
            kde_vrr_policy="Automatic", edid=edid_13, edid_path="", dp_aux_path=None, findings=[],
        )
        self.assertTrue(carry_forward_probe(rep, cf_same))
        self.assertEqual((cf_same.dpcd_ext_rev, cf_same.dp_link_lanes, cf_same.dp_link_rate_code), (0x14, 4, 0x1E))

        # vrr_capable=1 with stale vrr_range 0-0 -> Kernel Blocked & OS N/A
        rep.vrr_capable = 1
        rep.vrr_range_min, rep.vrr_range_max = 0, 0
        nm_stale = {n.key: n for n in build_pipeline_nodes(rep)}
        self.assertEqual((nm_stale["kernel"].status, nm_stale["os"].value), ("error", "N/A"))
        rep.vrr_range_min, rep.vrr_range_max = 48, 180

        # Working setup with Deep Probe + KDE Auto -> all green!
        rep.edid = analyze_edid(_make_synthetic_edid(revision=4, continuous_freq=True, range_flags=0x01))
        rep.subconnector = "Native"
        rep.vrr_capable = 1
        rep.kde_vrr_policy = "Automatic"
        apply_kernel_vrr_log(rep, {"saw_caps_line": True, "vrr_capable": 1})
        nm3 = {n.key: n for n in build_pipeline_nodes(rep)}
        self.assertTrue(all(n.status == "ok" for n in nm3.values()))
        self.assertEqual(nm3["kernel"].source, "log")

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
            driver="amdgpu",
            enabled="enabled",
            modes_sample=[],
            vrr_capable=0,
            max_bpc=10,
            colorspace=None,
            subconnector="Native",
            hdr_metadata_active=False,
            probe_executed=False,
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
        no_regen = SystemInfo("Bazzite", "7.0", True, True, False, "wayland", "KDE", [], False, [])
        self.assertFalse(build_bazzite_install_plan(no_regen, rep, Path("/tmp/x.bin"))["supported"])
        ok_sys = SystemInfo("Bazzite", "7.0", True, True, True, "wayland", "KDE", [], False, [])
        self.assertTrue(build_bazzite_install_plan(ok_sys, rep, Path("/tmp/x.bin"))["supported"])


if __name__ == "__main__":
    unittest.main()
