"""Core read-only diagnostics, strict EDID patcher, and PII-scrubbed reporter."""

from __future__ import annotations

import ctypes
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

from . import __version__

# DRM ioctl constants (Linux x86_64/arm64 standard layout)
DRM_IOCTL_MODE_GETCONNECTOR = 0xC05064A7
DRM_IOCTL_MODE_GETPROPERTY = 0xC04064AA

EDID_RANGE_TAG = 0xFD
EDID_NAME_TAG = 0xFC
EDID_FLAG_DEFAULT_GTF = 0x00
EDID_FLAG_RANGE_LIMITS_ONLY = 0x01
EDID_FLAG_SECONDARY_GTF = 0x02
EDID_FLAG_CVT = 0x04

EDID_RANGE_FLAG_NAMES = {
    EDID_FLAG_DEFAULT_GTF: "Default GTF (0x00)",
    EDID_FLAG_RANGE_LIMITS_ONLY: "Range Limits Only (0x01)",
    EDID_FLAG_SECONDARY_GTF: "Secondary GTF (0x02)",
    EDID_FLAG_CVT: "CVT (0x04)",
}


class _DrmModeGetConnector(ctypes.Structure):
    _fields_ = [
        ("encoders_ptr", ctypes.c_uint64),
        ("modes_ptr", ctypes.c_uint64),
        ("props_ptr", ctypes.c_uint64),
        ("prop_values_ptr", ctypes.c_uint64),
        ("count_modes", ctypes.c_uint32),
        ("count_props", ctypes.c_uint32),
        ("count_encoders", ctypes.c_uint32),
        ("encoder_id", ctypes.c_uint32),
        ("connector_id", ctypes.c_uint32),
        ("connector_type", ctypes.c_uint32),
        ("connector_type_id", ctypes.c_uint32),
        ("connection", ctypes.c_uint32),
        ("mm_width", ctypes.c_uint32),
        ("mm_height", ctypes.c_uint32),
        ("subpixel", ctypes.c_uint32),
        ("pad", ctypes.c_uint32),
    ]


class _DrmModePropertyEnum(ctypes.Structure):
    _fields_ = [
        ("value", ctypes.c_uint64),
        ("name", ctypes.c_char * 32),
    ]


class _DrmModeGetProperty(ctypes.Structure):
    _fields_ = [
        ("values_ptr", ctypes.c_uint64),
        ("enum_blob_ptr", ctypes.c_uint64),
        ("prop_id", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("name", ctypes.c_char * 32),
        ("count_values", ctypes.c_uint32),
        ("count_enum_blobs", ctypes.c_uint32),
    ]


@dataclasses.dataclass
class RangeDescriptor:
    offset: int
    flags_offset: int
    flags: int
    pad2: int
    min_vfreq: int
    max_vfreq: int
    min_hfreq_khz: int
    max_hfreq_khz: int
    max_pclk_mhz: int


@dataclasses.dataclass
class EdidAnalysis:
    size: int
    blocks: int
    checksums_ok: bool
    revision: int
    manufacturer: str
    product_code: int
    model_name: str
    continuous_freq: bool
    range_desc: Optional[RangeDescriptor]
    has_amd_vsdb: bool
    amd_vsdb_min_hz: Optional[int]
    amd_vsdb_max_hz: Optional[int]
    amd_vsdb_caps: Optional[int]
    has_displayid_vrr_block: bool
    extension_blocks: list[str]
    max_mode_hfreq_khz: Optional[float]
    patchable_range_flag: bool
    patch_reason: str
    sha256: str


@dataclasses.dataclass
class ConnectorReport:
    card: str
    connector: str
    short_name: str
    connector_id: Optional[int]
    driver: Optional[str]
    enabled: str
    modes_sample: list[str]
    vrr_capable: Optional[int]
    max_bpc: Optional[int]
    colorspace: Optional[str]
    subconnector: Optional[str]
    hdr_metadata_active: bool
    probe_executed: bool
    vrr_range_min: Optional[int]
    vrr_range_max: Optional[int]
    dpcd_rev: Optional[int]
    dpcd_max_downspread: Optional[int]
    dpcd_ignore_msa: Optional[bool]
    dpcd_ext_ignore_msa: Optional[bool]
    kde_vrr_policy: Optional[str]
    edid: Optional[EdidAnalysis]
    edid_path: str
    dp_aux_path: Optional[str]
    findings: list[tuple[str, str]]  # (level: ok|warn|error|info, message)
    probe_cached: bool = False


@dataclasses.dataclass
class SystemInfo:
    os_pretty: str
    kernel_release: str
    is_ostree: bool
    has_rpm_ostree: bool
    initramfs_regenerate: bool
    session_type: str
    desktop: str
    gpu_summary: list[str]
    edid_firmware_override_active: bool
    cmdline_issues: list[str]


@dataclasses.dataclass
class OverviewItem:
    key: str
    section: str  # "basic" | "probe"
    level: str  # "ok" | "warn" | "error" | "info" | "pending"
    label: str
    summary: str
    what_it_is: str
    what_it_means: str


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _md_safe(value: str) -> str:
    """Strip control chars and backticks before placing strings into markdown."""
    cleaned = "".join(ch for ch in value if 32 <= ord(ch) < 127 and ch != "`")
    return cleaned.strip()


def _decode_manufacturer(raw: bytes) -> str:
    word = (raw[0] << 8) | raw[1]
    chars = [
        chr(((word >> 10) & 0x1F) + 64),
        chr(((word >> 5) & 0x1F) + 64),
        chr((word & 0x1F) + 64),
    ]
    if all("A" <= c <= "Z" for c in chars):
        return "".join(chars)
    return "UNK"


def _parse_descriptor_text(desc: bytes) -> str:
    txt = desc[5:18].split(b"\n", 1)[0]
    cleaned = "".join(chr(b) for b in txt if 32 <= b < 127 and chr(b) != "`").strip()
    return cleaned


def _parse_amd_vsdb(block: bytes) -> tuple[bool, Optional[int], Optional[int], Optional[int]]:
    if len(block) < 128 or block[0] != 0x02:
        return False, None, None, None
    dtd_start = block[2]
    if dtd_start < 4 or dtd_start > 127:
        return False, None, None, None
    i = 4
    while i < dtd_start:
        header = block[i]
        tag = (header >> 5) & 0x07
        length = header & 0x1F
        if i + 1 + length > dtd_start:
            break
        payload = block[i + 1 : i + 1 + length]
        if tag == 3 and len(payload) >= 7:
            # AMD FreeSync OUI 00-00-1A stored little-endian: 1a 00 00
            if payload[0] == 0x1A and payload[1] == 0x00 and payload[2] == 0x00:
                caps = payload[4]
                min_hz = payload[5]
                max_hz = payload[6]
                return True, min_hz, max_hz, caps
        i += 1 + length
    return False, None, None, None


def _has_displayid_vrr(edid: bytes) -> bool:
    ext_count = edid[0x7E]
    for blk in range(1, min(ext_count + 1, len(edid) // 128)):
        b = edid[blk * 128 : (blk + 1) * 128]
        if b[0] != 0x70:
            continue
        payload_len = b[2]
        idx = 5
        # Byte 126 is DisplayID checksum; byte 127 is EDID extension checksum.
        end = min(5 + payload_len, 126)
        while idx + 3 <= end:
            tag = b[idx]
            dlen = b[idx + 2]
            if idx + 3 + dlen > end:
                break
            if tag == 0x25:
                return True
            if dlen == 0 and tag == 0x00:
                break
            idx += 3 + dlen
    return False


def _max_displayid_hfreq_khz(edid: bytes) -> Optional[float]:
    max_khz: Optional[float] = None
    ext_count = edid[0x7E]
    for blk in range(1, min(ext_count + 1, len(edid) // 128)):
        b = edid[blk * 128 : (blk + 1) * 128]
        if b[0] != 0x70:
            continue
        idx = 5
        end = min(5 + b[2], 126)
        while idx + 3 <= end:
            tag, _, dlen = b[idx], b[idx + 1], b[idx + 2]
            block_end = idx + 3 + dlen
            if block_end > end:
                break
            if tag == 0x03 and dlen >= 20:
                for off in range(idx + 3, block_end - 19, 20):
                    d = b[off : off + 20]
                    if len(d) < 20:
                        break
                    pclk_10khz = (d[0] | (d[1] << 8) | (d[2] << 16)) + 1
                    hactive = (d[4] | (d[5] << 8)) + 1
                    hblank = (d[6] | (d[7] << 8)) + 1
                    htotal = hactive + hblank
                    if htotal > 0:
                        hfreq_khz = (pclk_10khz * 10.0) / htotal
                        if max_khz is None or hfreq_khz > max_khz:
                            max_khz = round(hfreq_khz, 2)
            if dlen == 0 and tag == 0x00:
                break
            idx = block_end
    return max_khz


def analyze_edid(data: bytes) -> EdidAnalysis:
    """Analyze raw EDID bytes without retaining serial numbers or raw dumps."""
    if len(data) < 128 or len(data) > 1024 or len(data) % 128 != 0:
        raise ValueError(f"Invalid EDID length: {len(data)} (expected 128..1024, multiple of 128)")
    if data[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
        raise ValueError("Invalid EDID header")

    blocks = len(data) // 128
    checksums_ok = all(sum(data[i * 128 : (i + 1) * 128]) % 256 == 0 for i in range(blocks))
    major_version = data[18]
    revision = data[19]
    manufacturer = _decode_manufacturer(data[8:10])
    product_code = data[10] | (data[11] << 8)
    continuous_freq = bool(data[24] & 0x01)
    model_name = "Unknown"
    range_desc: Optional[RangeDescriptor] = None

    for off in (0x36, 0x48, 0x5A, 0x6C):
        d = data[off : off + 18]
        if d[0] == 0 and d[1] == 0 and d[2] == 0:
            tag = d[3]
            if tag == EDID_NAME_TAG:
                name = _parse_descriptor_text(d)
                if name:
                    model_name = name
            elif tag == EDID_RANGE_TAG and range_desc is None:
                # Match Linux drm_edid.c: use the first 0xFD descriptor.
                pad2 = d[4]
                min_v = d[5] + (255 if major_version == 1 and revision >= 4 and (pad2 & 0x02) else 0)
                max_v = d[6] + (255 if major_version == 1 and revision >= 4 and (pad2 & 0x01) else 0)
                min_h = d[7] + (255 if major_version == 1 and revision >= 4 and (pad2 & 0x08) else 0)
                max_h = d[8] + (255 if major_version == 1 and revision >= 4 and (pad2 & 0x04) else 0)
                range_desc = RangeDescriptor(
                    offset=off,
                    flags_offset=off + 10,
                    flags=d[10],
                    pad2=pad2,
                    min_vfreq=min_v,
                    max_vfreq=max_v,
                    min_hfreq_khz=min_h,
                    max_hfreq_khz=max_h,
                    max_pclk_mhz=d[9] * 10,
                )

    has_vsdb, vsdb_min, vsdb_max, vsdb_caps = False, None, None, None
    extension_blocks: list[str] = []
    ext_count = data[0x7E]
    for blk in range(1, min(ext_count + 1, blocks)):
        ext = data[blk * 128 : (blk + 1) * 128]
        tag = ext[0]
        if tag == 0x02:
            extension_blocks.append(f"CTA-861 rev{ext[1]}")
            found, mn, mx, caps = _parse_amd_vsdb(ext)
            if found and not has_vsdb:
                has_vsdb, vsdb_min, vsdb_max, vsdb_caps = found, mn, mx, caps
        elif tag == 0x70:
            ver_maj = (ext[1] >> 4) & 0x0F
            ver_min = ext[1] & 0x0F
            extension_blocks.append(f"DisplayID v{ver_maj}.{ver_min}")
        else:
            extension_blocks.append(f"0x{tag:02x}")

    has_did_vrr = _has_displayid_vrr(data)
    max_mode_hfreq = _max_displayid_hfreq_khz(data)

    patchable = False
    reason = "EDID does not match the safe 2-byte range->flags patch pattern."
    if not checksums_ok:
        reason = "Refusing to patch: existing EDID checksums are invalid."
    elif major_version != 1 or revision < 4:
        reason = f"EDID version {major_version}.{revision} (< 1.4); DRM requires EDID 1.4+ for monitor_range."
    elif not continuous_freq:
        reason = "EDID does not set the continuous-frequencies bit (byte 24 bit 0)."
    elif range_desc is None:
        reason = "No Display Range Limits (0xFD) descriptor found in base EDID."
    elif range_desc.flags == EDID_FLAG_RANGE_LIMITS_ONLY:
        reason = "range->flags is already 0x01 (Range Limits Only); no EDID patch needed."
    elif range_desc.flags != EDID_FLAG_DEFAULT_GTF:
        fname = EDID_RANGE_FLAG_NAMES.get(range_desc.flags, f"0x{range_desc.flags:02x}")
        reason = f"range->flags is {fname}; only 0x00 (Default GTF) is safely auto-patched."
    elif range_desc.max_vfreq - range_desc.min_vfreq <= 10:
        reason = f"Refresh range ({range_desc.min_vfreq}-{range_desc.max_vfreq} Hz) is too narrow."
    else:
        patchable = True
        reason = (
            f"Safe 2-byte patch available: offset 0x{range_desc.flags_offset:02x} "
            f"0x00 -> 0x01 (Range Limits Only), plus base EDID checksum update at 0x7f."
        )

    return EdidAnalysis(
        size=len(data),
        blocks=blocks,
        checksums_ok=checksums_ok,
        revision=revision,
        manufacturer=manufacturer,
        product_code=product_code,
        model_name=model_name,
        continuous_freq=continuous_freq,
        range_desc=range_desc,
        has_amd_vsdb=has_vsdb,
        amd_vsdb_min_hz=vsdb_min,
        amd_vsdb_max_hz=vsdb_max,
        amd_vsdb_caps=vsdb_caps,
        has_displayid_vrr_block=has_did_vrr,
        extension_blocks=extension_blocks,
        max_mode_hfreq_khz=max_mode_hfreq,
        patchable_range_flag=patchable,
        patch_reason=reason,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def patch_edid_range_flag(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Safely patch range->flags 0x00 -> 0x01 and recompute base EDID checksum.

    Raises ValueError unless all strict safety preconditions pass.
    """
    info = analyze_edid(data)
    if not info.patchable_range_flag or info.range_desc is None:
        raise ValueError(info.patch_reason)

    patched = bytearray(data)
    off = info.range_desc.flags_offset
    old_flag = patched[off]
    old_csum = patched[0x7F]

    patched[off] = EDID_FLAG_RANGE_LIMITS_ONLY
    patched[0x7F] = (256 - (sum(patched[:0x7F]) % 256)) % 256

    blocks = len(patched) // 128
    for i in range(blocks):
        if sum(patched[i * 128 : (i + 1) * 128]) % 256 != 0:
            raise ValueError(f"Checksum verification failed for block {i}")

    diff_offsets = [i for i in range(len(data)) if data[i] != patched[i]]
    if diff_offsets != [off, 0x7F]:
        raise ValueError(f"Unexpected modified offsets: {diff_offsets}")

    meta = {
        "flags_offset": f"0x{off:02x}",
        "old_flag": f"0x{old_flag:02x}",
        "new_flag": f"0x{patched[off]:02x}",
        "old_checksum": f"0x{old_csum:02x}",
        "new_checksum": f"0x{patched[0x7F]:02x}",
        "orig_sha256": hashlib.sha256(data).hexdigest(),
        "patched_sha256": hashlib.sha256(bytes(patched)).hexdigest(),
        "bytes_changed": 2,
    }
    return bytes(patched), meta


def _query_drm_connector_props(card: str, connector_id: int) -> dict[str, Any]:
    dev_path = f"/dev/dri/{card}"
    out: dict[str, Any] = {}
    if not os.path.exists(dev_path):
        return out
    try:
        fd = os.open(dev_path, os.O_RDONLY)
    except OSError:
        return out
    try:
        c = _DrmModeGetConnector()
        c.connector_id = connector_id
        fcntl.ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, c)
        if c.count_props == 0:
            return out
        props = (ctypes.c_uint32 * c.count_props)()
        vals = (ctypes.c_uint64 * c.count_props)()
        c.props_ptr = ctypes.addressof(props)
        c.prop_values_ptr = ctypes.addressof(vals)
        c.count_modes = 0
        c.count_encoders = 0
        fcntl.ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, c)
        for pid, val in zip(props, vals):
            p = _DrmModeGetProperty()
            p.prop_id = pid
            fcntl.ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, p)
            name = p.name.decode(errors="replace")
            if p.count_enum_blobs:
                enums = (_DrmModePropertyEnum * p.count_enum_blobs)()
                p.enum_blob_ptr = ctypes.addressof(enums)
                p.count_values = 0
                fcntl.ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, p)
                enum_map = {e.value: e.name.decode(errors="replace") for e in enums}
                out[name] = enum_map.get(val, str(val))
            else:
                out[name] = int(val)
    except OSError:
        return out
    finally:
        os.close(fd)
    return out


def _read_kde_vrr_policy(short_name: str, manufacturer: str, product_code: int) -> Optional[str]:
    cfg_path = Path.home() / ".config" / "kwinoutputconfig.json"
    if not cfg_path.is_file():
        return None
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(cfg, list):
        return None
    for section in cfg:
        if not isinstance(section, dict) or section.get("name") != "outputs":
            continue
        data = section.get("data")
        if not isinstance(data, list):
            continue
        for entry in data:
            if not isinstance(entry, dict) or entry.get("connectorName") != short_name:
                continue
            ident = str(entry.get("edidIdentifier", ""))
            # Match manufacturer + product code only; never expose serial/week/UUID
            if ident.startswith(f"{manufacturer} {product_code} "):
                val = entry.get("vrrPolicy")
                return str(val) if isinstance(val, str) and val else None
    return None


def _detect_gpu_summary() -> list[str]:
    if not shutil.which("lspci"):
        return []
    try:
        out = subprocess.check_output(["lspci", "-nn"], text=True, stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return []
    gpus: list[str] = []
    for line in out.splitlines():
        if any(k in line for k in ("VGA compatible controller", "Display controller", "3D controller")):
            parts = line.split(": ", 1)
            gpus.append(_md_safe(parts[1] if len(parts) == 2 else line))
    return gpus


def _check_cmdline_issues(cmdline: str) -> list[str]:
    issues: list[str] = []
    if any(tok.startswith("video=video=") for tok in cmdline.split()):
        issues.append("Duplicated 'video=video=' prefix detected in kernel cmdline (value omitted).")
    return issues


def scan_system() -> SystemInfo:
    """Gather minimal, non-identifying system metadata."""
    os_pretty = "Linux"
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in _read_text(os_release).splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = _md_safe(line.split("=", 1)[1].strip("\"'"))
                break
    kernel_release = _md_safe(os.uname().release)
    is_ostree = Path("/run/ostree-booted").exists()
    has_rpm_ostree = bool(shutil.which("rpm-ostree"))
    initramfs_regen = False
    if is_ostree and has_rpm_ostree:
        try:
            st = subprocess.check_output(
                ["rpm-ostree", "status"], text=True, stderr=subprocess.DEVNULL, timeout=15
            )
            initramfs_regen = "Initramfs: regenerate" in st
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass

    cmdline = _read_text(Path("/proc/cmdline"))
    edid_fw_active = any(tok.startswith("drm.edid_firmware=") for tok in cmdline.split())
    return SystemInfo(
        os_pretty=os_pretty,
        kernel_release=kernel_release,
        is_ostree=is_ostree,
        has_rpm_ostree=has_rpm_ostree,
        initramfs_regenerate=initramfs_regen,
        session_type=_md_safe(os.environ.get("XDG_SESSION_TYPE", "unknown")),
        desktop=_md_safe(os.environ.get("XDG_CURRENT_DESKTOP", "unknown")),
        gpu_summary=_detect_gpu_summary(),
        edid_firmware_override_active=edid_fw_active,
        cmdline_issues=_check_cmdline_issues(cmdline),
    )


def _detect_connector_driver(conn_dir: Path) -> Optional[str]:
    # Standard Linux DRM sysfs: cardN-DP-1/device -> cardN -> device (PCI/platform) -> driver
    for drv_link in (
        conn_dir / "device" / "device" / "driver",
        conn_dir / "device" / "driver",
    ):
        try:
            if drv_link.exists():
                name = _md_safe(drv_link.resolve().name)
                if name:
                    return name
        except OSError:
            continue
    return None


def _find_dp_aux_device(conn_dir: Path) -> Optional[str]:
    try:
        children = list(conn_dir.iterdir())
    except OSError:
        return None
    for child in children:
        if child.name.startswith("drm_dp_aux"):
            candidate = f"/dev/{child.name}"
            if os.path.exists(candidate):
                return candidate
    return None


def _build_findings(rep: ConnectorReport) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    if rep.subconnector:
        if rep.subconnector == "Native":
            findings.append(("ok", "Direct/native connection (no active adapter/PCON detected)."))
        elif rep.subconnector == "HDMI" and rep.short_name.startswith("DP-"):
            findings.append(
                ("warn", "DP-to-HDMI adapter (PCON) detected; VRR requires kernel PCON support.")
            )
    if rep.edid:
        if not rep.edid.checksums_ok:
            findings.append(("error", "EDID checksum validation failed."))
        if rep.edid.continuous_freq:
            findings.append(("ok", "EDID advertises continuous frequencies."))
        else:
            findings.append(("warn", "EDID does not advertise continuous frequencies."))

        rd = rep.edid.range_desc
        if rd:
            fname = EDID_RANGE_FLAG_NAMES.get(rd.flags, f"0x{rd.flags:02x}")
            if rd.flags == EDID_FLAG_RANGE_LIMITS_ONLY:
                findings.append(
                    ("ok", f"EDID range descriptor flags are 0x01 ({rd.min_vfreq}-{rd.max_vfreq} Hz).")
                )
            elif rd.flags == EDID_FLAG_DEFAULT_GTF:
                findings.append(
                    (
                        "error",
                        f"EDID range descriptor uses {fname} instead of 0x01 "
                        "(Range Limits Only). Linux drm_edid.c ignores "
                        f"{rd.min_vfreq}-{rd.max_vfreq} Hz for VRR.",
                    )
                )
            else:
                findings.append(("warn", f"EDID range descriptor flags are {fname} (not 0x01)."))

            if rep.edid.max_mode_hfreq_khz and rep.edid.max_mode_hfreq_khz > rd.max_hfreq_khz:
                findings.append(
                    (
                        "info",
                        f"Highest DisplayID timing uses {rep.edid.max_mode_hfreq_khz} kHz Hfreq, "
                        f"above EDID range max ({rd.max_hfreq_khz} kHz). Test highest refresh for stability.",
                    )
                )
        else:
            findings.append(("warn", "No base EDID Display Range Limits (0xFD) descriptor found."))

        if rep.edid.has_amd_vsdb:
            findings.append(
                (
                    "info",
                    f"AMD FreeSync VSDB present ({rep.edid.amd_vsdb_min_hz}-"
                    f"{rep.edid.amd_vsdb_max_hz} Hz, caps=0x{rep.edid.amd_vsdb_caps:02x}). "
                    "Note: amdgpu ignores this block on native DisplayPort.",
                )
            )
        if rep.edid.has_displayid_vrr_block:
            findings.append(("ok", "DisplayID Adaptive-Sync block (tag 0x25) present."))
    else:
        findings.append(("error", "Could not read or parse EDID from sysfs."))

    if rep.probe_cached:
        findings.append(
            (
                "info",
                "Deep Probe values below are kept from an earlier run. "
                "Re-run Deep Probe after changing monitor OSD settings or cables.",
            )
        )

    if rep.dpcd_ignore_msa is True and rep.dpcd_max_downspread is not None:
        findings.append(
            ("ok", f"DPCD 0x00007=0x{rep.dpcd_max_downspread:02x}: IGNORE_MSA_TIMING_PARAM is ON.")
        )
    elif rep.dpcd_ignore_msa is False and rep.dpcd_max_downspread is not None:
        extra = ""
        if rep.vrr_range_min is not None and rep.vrr_range_max is not None and rep.vrr_range_max > rep.vrr_range_min:
            extra = (
                f" EDID range ({rep.vrr_range_min}-{rep.vrr_range_max} Hz) is already accepted by the kernel, "
                "so an EDID patch cannot fix this."
            )
        findings.append(
            (
                "error",
                f"DPCD 0x00007=0x{rep.dpcd_max_downspread:02x}: IGNORE_MSA_TIMING_PARAM is OFF. "
                "Check monitor OSD: enable/re-toggle FreeSync/Adaptive-Sync, try DP 1.4 vs 1.2, "
                "disable PIP/PBP/MPRT/DSC conflicts, try another DP port/cable, and power-cycle the monitor."
                f"{extra}",
            )
        )
    if (
        rep.dpcd_ext_ignore_msa is not None
        and rep.dpcd_ignore_msa is not None
        and rep.dpcd_ext_ignore_msa != rep.dpcd_ignore_msa
    ):
        findings.append(
            (
                "warn",
                f"DPCD extended cap 0x02207 disagrees with 0x00007 "
                f"(0x02207 IGNORE_MSA_TIMING_PARAM={rep.dpcd_ext_ignore_msa}).",
            )
        )

    if rep.vrr_capable == 1:
        findings.append(("ok", "Kernel DRM reports vrr_capable=1."))
    elif rep.vrr_capable == 0:
        findings.append(("error", "Kernel DRM reports vrr_capable=0 (compositor will show incapable)."))

    if rep.vrr_range_min is not None and rep.vrr_range_max is not None:
        if rep.vrr_range_max > rep.vrr_range_min:
            findings.append(("ok", f"Kernel debugfs vrr_range: {rep.vrr_range_min}-{rep.vrr_range_max} Hz."))
        else:
            findings.append(("error", f"Kernel debugfs vrr_range: {rep.vrr_range_min}-{rep.vrr_range_max} Hz."))

    if rep.kde_vrr_policy == "Never":
        findings.append(
            (
                "warn",
                "KDE Plasma Adaptive Sync policy is set to 'Never'. "
                "Switch it to 'Automatic' or 'Always' in System Settings after vrr_capable=1.",
            )
        )
    elif rep.kde_vrr_policy:
        findings.append(("ok", f"KDE Plasma Adaptive Sync policy: {_md_safe(rep.kde_vrr_policy)}."))

    return findings


def build_overview_items(rep: ConnectorReport) -> list[OverviewItem]:
    """Build two-section overview items (automatic read-only vs. Deep Probe) with plain-English help."""
    items: list[OverviewItem] = []

    # --- Section 1: Automatic Read-Only Checks (no password required) ---
    is_dp = rep.short_name.startswith("DP-")
    if rep.subconnector == "Native":
        conn_level, conn_sum = "ok", f"{_md_safe(rep.short_name)} — Native connection"
        conn_means = (
            "Your display is connected directly with no active adapter (PCON) in between. "
            + (
                "Native DisplayPort is the best case for FreeSync / VRR on Linux."
                if is_dp
                else "Direct connections are generally the most reliable setup for VRR on Linux."
            )
        )
    elif rep.subconnector == "HDMI" and is_dp:
        conn_level, conn_sum = "warn", f"{_md_safe(rep.short_name)} — DP-to-HDMI adapter (PCON)"
        conn_means = (
            "An active DisplayPort-to-HDMI adapter sits between your GPU and monitor. "
            "VRR over adapters often fails unless the adapter and kernel driver both support HDMI VRR passthrough."
        )
    elif rep.subconnector:
        sub = _md_safe(rep.subconnector)
        conn_level, conn_sum = "info", f"{_md_safe(rep.short_name)} — {sub}"
        conn_means = (
            f"The kernel reports subconnector type '{sub}'. "
            "Direct DisplayPort is generally the most reliable connection for VRR on AMD GPUs."
        )
    else:
        conn_level, conn_sum = "info", f"{_md_safe(rep.short_name)} — Subconnector not reported"
        conn_means = (
            "The kernel did not expose a subconnector property for this output (common on some HDMI connectors). "
            "Direct connections without adapters work best for VRR."
        )
    items.append(
        OverviewItem(
            key="connection",
            section="basic",
            level=conn_level,
            label="Connection Type",
            summary=conn_sum,
            what_it_is="Checks whether your display is connected directly or through an active adapter/converter (PCON).",
            what_it_means=conn_means,
        )
    )

    if rep.edid:
        if not rep.edid.checksums_ok:
            items.append(
                OverviewItem(
                    key="edid_checksum",
                    section="basic",
                    level="error",
                    label="EDID Integrity",
                    summary="Invalid EDID checksum",
                    what_it_is="Checks the built-in checksum byte of each 128-byte block in your monitor's EDID.",
                    what_it_means=(
                        "At least one EDID block is corrupted or malformed. "
                        "For safety, automatic EDID patching is refused until the EDID is valid."
                    ),
                )
            )

        if rep.edid.continuous_freq:
            cf_level, cf_sum = "ok", "Supported (continuous frequencies ON)"
            cf_means = (
                "Your monitor says it can run variable refresh rates continuously within its range, "
                "which Linux requires before enabling FreeSync / VRR."
            )
        else:
            cf_level, cf_sum = "warn", "Disabled (continuous frequencies OFF)"
            cf_means = (
                "Your monitor's EDID does not advertise continuous-frequency support (byte 24 bit 0). "
                "Linux drm_edid.c will not enable VRR without it, and the 2-byte flag patch cannot fix this."
            )
        items.append(
            OverviewItem(
                key="edid_cont",
                section="basic",
                level=cf_level,
                label="EDID Continuous Frequencies",
                summary=cf_sum,
                what_it_is="Checks EDID base byte 24 bit 0, which tells Linux whether the panel supports variable refresh rates.",
                what_it_means=cf_means,
            )
        )

        rd = rep.edid.range_desc
        if rd:
            fname = EDID_RANGE_FLAG_NAMES.get(rd.flags, f"0x{rd.flags:02x}")
            if rd.flags == EDID_FLAG_RANGE_LIMITS_ONLY:
                rf_level, rf_sum = "ok", f"{fname} — {rd.min_vfreq}–{rd.max_vfreq} Hz"
                rf_means = (
                    f"Good! Linux accepts range descriptor flag 0x01 and reads {rd.min_vfreq}–{rd.max_vfreq} Hz. "
                    "No EDID patch is needed."
                )
            elif rd.flags == EDID_FLAG_DEFAULT_GTF:
                rf_level, rf_sum = "error", f"{fname} — {rd.min_vfreq}–{rd.max_vfreq} Hz (ignored by Linux)"
                rf_means = (
                    "This is the classic BC-250 / Linux VRR bug: your monitor lists "
                    f"{rd.min_vfreq}–{rd.max_vfreq} Hz, but labels it 'Default GTF (0x00)' instead of "
                    "'Range Limits Only (0x01)'. Linux ignores it for VRR. If eligible below, Step 1 can test the 2-byte fix safely."
                )
            else:
                rf_level, rf_sum = "warn", f"{fname} — {rd.min_vfreq}–{rd.max_vfreq} Hz"
                rf_means = (
                    f"Linux expects flag 0x01 (Range Limits Only), but your EDID reports {fname}. "
                    "Automatic patching only modifies 0x00 (Default GTF) for safety."
                )
        else:
            rf_level, rf_sum = "warn", "Missing Display Range Limits (0xFD)"
            rf_means = (
                "No base EDID 0xFD range descriptor was found, so Linux cannot determine your monitor's VRR Hz range from the base EDID. "
                "Automatic patching is not available for this case."
            )
        items.append(
            OverviewItem(
                key="edid_flags",
                section="basic",
                level=rf_level,
                label="EDID Range & Flags (0xFD)",
                summary=rf_sum,
                what_it_is="Checks the monitor's advertised min/max refresh rate (Hz) and the format flag Linux drm_edid.c requires to accept it.",
                what_it_means=rf_means,
            )
        )

        if rep.edid.max_mode_hfreq_khz and rd and rep.edid.max_mode_hfreq_khz > rd.max_hfreq_khz:
            items.append(
                OverviewItem(
                    key="hfreq_note",
                    section="basic",
                    level="info",
                    label="DisplayID Horizontal Clock Note",
                    summary=f"{rep.edid.max_mode_hfreq_khz} kHz > EDID max {rd.max_hfreq_khz} kHz",
                    what_it_is="Compares the highest DisplayID video mode against the max horizontal frequency listed in the base EDID.",
                    what_it_means=(
                        "Your monitor's fastest mode exceeds its own listed base EDID horizontal limit. "
                        "This is usually fine, just test your highest refresh rate for stability/blanking."
                    ),
                )
            )

        ext_parts: list[str] = []
        if rep.edid.has_amd_vsdb:
            caps_str = f", caps=0x{rep.edid.amd_vsdb_caps:02x}" if rep.edid.amd_vsdb_caps is not None else ""
            ext_parts.append(
                f"AMD VSDB ({rep.edid.amd_vsdb_min_hz}–{rep.edid.amd_vsdb_max_hz} Hz{caps_str})"
            )
        if rep.edid.has_displayid_vrr_block:
            ext_parts.append("DisplayID VRR (0x25)")
        if ext_parts:
            ev_sum = " | ".join(ext_parts)
            ev_means = (
                "AMD FreeSync VSDB is used over HDMI, but amdgpu ignores it on native DisplayPort "
                "(relying on EDID 0xFD + DPCD 0x00007 instead)."
                if rep.edid.has_amd_vsdb and not rep.edid.has_displayid_vrr_block
                else "Your EDID includes extra VRR metadata blocks. On native DisplayPort, amdgpu mainly checks EDID 0xFD and DPCD 0x00007."
            )
            ev_level = "ok" if rep.edid.has_displayid_vrr_block else "info"
        else:
            ev_level = "info"
            ev_sum = "None advertised"
            ev_means = "No extra AMD VSDB or DisplayID VRR (0x25) extension block was found. That's normal for many native DisplayPort monitors."
        items.append(
            OverviewItem(
                key="edid_ext_vrr",
                section="basic",
                level=ev_level,
                label="Extra VRR Metadata Blocks",
                summary=ev_sum,
                what_it_is="Checks EDID extension blocks for AMD FreeSync VSDB (CTA-861) and DisplayID Adaptive-Sync (tag 0x25).",
                what_it_means=ev_means,
            )
        )
    else:
        items.append(
            OverviewItem(
                key="edid_missing",
                section="basic",
                level="error",
                label="Monitor EDID",
                summary="Could not read or parse EDID",
                what_it_is="Reads the monitor's EDID descriptor bytes from Linux sysfs.",
                what_it_means=(
                    "Without a readable EDID, this app cannot inspect refresh range flags or offer automatic patching. "
                    "Try reconnecting the display and clicking Rescan."
                ),
            )
        )

    if rep.vrr_capable == 1:
        vc_level, vc_sum = "ok", "Capable (1) — VRR unlocked"
        vc_means = "The Linux kernel confirms this display supports VRR/FreeSync. Make sure Adaptive Sync is set to Automatic or Always in KDE Display Settings."
    elif rep.vrr_capable == 0:
        vc_level, vc_sum = "error", "Not capable (0) — VRR blocked"
        vc_means = (
            "The Linux kernel is blocking VRR, so your desktop will hide or disable the Adaptive Sync option. "
            "Check the EDID Range & Flags row above AND run Deep Probe below to see whether the blocker is the EDID "
            + ("or the monitor's DisplayPort DPCD flag." if is_dp else "or kernel/driver support.")
        )
    else:
        vc_level = "warn"
        vc_sum = "Unavailable" if rep.vrr_capable is None else f"Unknown ({rep.vrr_capable})"
        vc_means = "Could not read the DRM vrr_capable property from this GPU connector."
    items.append(
        OverviewItem(
            key="vrr_capable",
            section="basic",
            level=vc_level,
            label="Kernel DRM vrr_capable",
            summary=vc_sum,
            what_it_is="The final yes/no flag the GPU driver exposes to KDE/Gamescope saying whether VRR can be enabled.",
            what_it_means=vc_means,
        )
    )

    if rep.kde_vrr_policy:
        pol = _md_safe(rep.kde_vrr_policy)
        if rep.kde_vrr_policy == "Never":
            kp_level, kp_sum = "warn", "Never (turned off in KDE)"
            kp_means = (
                "Even once the kernel reports vrr_capable=1, KDE won't activate FreeSync while this is set to 'Never'. "
                "Open Display Settings → Adaptive Sync and pick Automatic or Always."
            )
        else:
            kp_level, kp_sum = "ok", pol
            kp_means = (
                f"KDE Plasma Adaptive Sync is set to '{pol}'. "
                "'Automatic' enables VRR in fullscreen games/apps; 'Always' enables it on the desktop too."
            )
        items.append(
            OverviewItem(
                key="kde_policy",
                section="basic",
                level=kp_level,
                label="KDE Adaptive Sync Policy",
                summary=kp_sum,
                what_it_is="Reads your current KDE Plasma Adaptive Sync setting (Never / Automatic / Always).",
                what_it_means=kp_means,
            )
        )

    # --- Section 2: Deep Probe Checks (require pkexec password, read-only) ---
    if not rep.probe_executed:
        items.append(
            OverviewItem(
                key="probe_vrr_range",
                section="probe",
                level="pending",
                label="Kernel debugfs vrr_range",
                summary="Needs Deep Probe",
                what_it_is="Reads the exact min–max Hz range the GPU driver actually accepted for VRR from root-only debugfs.",
                what_it_means=(
                    "Not checked yet. Click 'Deep Probe DPCD / debugfs' above (read-only, asks for your password once) "
                    "to see whether the kernel accepted your monitor's Hz range or rejected it as 0-0 Hz."
                ),
            )
        )
        items.append(
            OverviewItem(
                key="probe_dpcd_base",
                section="probe",
                level="pending",
                label="DPCD 0x00007 (IGNORE_MSA_TIMING_PARAM)",
                summary="Needs Deep Probe",
                what_it_is="Reads DisplayPort receiver capability byte 0x00007 over the cable to check whether your monitor allows variable blanking (Adaptive-Sync).",
                what_it_means=(
                    "Not checked yet. Click 'Deep Probe DPCD / debugfs' above (read-only, asks for your password once) "
                    "to check whether FreeSync/Adaptive-Sync is actually switched on in your monitor's OSD."
                ),
            )
        )
        items.append(
            OverviewItem(
                key="probe_dpcd_ext",
                section="probe",
                level="pending",
                label="DPCD 0x02207 (Extended Cap)",
                summary="Needs Deep Probe",
                what_it_is="Reads the optional DP 1.3+ extended Adaptive-Sync flag at DPCD 0x02207 (only when the monitor sets DPCD 0x0000E bit 7).",
                what_it_means=(
                    "Not checked yet. Click 'Deep Probe DPCD / debugfs' above to check this alongside DPCD 0x00007."
                ),
            )
        )
    else:
        cached_suffix = " Cached from prior run — re-run Deep Probe after OSD/cable changes." if rep.probe_cached else ""
        if rep.vrr_range_min is not None and rep.vrr_range_max is not None:
            if rep.vrr_range_max > rep.vrr_range_min:
                vr_level, vr_sum = "ok", f"{rep.vrr_range_min}–{rep.vrr_range_max} Hz"
                vr_means = (
                    f"The kernel accepted {rep.vrr_range_min}–{rep.vrr_range_max} Hz for VRR! "
                    + (
                        "If vrr_capable is still 0, the blocker on DisplayPort is usually DPCD 0x00007 below rather than the EDID."
                        if is_dp
                        else "If vrr_capable is still 0, check driver/display VRR support and OSD settings."
                    )
                    + cached_suffix
                )
            else:
                vr_level, vr_sum = "error", f"{rep.vrr_range_min}–{rep.vrr_range_max} Hz (rejected)"
                vr_means = (
                    "The kernel rejected the monitor's EDID range (yielding 0-0 Hz). "
                    "Usually this is caused by EDID range->flags being 0x00 (Default GTF) instead of 0x01 (Range Limits Only)."
                    f"{cached_suffix}"
                )
        else:
            vr_level, vr_sum = "warn", "Unavailable"
            vr_means = (
                "Could not read debugfs vrr_range for this connector (may be unsupported by this driver or kernel config)."
                f"{cached_suffix}"
            )
        items.append(
            OverviewItem(
                key="probe_vrr_range",
                section="probe",
                level=vr_level,
                label="Kernel debugfs vrr_range",
                summary=vr_sum,
                what_it_is="Reads the exact min–max Hz range the GPU driver actually accepted for VRR from root-only debugfs.",
                what_it_means=vr_means,
            )
        )

        rev_txt = f" (DPCD rev 0x{rep.dpcd_rev:02x})" if rep.dpcd_rev is not None else ""
        if rep.dpcd_ignore_msa is True and rep.dpcd_max_downspread is not None:
            db_level, db_sum = "ok", f"0x{rep.dpcd_max_downspread:02x} — ON{rev_txt}"
            db_means = (
                "Your monitor confirms over DisplayPort that Adaptive-Sync / variable blanking is enabled "
                "(IGNORE_MSA_TIMING_PARAM=True)."
                f"{cached_suffix}"
            )
        elif rep.dpcd_ignore_msa is False and rep.dpcd_max_downspread is not None:
            db_level, db_sum = "error", f"0x{rep.dpcd_max_downspread:02x} — OFF{rev_txt}"
            db_means = (
                "Your monitor is telling the GPU that Adaptive-Sync is OFF (IGNORE_MSA_TIMING_PARAM=False). "
                "An EDID patch cannot fix this. In your monitor OSD: enable/re-toggle FreeSync or Adaptive-Sync, "
                "try DP 1.4 vs 1.2, disable PIP/PBP/MPRT/DSC conflicts, try another DP port/cable, and power-cycle the monitor."
                f"{cached_suffix}"
            )
        else:
            db_level = "warn" if rep.short_name.startswith("DP-") else "info"
            db_sum = "Unavailable"
            db_means = (
                "No readable DisplayPort DPCD AUX device was found for this connector (normal on HDMI or if AUX access failed)."
                f"{cached_suffix}"
            )
        items.append(
            OverviewItem(
                key="probe_dpcd_base",
                section="probe",
                level=db_level,
                label="DPCD 0x00007 (IGNORE_MSA_TIMING_PARAM)",
                summary=db_sum,
                what_it_is="Reads DisplayPort receiver capability byte 0x00007 over the cable to check whether your monitor allows variable blanking (Adaptive-Sync).",
                what_it_means=db_means,
            )
        )

        if rep.dpcd_ext_ignore_msa is None:
            if rep.dpcd_max_downspread is None:
                de_level = "warn" if is_dp else "info"
                de_sum = "Unavailable"
                de_means = (
                    "Base DPCD could not be read, so extended cap 0x02207 could not be checked "
                    "(normal on HDMI or if AUX access failed)."
                    f"{cached_suffix}"
                )
            else:
                de_level, de_sum = "info", "Not advertised (normal on DP 1.2)"
                de_means = (
                    "The monitor did not set DPCD 0x0000E bit 7 (extended receiver capabilities present), "
                    "so 0x02207 is not used. That's completely normal on DP 1.2 monitors."
                    f"{cached_suffix}"
                )
        elif rep.dpcd_ignore_msa is not None and rep.dpcd_ext_ignore_msa != rep.dpcd_ignore_msa:
            de_level = "warn"
            de_sum = f"{'ON' if rep.dpcd_ext_ignore_msa else 'OFF'} (disagrees with 0x00007)"
            de_means = (
                f"Extended cap 0x02207 reports IGNORE_MSA_TIMING_PARAM={rep.dpcd_ext_ignore_msa}, "
                f"while base DPCD 0x00007 reports {rep.dpcd_ignore_msa}. "
                "This can happen with unusual monitor firmware; check OSD DP version / Adaptive-Sync settings."
                f"{cached_suffix}"
            )
        elif rep.dpcd_ext_ignore_msa is True:
            de_level, de_sum = "ok", "ON"
            de_means = f"Extended DPCD cap 0x02207 reports Adaptive-Sync is ON.{cached_suffix}"
        else:
            de_level, de_sum = "error", "OFF"
            de_means = (
                "Extended DPCD cap 0x02207 reports Adaptive-Sync is OFF. "
                "Check your monitor's FreeSync / Adaptive-Sync OSD setting."
                f"{cached_suffix}"
            )
        items.append(
            OverviewItem(
                key="probe_dpcd_ext",
                section="probe",
                level=de_level,
                label="DPCD 0x02207 (Extended Cap)",
                summary=de_sum,
                what_it_is="Reads the optional DP 1.3+ extended Adaptive-Sync flag at DPCD 0x02207 (only when the monitor sets DPCD 0x0000E bit 7).",
                what_it_means=de_means,
            )
        )

    return items


def scan_connectors() -> list[ConnectorReport]:
    """Scan all connected DRM display connectors read-only (no root required)."""
    drm_root = Path("/sys/class/drm")
    reports: list[ConnectorReport] = []
    if not drm_root.is_dir():
        return reports

    for entry in sorted(drm_root.iterdir()):
        if not re.match(r"^card\d+-.+", entry.name):
            continue
        if _read_text(entry / "status") != "connected":
            continue

        card, short_name = entry.name.split("-", 1)
        cid_text = _read_text(entry / "connector_id")
        connector_id = int(cid_text) if cid_text.isdigit() else None
        enabled = _read_text(entry / "enabled") or "unknown"
        modes_raw = _read_text(entry / "modes").splitlines()
        modes_sample = list(dict.fromkeys(modes_raw))[:6]

        props = _query_drm_connector_props(card, connector_id) if connector_id is not None else {}
        vrr_capable = props.get("vrr_capable")
        max_bpc = props.get("max bpc")
        colorspace = props.get("Colorspace")
        subconnector = props.get("subconnector")
        hdr_active = bool(props.get("HDR_OUTPUT_METADATA", 0))

        edid_path = entry / "edid"
        edid_analysis: Optional[EdidAnalysis] = None
        if edid_path.is_file():
            try:
                raw_edid = edid_path.read_bytes()
                if raw_edid:
                    edid_analysis = analyze_edid(raw_edid)
            except (OSError, ValueError):
                edid_analysis = None

        kde_policy = None
        if edid_analysis:
            kde_policy = _read_kde_vrr_policy(
                short_name, edid_analysis.manufacturer, edid_analysis.product_code
            )

        rep = ConnectorReport(
            card=card,
            connector=entry.name,
            short_name=short_name,
            connector_id=connector_id,
            driver=_detect_connector_driver(entry),
            enabled=enabled,
            modes_sample=modes_sample,
            vrr_capable=int(vrr_capable) if isinstance(vrr_capable, int) else None,
            max_bpc=int(max_bpc) if isinstance(max_bpc, int) else None,
            colorspace=str(colorspace) if colorspace is not None else None,
            subconnector=str(subconnector) if subconnector is not None else None,
            hdr_metadata_active=hdr_active,
            probe_executed=False,
            vrr_range_min=None,
            vrr_range_max=None,
            dpcd_rev=None,
            dpcd_max_downspread=None,
            dpcd_ignore_msa=None,
            dpcd_ext_ignore_msa=None,
            kde_vrr_policy=kde_policy,
            edid=edid_analysis,
            edid_path=str(edid_path),
            dp_aux_path=_find_dp_aux_device(entry),
            findings=[],
        )
        rep.findings = _build_findings(rep)
        reports.append(rep)

    return reports


def _is_byte(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 0xFF


def apply_privileged_probe(rep: ConnectorReport, probe_json: dict[str, Any]) -> None:
    """Attach optional elevated debugfs/DPCD probe results to a ConnectorReport."""
    rep.probe_executed = True
    rep.probe_cached = False
    rep.vrr_range_min = None
    rep.vrr_range_max = None
    rep.dpcd_rev = None
    rep.dpcd_max_downspread = None
    rep.dpcd_ignore_msa = None
    rep.dpcd_ext_ignore_msa = None
    if "vrr_range_min" in probe_json and "vrr_range_max" in probe_json:
        rep.vrr_range_min = probe_json["vrr_range_min"]
        rep.vrr_range_max = probe_json["vrr_range_max"]
    if "dpcd_rev" in probe_json and _is_byte(probe_json["dpcd_rev"]):
        rep.dpcd_rev = probe_json["dpcd_rev"]
    if "dpcd_max_downspread" in probe_json and _is_byte(probe_json["dpcd_max_downspread"]):
        val = probe_json["dpcd_max_downspread"]
        rep.dpcd_max_downspread = val
        rep.dpcd_ignore_msa = bool(val & 0x40)
    if "dpcd_ext_max_downspread" in probe_json and _is_byte(probe_json["dpcd_ext_max_downspread"]):
        val = probe_json["dpcd_ext_max_downspread"]
        rep.dpcd_ext_ignore_msa = bool(val & 0x40)
    rep.findings = _build_findings(rep)


def carry_forward_probe(old: ConnectorReport, new: ConnectorReport) -> bool:
    """Preserve prior Deep Probe results across a read-only Rescan if the display matches.

    Matches on both connector name and EDID SHA-256 so monitor swaps or EDID overrides
    never inherit stale debugfs/DPCD readings.
    """
    if (
        not old.probe_executed
        or old.connector != new.connector
        or old.edid is None
        or new.edid is None
        or old.edid.sha256 != new.edid.sha256
    ):
        return False
    new.probe_executed = True
    new.probe_cached = True
    new.vrr_range_min = old.vrr_range_min
    new.vrr_range_max = old.vrr_range_max
    new.dpcd_rev = old.dpcd_rev
    new.dpcd_max_downspread = old.dpcd_max_downspread
    new.dpcd_ignore_msa = old.dpcd_ignore_msa
    new.dpcd_ext_ignore_msa = old.dpcd_ext_ignore_msa
    new.findings = _build_findings(new)
    return True


def build_sanitized_report(sys_info: SystemInfo, connectors: list[ConnectorReport]) -> str:
    """Generate a PII-free markdown report safe to paste into public GitHub issues.

    Explicitly omits usernames, hostnames, home paths, monitor serial numbers,
    display UUIDs, PCI slot IDs, raw cmdline values, and raw EDID bytes.
    """
    lines = [
        "## BC250 VRR Diagnostics Report (Sanitized)",
        "",
        "### System",
        f"- **Tool:** `bc250-vrr-diagnostics v{__version__}`",
        f"- **OS:** {_md_safe(sys_info.os_pretty)}",
        f"- **Kernel:** `{_md_safe(sys_info.kernel_release)}`",
        f"- **OSTree / Immutable:** {'yes' if sys_info.is_ostree else 'no'}",
    ]
    if sys_info.is_ostree:
        lines.append(f"- **Initramfs regenerate:** {'yes' if sys_info.initramfs_regenerate else 'no'}")
    lines.extend(
        [
            f"- **Session:** `{_md_safe(sys_info.session_type)}` / `{_md_safe(sys_info.desktop)}`",
            f"- **GPU:** {', '.join(_md_safe(g) for g in sys_info.gpu_summary) if sys_info.gpu_summary else 'unknown'}",
            f"- **`drm.edid_firmware` cmdline active:** `{'yes' if sys_info.edid_firmware_override_active else 'no'}`",
        ]
    )
    for issue in sys_info.cmdline_issues:
        lines.append(f"- **Cmdline note:** {_md_safe(issue)}")

    for rep in connectors:
        top_mode = _md_safe(rep.modes_sample[0]) if rep.modes_sample else "unknown"
        lines.extend(
            [
                "",
                f"### Connector: `{_md_safe(rep.short_name)}`",
                f"- **Kernel driver:** `{_md_safe(rep.driver or 'unknown')}`",
                f"- **Subconnector:** `{_md_safe(rep.subconnector or 'unknown')}` | **Top mode:** `{top_mode}`",
                f"- **DRM `vrr_capable`:** `{rep.vrr_capable}`",
                f"- **Color / HDR:** `max_bpc={rep.max_bpc}`, `colorspace={_md_safe(rep.colorspace or 'unknown')}`, `hdr_meta={rep.hdr_metadata_active}`",
            ]
        )
        if not rep.probe_executed:
            lines.append("- **Deep probe (debugfs/DPCD):** `not run`")
        else:
            if rep.probe_cached:
                lines.append("- **Deep probe status:** `cached from prior run (re-run Deep Probe after OSD/cable changes)`")
            if rep.vrr_range_min is not None and rep.vrr_range_max is not None:
                lines.append(f"- **Debugfs `vrr_range`:** `{rep.vrr_range_min}-{rep.vrr_range_max} Hz`")
            else:
                lines.append("- **Debugfs `vrr_range`:** `unavailable`")
            if rep.dpcd_rev is not None:
                lines.append(f"- **DPCD rev (`0x00000`):** `0x{rep.dpcd_rev:02x}`")
            if rep.dpcd_max_downspread is not None:
                lines.append(
                    f"- **DPCD `0x00007`:** `0x{rep.dpcd_max_downspread:02x}` "
                    f"(`IGNORE_MSA_TIMING_PARAM={rep.dpcd_ignore_msa}`)"
                )
            else:
                lines.append("- **DPCD `0x00007`:** `unavailable`")
            if rep.dpcd_ext_ignore_msa is not None:
                lines.append(
                    f"- **DPCD `0x02207` (ext):** `IGNORE_MSA_TIMING_PARAM={rep.dpcd_ext_ignore_msa}`"
                )
        if rep.kde_vrr_policy:
            lines.append(f"- **KDE `vrrPolicy`:** `{_md_safe(rep.kde_vrr_policy)}`")
        if rep.edid:
            e = rep.edid
            exts = ", ".join(_md_safe(x) for x in e.extension_blocks) if e.extension_blocks else "none"
            lines.append(
                f"- **Monitor:** `{_md_safe(e.manufacturer)}` `{_md_safe(e.model_name)}` "
                f"(EDID `1.{e.revision}`, {e.size} bytes, checksums_ok={e.checksums_ok}, "
                f"continuous_freq={e.continuous_freq})"
            )
            lines.append(f"- **Extension blocks:** `{exts}`")
            if e.range_desc:
                rd = e.range_desc
                fname = EDID_RANGE_FLAG_NAMES.get(rd.flags, f"0x{rd.flags:02x}")
                lines.append(
                    f"- **Range descriptor (`0xFD`):** `{rd.min_vfreq}-{rd.max_vfreq} Hz V`, "
                    f"`{rd.min_hfreq_khz}-{rd.max_hfreq_khz} kHz H`, "
                    f"`max_pclk={rd.max_pclk_mhz} MHz`, `flags={fname}`"
                )
            lines.append(
                f"- **AMD VSDB:** `{e.has_amd_vsdb}` | **DisplayID VRR (0x25):** `{e.has_displayid_vrr_block}`"
            )
            lines.append(f"- **Auto-patchable (`range->flags`):** `{e.patchable_range_flag}`")

        lines.append("- **Findings:**")
        for level, msg in rep.findings:
            lines.append(f"  - [{_md_safe(level.upper())}] {_md_safe(msg)}")

    return "\n".join(lines) + "\n"
