"""Safe, validated, injection-free actions for probing, runtime testing, and Bazzite persistence."""

from __future__ import annotations

import datetime
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

from .core import ConnectorReport, SystemInfo, patch_edid_range_flag

_CARD_RE = re.compile(r"^card([0-9]+)\Z")
_CONN_RE = re.compile(r"^[A-Za-z0-9]+-[A-Za-z0-9-]+\Z")
_AUX_RE = re.compile(r"^/dev/drm_dp_aux[0-9]+\Z")
_SAFE_STEM_RE = re.compile(r"[^a-z0-9]+")

STATE_ROOT = Path.home() / ".local" / "state" / "vrr-doctor"
ETC_EDID_DIR = Path("/etc/firmware/edid")
DRACUT_CONF_PATH = Path("/etc/dracut.conf.d/vrr-doctor-edid.conf")

# Shared root-side safe reader snippet: O_NOFOLLOW + regular file + size + EDID header/checksum checks
_ROOT_READ_VALIDATE_EDID = (
    "def _read_valid_edid(src_path):\n"
    "    import os, stat\n"
    "    fd = os.open(src_path, os.O_RDONLY | os.O_NOFOLLOW)\n"
    "    try:\n"
    "        st = os.fstat(fd)\n"
    "        if not stat.S_ISREG(st.st_mode):\n"
    "            raise ValueError('Source is not a regular file')\n"
    "        if st.st_size < 128 or st.st_size > 1024 or st.st_size % 128 != 0:\n"
    "            raise ValueError(f'Invalid EDID size: {st.st_size}')\n"
    "        chunks = []\n"
    "        rem = st.st_size\n"
    "        while rem > 0:\n"
    "            c = os.read(fd, rem)\n"
    "            if not c:\n"
    "                break\n"
    "            chunks.append(c)\n"
    "            rem -= len(c)\n"
    "        data = b''.join(chunks)\n"
    "    finally:\n"
    "        os.close(fd)\n"
    "    if len(data) != st.st_size or data[:8] != b'\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\x00':\n"
    "        raise ValueError('Invalid EDID header or truncated read')\n"
    "    for i in range(len(data) // 128):\n"
    "        if sum(data[i*128:(i+1)*128]) % 256 != 0:\n"
    "            raise ValueError(f'Invalid EDID checksum in block {i}')\n"
    "    return data\n"
)


def _validate_card_and_conn(card: str, short_name: str) -> tuple[str, str]:
    m = _CARD_RE.match(card)
    if not m:
        raise ValueError(f"Invalid DRM card name: {card!r}")
    if not _CONN_RE.match(short_name):
        raise ValueError(f"Invalid connector name: {short_name!r}")
    return m.group(1), short_name


def _validate_aux_path(aux_path: Optional[str]) -> Optional[str]:
    if aux_path is None:
        return None
    if not _AUX_RE.match(aux_path):
        raise ValueError(f"Invalid DP AUX device path: {aux_path!r}")
    return aux_path


def make_edid_filename(rep: ConnectorReport) -> str:
    """Create a deterministic, non-identifying EDID firmware filename."""
    if rep.edid:
        mfg = _SAFE_STEM_RE.sub("", rep.edid.manufacturer.lower()) or "mon"
        model = _SAFE_STEM_RE.sub("_", rep.edid.model_name.lower()).strip("_") or "display"
        stem = f"{mfg}_{model}"[:32].strip("_")
    else:
        stem = _SAFE_STEM_RE.sub("_", rep.short_name.lower()).strip("_")
    return f"{stem}_vrr.bin"


def _priv_runner(use_pkexec: bool) -> str:
    if use_pkexec:
        exe = shutil.which("pkexec")
        if not exe:
            raise RuntimeError("pkexec not found. Use the CLI with sudo instead.")
        return exe
    exe = shutil.which("sudo")
    if not exe:
        raise RuntimeError("sudo not found.")
    return exe


def _python_exe() -> str:
    return "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else (shutil.which("python3") or "python3")


def _write_private_file(path: Path, content: bytes, mode: int) -> None:
    """Atomically create a file with restrictive permissions from the moment of creation."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def run_privileged_probe(rep: ConnectorReport, use_pkexec: bool = False) -> dict[str, Any]:
    """Read-only elevated probe for debugfs vrr_range and DPCD 0x00000/0x02200."""
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    aux_path = _validate_aux_path(rep.dp_aux_path)
    runner = _priv_runner(use_pkexec)

    probe_code = (
        "import json, pathlib, re, sys\n"
        "card_num, conn, aux = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "res = {}\n"
        "vrr = pathlib.Path(f'/sys/kernel/debug/dri/{card_num}/{conn}/vrr_range')\n"
        "if vrr.is_file():\n"
        "    txt = vrr.read_text(encoding='utf-8', errors='replace')\n"
        "    m_min = re.search(r'Min:\\s*(\\d+)', txt)\n"
        "    m_max = re.search(r'Max:\\s*(\\d+)', txt)\n"
        "    if m_min and m_max:\n"
        "        res['vrr_range_min'] = int(m_min.group(1))\n"
        "        res['vrr_range_max'] = int(m_max.group(1))\n"
        "if aux and pathlib.Path(aux).exists():\n"
        "    try:\n"
        "        with open(aux, 'rb') as f:\n"
        "            b0 = f.read(16)\n"
        "            if len(b0) >= 8:\n"
        "                res['dpcd_rev'] = b0[0]\n"
        "                res['dpcd_max_downspread'] = b0[7]\n"
        "            try:\n"
        "                f.seek(0x2200)\n"
        "                b2 = f.read(8)\n"
        "                if len(b2) >= 8:\n"
        "                    res['dpcd_ext_max_downspread'] = b2[7]\n"
        "            except OSError:\n"
        "                pass\n"
        "    except OSError:\n"
        "        pass\n"
        "print(json.dumps(res))\n"
    )
    cmd = [runner, _python_exe(), "-I", "-c", probe_code, card_num, short_name, aux_path or ""]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=True, timeout=300)
    return json.loads(proc.stdout.strip() or "{}")


def prepare_patch_bundle(rep: ConnectorReport) -> tuple[Path, Path, Path, dict[str, Any]]:
    """Save untouched backup, 2-byte patched EDID, and private journal under ~/.local/state/vrr-doctor/.

    Creates directories and files with strict permissions from creation (zero umask race).
    """
    _validate_card_and_conn(rep.card, rep.short_name)
    raw = Path(rep.edid_path).read_bytes()
    patched, meta = patch_edid_range_flag(raw)

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    if STATE_ROOT.is_symlink():
        raise RuntimeError(f"Refusing to use symlink state directory: {STATE_ROOT}")
    STATE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE_ROOT, 0o700)
    bundle_dir = STATE_ROOT / f"{stamp}-{rep.short_name}"
    bundle_dir.mkdir(mode=0o700, exist_ok=False)

    orig_path = bundle_dir / "orig_edid.bin"
    patched_path = bundle_dir / make_edid_filename(rep)
    _write_private_file(orig_path, raw, 0o400)
    _write_private_file(patched_path, patched, 0o600)

    journal_path = bundle_dir / "journal.md"
    journal_text = "\n".join(
        [
            "# vrr-doctor Local Change Journal",
            "",
            "Do NOT upload `orig_edid.bin` or patched `.bin` files publicly — raw EDIDs may contain monitor serial numbers.",
            "",
            f"- Connector: `{rep.short_name}`",
            f"- Original EDID backup: `{orig_path}` (SHA-256: `{meta['orig_sha256']}`)",
            f"- Patched EDID: `{patched_path}` (SHA-256: `{meta['patched_sha256']}`)",
            "- Exact 2-byte diff:",
            f"  - `{meta['flags_offset']}`: `{meta['old_flag']}` -> `{meta['new_flag']}` (`Range Limits Only`)",
            f"  - `0x7f`: `{meta['old_checksum']}` -> `{meta['new_checksum']}` (Base EDID checksum)",
            "",
        ]
    )
    _write_private_file(journal_path, journal_text.encode("utf-8"), 0o600)
    return bundle_dir, orig_path, patched_path, meta


def apply_runtime_test(rep: ConnectorReport, patched_path: Path, use_pkexec: bool = False) -> None:
    """Apply RAM-only debugfs edid_override and trigger hotplug. Lost automatically on reboot."""
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    runner = _priv_runner(use_pkexec)

    helper = (
        _ROOT_READ_VALIDATE_EDID
        + "import pathlib, sys, time\n"
        "card_num, conn, src = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "data = _read_valid_edid(src)\n"
        "base = pathlib.Path(f'/sys/kernel/debug/dri/{card_num}/{conn}')\n"
        "(base / 'edid_override').write_bytes(data)\n"
        "(base / 'trigger_hotplug').write_text('1\\n', encoding='utf-8')\n"
        "time.sleep(1.5)\n"
    )
    subprocess.run(
        [runner, _python_exe(), "-I", "-c", helper, card_num, short_name, str(patched_path)],
        check=True,
        text=True,
        capture_output=True,
        timeout=300,
    )


def revert_runtime_test(rep: ConnectorReport, use_pkexec: bool = False) -> None:
    """Clear RAM-only debugfs edid_override and re-detect native monitor EDID."""
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    runner = _priv_runner(use_pkexec)

    helper = (
        "import pathlib, sys, time\n"
        "card_num, conn = sys.argv[1], sys.argv[2]\n"
        "base = pathlib.Path(f'/sys/kernel/debug/dri/{card_num}/{conn}')\n"
        "(base / 'edid_override').write_bytes(b'reset')\n"
        "(base / 'trigger_hotplug').write_text('1\\n', encoding='utf-8')\n"
        "time.sleep(1.5)\n"
    )
    subprocess.run(
        [runner, _python_exe(), "-I", "-c", helper, card_num, short_name],
        check=True,
        text=True,
        capture_output=True,
        timeout=300,
    )


def build_bazzite_install_plan(
    sys_info: SystemInfo, rep: ConnectorReport, patched_path: Path
) -> dict[str, Any]:
    """Build an explicit, auditable persistent install & revert plan for Bazzite / rpm-ostree."""
    _validate_card_and_conn(rep.card, rep.short_name)
    fname = make_edid_filename(rep)
    dst = ETC_EDID_DIR / fname
    karg_fw = "firmware_class.path=/etc/firmware"
    karg_edid = f"drm.edid_firmware={rep.short_name}:edid/{fname}"
    install_lines = [
        f"sudo install -D -m 644 -o root -g root {shlex.quote(str(patched_path))} {shlex.quote(str(dst))}",
        f"echo {shlex.quote(f'install_items+=\" {dst} \"')} | sudo tee {shlex.quote(str(DRACUT_CONF_PATH))}",
        f"sudo rpm-ostree kargs --append-if-missing={shlex.quote(karg_fw)} --append-if-missing={shlex.quote(karg_edid)}",
    ]
    revert_lines = [
        f"sudo rm -f {shlex.quote(str(dst))} {shlex.quote(str(DRACUT_CONF_PATH))}",
        f"sudo rmdir --ignore-fail-on-non-empty {shlex.quote(str(ETC_EDID_DIR))} 2>/dev/null || true",
        f"sudo rpm-ostree kargs --delete-if-present={shlex.quote(karg_fw)} --delete-if-present={shlex.quote(karg_edid)}",
    ]

    supported = bool(sys_info.is_ostree and sys_info.has_rpm_ostree)
    if supported and sys_info.initramfs_regenerate:
        reason = (
            "Uses /etc/firmware/edid/ (bundled reliably into rpm-ostree's dracut initramfs, "
            "unlike /usr/local/lib/firmware/edid/ which is a symlink to /var/usrlocal)."
        )
    elif supported and not sys_info.initramfs_regenerate:
        supported = False
        reason = (
            "OSTree/rpm-ostree detected, but local initramfs regeneration ('Initramfs: regenerate') "
            "is not enabled. Enable it first (`sudo rpm-ostree initramfs --enable`) so the EDID "
            "gets bundled into the initramfs."
        )
    else:
        reason = (
            "Non-OSTree (or non-rpm-ostree) distro detected. Automatic install is scoped to "
            "Bazzite/rpm-ostree; on Fedora/dracut, Arch/mkinitcpio, or Debian/initramfs-tools "
            "copy the patched EDID into /usr/lib/firmware/edid/ and regenerate your initramfs."
        )

    return {
        "supported": supported,
        "reason": reason,
        "firmware_dst": str(dst),
        "dracut_conf": str(DRACUT_CONF_PATH),
        "kargs_add": [karg_fw, karg_edid],
        "install_commands": install_lines,
        "revert_commands": revert_lines,
    }


def apply_bazzite_persistent(
    sys_info: SystemInfo, rep: ConnectorReport, patched_path: Path, bundle_dir: Path, use_pkexec: bool = False
) -> str:
    """Install EDID override persistently on Bazzite/rpm-ostree using /etc/firmware/edid/."""
    plan = build_bazzite_install_plan(sys_info, rep, patched_path)
    if not plan["supported"]:
        raise RuntimeError(plan["reason"])

    runner = _priv_runner(use_pkexec)
    dst = plan["firmware_dst"]
    dracut_conf = plan["dracut_conf"]
    karg_fw, karg_edid = plan["kargs_add"]

    # Record exact revert commands privately before changing anything
    revert_script = bundle_dir / "revert_persistent.sh"
    revert_content = "#!/usr/bin/env bash\nset -euo pipefail\n" + "\n".join(plan["revert_commands"]) + "\n"
    rfd = os.open(str(revert_script), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o700)
    with os.fdopen(rfd, "wb") as rf:
        rf.write(revert_content.encode("utf-8"))
    os.chmod(revert_script, 0o700)

    helper = (
        _ROOT_READ_VALIDATE_EDID
        + "import os, pathlib, shutil, subprocess, sys, tempfile\n"
        "src, dst, conf, kfw, kedid = sys.argv[1:6]\n"
        "data = _read_valid_edid(src)\n"
        "def _atomic_write(target, payload):\n"
        "    t = pathlib.Path(target)\n"
        "    t.parent.mkdir(parents=True, exist_ok=True)\n"
        "    fd, tmp = tempfile.mkstemp(prefix='.vrr-doctor-', dir=str(t.parent))\n"
        "    try:\n"
        "        with os.fdopen(fd, 'wb') as f:\n"
        "            f.write(payload)\n"
        "        os.chown(tmp, 0, 0)\n"
        "        os.chmod(tmp, 0o644)\n"
        "        os.replace(tmp, t)\n"
        "    except Exception:\n"
        "        try:\n"
        "            os.unlink(tmp)\n"
        "        except OSError:\n"
        "            pass\n"
        "        raise\n"
        "_atomic_write(dst, data)\n"
        "_atomic_write(conf, f'install_items+=\" {dst} \"\\n'.encode('utf-8'))\n"
        "subprocess.run([\n"
        "    'rpm-ostree', 'kargs',\n"
        "    f'--append-if-missing={kfw}',\n"
        "    f'--append-if-missing={kedid}',\n"
        "], check=True)\n"
        "print('Persistent install staged. Reboot to apply.')\n"
        "try:\n"
        "    imgs = sorted(\n"
        "        pathlib.Path('/ostree/deploy').glob('*/deploy/*/usr/lib/modules/*/initramfs.img'),\n"
        "        key=lambda p: p.stat().st_mtime, reverse=True,\n"
        "    )\n"
        "    if imgs and shutil.which('lsinitrd'):\n"
        "        out = subprocess.check_output(['lsinitrd', str(imgs[0])], text=True, stderr=subprocess.DEVNULL)\n"
        "        needle = dst.lstrip('/')\n"
        "        hits = [ln for ln in out.splitlines() if needle in ln]\n"
        "        print('initramfs check:', hits if hits else 'NOT FOUND — inspect manually before rebooting!')\n"
        "except Exception as exc:\n"
        "    print(f'initramfs check warning: {exc}')\n"
    )
    proc = subprocess.run(
        [runner, _python_exe(), "-I", "-c", helper, str(patched_path), dst, dracut_conf, karg_fw, karg_edid],
        text=True,
        capture_output=True,
        check=True,
        timeout=300,
    )
    jfd = os.open(str(bundle_dir / "journal.md"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(jfd, "a", encoding="utf-8") as jf:
        jf.write(
            "\n".join(
                [
                    "## Persistent Install (Bazzite / rpm-ostree)",
                    "",
                    f"- Installed firmware: `{dst}`",
                    f"- Dracut config: `{dracut_conf}`",
                    f"- Kernel args added: `{karg_fw}`, `{karg_edid}`",
                    f"- Revert script: `{revert_script}`",
                    "",
                    "### Output",
                    "```text",
                    proc.stdout.strip(),
                    "```",
                    "",
                ]
            )
        )
    return proc.stdout.strip()
