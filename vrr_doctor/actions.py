"""Safe, validated, injection-free actions for probing, runtime testing, and Bazzite persistence."""

from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import selectors
import shlex
import shutil
import subprocess
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable, Optional

from .core import ConnectorReport, SystemInfo, patch_edid_range_flag

_CARD_RE = re.compile(r"^card([0-9]+)\Z")
_CONN_RE = re.compile(r"^[A-Za-z0-9]+-[A-Za-z0-9-]+\Z")
_AUX_RE = re.compile(r"^/dev/drm_dp_aux[0-9]+\Z")
_SAFE_STEM_RE = re.compile(r"[^a-z0-9]+")

_MAX_STREAM_BYTES = 65536
_MAX_LINE_BYTES = 512
_STAGE_RATE_S = 0.05  # max ~20 Hz UI updates

# Strip CSI, OSC, DCS, APC, PM, SOS, and stray ESC sequences
_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])"
)
_BIDI_AND_INVISIBLE = frozenset(
    {
        "\u00ad",
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u2028",
        "\u2029",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)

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


def _new_stage_prefix() -> str:
    return f"@@STAGE:{secrets.token_hex(8)}:"


def _clean_stage(text: str) -> str:
    text = _ESCAPE_RE.sub("", text)
    cleaned = "".join(
        ch
        for ch in text
        if ch not in _BIDI_AND_INVISIBLE
        and unicodedata.category(ch) != "Cf"
        and (32 <= ord(ch) < 127 or ord(ch) >= 160)
    ).strip()
    return cleaned[:160]


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=1.5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_with_progress(
    cmd: list[str],
    timeout: int,
    progress_cb: Optional[Callable[[str], None]] = None,
    stage_prefix: Optional[str] = None,
) -> tuple[str, str]:
    """Run a command with selector-based byte streaming, strict byte caps, and deadlock-free timeout.

    Handles grandchildren that hold pipes open after deadline without hanging.
    """
    prefix_bytes = stage_prefix.encode("ascii") if stage_prefix else None
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout.fileno(), selectors.EVENT_READ, "stdout")
    sel.register(proc.stderr.fileno(), selectors.EVENT_READ, "stderr")

    deadline = time.monotonic() + timeout
    out_buf = bytearray()
    err_buf = bytearray()
    pending_line = bytearray()
    pending_overflow = False
    last_emit_ts = 0.0
    timed_out = False

    def _emit_stage_line(raw_line: bytes) -> None:
        nonlocal last_emit_ts
        if progress_cb is None or prefix_bytes is None:
            return
        if not raw_line.startswith(prefix_bytes):
            return
        now = time.monotonic()
        if now - last_emit_ts < _STAGE_RATE_S:
            return
        stage = _clean_stage(raw_line[len(prefix_bytes) :].decode("utf-8", errors="replace"))
        if stage:
            last_emit_ts = now
            progress_cb(stage)

    def _append_capped(buf: bytearray, chunk: bytes) -> None:
        rem = _MAX_STREAM_BYTES - len(buf)
        if rem > 0:
            buf.extend(chunk[:rem])

    def _handle_stdout(chunk: bytes) -> None:
        nonlocal pending_overflow
        if prefix_bytes is None:
            _append_capped(out_buf, chunk)
            return
        for part in chunk.splitlines(keepends=True):
            has_nl = part.endswith(b"\n")
            if not pending_overflow:
                if len(pending_line) + len(part) <= _MAX_LINE_BYTES:
                    pending_line.extend(part)
                else:
                    # Flush oversized line straight into capped stdout (not a stage marker)
                    _append_capped(out_buf, pending_line)
                    pending_line.clear()
                    _append_capped(out_buf, part)
                    pending_overflow = not has_nl
                    continue
            else:
                _append_capped(out_buf, part)
                if has_nl:
                    pending_overflow = False
                continue

            if has_nl:
                line = bytes(pending_line)
                pending_line.clear()
                if line.startswith(prefix_bytes):
                    _emit_stage_line(line)
                else:
                    _append_capped(out_buf, line)

    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _terminate_proc(proc)
                break
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                fd = key.fileobj
                assert isinstance(fd, int)
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(fd)
                    continue
                if key.data == "stdout":
                    _handle_stdout(chunk)
                else:
                    _append_capped(err_buf, chunk)
        if not timed_out and pending_line:
            line = bytes(pending_line)
            pending_line.clear()
            if prefix_bytes is not None and line.startswith(prefix_bytes):
                _emit_stage_line(line)
            else:
                _append_capped(out_buf, line)
    except BaseException:
        _terminate_proc(proc)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        sel.close()
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass

    stdout_text = out_buf.decode("utf-8", errors="replace")
    stderr_text = err_buf.decode("utf-8", errors="replace")

    if timed_out:
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        raise subprocess.TimeoutExpired(cmd, timeout, output=stdout_text, stderr=stderr_text)

    rc = proc.wait()
    if rc != 0:
        raise subprocess.CalledProcessError(rc, cmd, output=stdout_text, stderr=stderr_text)
    return stdout_text, stderr_text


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


def run_privileged_probe(
    rep: ConnectorReport,
    use_pkexec: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> dict[str, Any]:
    """Read-only elevated probe for debugfs vrr_range and DPCD 0x00000/0x02200."""
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    aux_path = _validate_aux_path(rep.dp_aux_path)
    runner = _priv_runner(use_pkexec)
    prefix = _new_stage_prefix()

    if progress_cb is not None:
        progress_cb("Waiting for administrator authorization…")

    probe_code = (
        "import json, os, pathlib, re, sys\n"
        "card_num, conn, aux, pfx = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]\n"
        "def _st(m): print(pfx + m, flush=True)\n"
        "res = {}\n"
        "_st('Reading debugfs vrr_range…')\n"
        "vrr = pathlib.Path(f'/sys/kernel/debug/dri/{card_num}/{conn}/vrr_range')\n"
        "if vrr.is_file():\n"
        "    txt = vrr.read_text(encoding='utf-8', errors='replace')\n"
        "    m_min = re.search(r'Min:\\s*(\\d+)', txt)\n"
        "    m_max = re.search(r'Max:\\s*(\\d+)', txt)\n"
        "    if m_min and m_max:\n"
        "        res['vrr_range_min'] = int(m_min.group(1))\n"
        "        res['vrr_range_max'] = int(m_max.group(1))\n"
        "if aux and pathlib.Path(aux).exists():\n"
        "    _st('Reading DisplayPort DPCD registers…')\n"
        "    try:\n"
        "        fd = os.open(aux, os.O_RDONLY | os.O_NOFOLLOW)\n"
        "        try:\n"
        "            with os.fdopen(fd, 'rb') as f:\n"
        "                b0 = f.read(16)\n"
        "                if len(b0) >= 8:\n"
        "                    res['dpcd_rev'] = b0[0]\n"
        "                    res['dpcd_max_downspread'] = b0[7]\n"
        "                if len(b0) >= 15 and (b0[0x0E] & 0x80):\n"
        "                    try:\n"
        "                        f.seek(0x2200)\n"
        "                        b2 = f.read(8)\n"
        "                        if len(b2) >= 8:\n"
        "                            res['dpcd_ext_max_downspread'] = b2[7]\n"
        "                    except OSError:\n"
        "                        pass\n"
        "        except Exception:\n"
        "            pass\n"
        "    except OSError:\n"
        "        pass\n"
        "print(json.dumps(res), flush=True)\n"
    )
    cmd = [runner, _python_exe(), "-I", "-c", probe_code, card_num, short_name, aux_path or "", prefix]
    stdout_text, _ = _run_with_progress(cmd, timeout=300, progress_cb=progress_cb, stage_prefix=prefix)
    try:
        parsed = json.loads(stdout_text.strip() or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Deep probe returned invalid data: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("Deep probe returned unexpected non-object data.")
    return parsed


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


def apply_runtime_test(
    rep: ConnectorReport,
    patched_path: Path,
    use_pkexec: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> None:
    """Apply RAM-only debugfs edid_override and trigger hotplug. Lost automatically on reboot."""
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    runner = _priv_runner(use_pkexec)
    prefix = _new_stage_prefix()

    if progress_cb is not None:
        progress_cb("Waiting for administrator authorization…")

    helper = (
        _ROOT_READ_VALIDATE_EDID
        + "import pathlib, sys, time\n"
        "card_num, conn, src, pfx = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]\n"
        "def _st(m): print(pfx + m, flush=True)\n"
        "_st('Validating patched EDID…')\n"
        "data = _read_valid_edid(src)\n"
        "base = pathlib.Path(f'/sys/kernel/debug/dri/{card_num}/{conn}')\n"
        "_st('Applying RAM-only override & re-detecting display…')\n"
        "(base / 'edid_override').write_bytes(data)\n"
        "(base / 'trigger_hotplug').write_text('1\\n', encoding='utf-8')\n"
        "time.sleep(1.5)\n"
    )
    cmd = [runner, _python_exe(), "-I", "-c", helper, card_num, short_name, str(patched_path), prefix]
    _run_with_progress(cmd, timeout=300, progress_cb=progress_cb, stage_prefix=prefix)


def revert_runtime_test(
    rep: ConnectorReport,
    use_pkexec: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> None:
    """Clear RAM-only debugfs edid_override and re-detect native monitor EDID."""
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    runner = _priv_runner(use_pkexec)
    prefix = _new_stage_prefix()

    if progress_cb is not None:
        progress_cb("Waiting for administrator authorization…")

    helper = (
        "import pathlib, sys, time\n"
        "card_num, conn, pfx = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "def _st(m): print(pfx + m, flush=True)\n"
        "base = pathlib.Path(f'/sys/kernel/debug/dri/{card_num}/{conn}')\n"
        "_st('Clearing override & re-detecting native EDID…')\n"
        "(base / 'edid_override').write_bytes(b'reset')\n"
        "(base / 'trigger_hotplug').write_text('1\\n', encoding='utf-8')\n"
        "time.sleep(1.5)\n"
    )
    cmd = [runner, _python_exe(), "-I", "-c", helper, card_num, short_name, prefix]
    _run_with_progress(cmd, timeout=300, progress_cb=progress_cb, stage_prefix=prefix)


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
    sys_info: SystemInfo,
    rep: ConnectorReport,
    patched_path: Path,
    bundle_dir: Path,
    use_pkexec: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> str:
    """Install EDID override persistently on Bazzite/rpm-ostree using /etc/firmware/edid/."""
    plan = build_bazzite_install_plan(sys_info, rep, patched_path)
    if not plan["supported"]:
        raise RuntimeError(plan["reason"])

    runner = _priv_runner(use_pkexec)
    dst = plan["firmware_dst"]
    dracut_conf = plan["dracut_conf"]
    karg_fw, karg_edid = plan["kargs_add"]
    prefix = _new_stage_prefix()

    # Record exact revert commands privately before changing anything
    revert_script = bundle_dir / "revert_persistent.sh"
    revert_content = "#!/usr/bin/env bash\nset -euo pipefail\n" + "\n".join(plan["revert_commands"]) + "\n"
    rfd = os.open(str(revert_script), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o700)
    with os.fdopen(rfd, "wb") as rf:
        rf.write(revert_content.encode("utf-8"))
        os.fchmod(rf.fileno(), 0o700)

    if progress_cb is not None:
        progress_cb("Waiting for administrator authorization…")

    helper = (
        _ROOT_READ_VALIDATE_EDID
        + "import os, pathlib, shutil, subprocess, sys, tempfile\n"
        "src, dst, conf, kfw, kedid, pfx = sys.argv[1:7]\n"
        "def _st(m): print(pfx + m, flush=True)\n"
        "_st('Validating & installing /etc/firmware/edid/…')\n"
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
        "_st('Writing dracut config…')\n"
        "_atomic_write(conf, f'install_items+=\" {dst} \"\\n'.encode('utf-8'))\n"
        "_st('Staging rpm-ostree kargs & regenerating initramfs (may take ~1 min)…')\n"
        "subprocess.run([\n"
        "    'rpm-ostree', 'kargs',\n"
        "    f'--append-if-missing={kfw}',\n"
        "    f'--append-if-missing={kedid}',\n"
        "], check=True)\n"
        "print('Persistent install staged. Reboot to apply.', flush=True)\n"
        "_st('Verifying EDID inside regenerated initramfs…')\n"
        "try:\n"
        "    imgs = sorted(\n"
        "        pathlib.Path('/ostree/deploy').glob('*/deploy/*/usr/lib/modules/*/initramfs.img'),\n"
        "        key=lambda p: p.stat().st_mtime, reverse=True,\n"
        "    )\n"
        "    if imgs and shutil.which('lsinitrd'):\n"
        "        out = subprocess.check_output(['lsinitrd', str(imgs[0])], text=True, stderr=subprocess.DEVNULL)\n"
        "        needle = dst.lstrip('/')\n"
        "        hits = [ln for ln in out.splitlines() if needle in ln]\n"
        "        print('initramfs check:', hits if hits else 'NOT FOUND — inspect manually before rebooting!', flush=True)\n"
        "except Exception as exc:\n"
        "    print(f'initramfs check warning: {exc}', flush=True)\n"
    )
    cmd = [runner, _python_exe(), "-I", "-c", helper, str(patched_path), dst, dracut_conf, karg_fw, karg_edid, prefix]
    stdout_text, _ = _run_with_progress(cmd, timeout=300, progress_cb=progress_cb, stage_prefix=prefix)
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
                    stdout_text.strip(),
                    "```",
                    "",
                ]
            )
        )
    return stdout_text.strip()


def capture_kernel_vrr_log(
    rep: ConnectorReport,
    use_pkexec: bool = False,
    wait_for_replug: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> dict[str, Any]:
    """Scan amdgpu VRR decision lines in kernel logs (never uses software trigger_hotplug).

    - wait_for_replug=False: strictly passive read-only dmesg scan (never touches drm.debug).
    - wait_for_replug=True: temporarily sets drm.debug |= 0x06 (DRM_UT_DRIVER | DRM_UT_KMS),
      waits up to 30s for a real physical cable unplug->replug on /sys/class/drm/cardN-CONN/status,
      parses strictly allowlisted numeric/flag fields inside the root helper, and always restores
      the original drm.debug value in try...finally (with SIGTERM handler).
    """
    card_num, short_name = _validate_card_and_conn(rep.card, rep.short_name)
    runner = _priv_runner(use_pkexec)
    prefix = _new_stage_prefix()

    if progress_cb is not None:
        progress_cb("Waiting for administrator authorization…")

    parser_src = (
        "def _parse_lines(lines, res):\n"
        "    for ln in lines:\n"
        "        if 'amdgpu_dm_update_freesync_caps' not in ln and 'amdgpu_dm_get_freesync_config_for_crtc' not in ln:\n"
        "            continue\n"
        "        res['saw_caps_line'] = True\n"
        "        m = re.search(r'\\bsignal=(\\d{1,6})', ln, re.ASCII)\n"
        "        if m: res['signal'] = min(int(m.group(1)), 100000)\n"
        "        m = re.search(r'\\bhdmi_vrr=(\\d{1,6})', ln, re.ASCII)\n"
        "        if m: res['hdmi_vrr'] = min(int(m.group(1)), 100000)\n"
        "        m = re.search(r'\\bmrange\\[(\\d{1,6})-(\\d{1,6})\\]', ln, re.ASCII)\n"
        "        if m:\n"
        "            res['mrange_min'] = min(int(m.group(1)), 100000)\n"
        "            res['mrange_max'] = min(int(m.group(2)), 100000)\n"
        "        m = re.search(r'hdmi\\.vrr_cap\\[sup=(\\d{1,6})\\s+min=(\\d{1,6})\\s+max=(\\d{1,6})\\]', ln, re.ASCII)\n"
        "        if m:\n"
        "            res['hdmi_vrr_sup'] = min(int(m.group(1)), 100000)\n"
        "            res['hdmi_vrr_min'] = min(int(m.group(2)), 100000)\n"
        "            res['hdmi_vrr_max'] = min(int(m.group(3)), 100000)\n"
        "        m = re.search(r'\\b(?:vrr|freesync)_capable=(\\d{1,6})\\s+min_vfreq=(\\d{1,6})\\s+max_vfreq=(\\d{1,6})', ln, re.ASCII)\n"
        "        if m:\n"
        "            res['vrr_capable'] = min(int(m.group(1)), 100000)\n"
        "            res['min_vfreq'] = min(int(m.group(2)), 100000)\n"
        "            res['max_vfreq'] = min(int(m.group(3)), 100000)\n"
    )

    if not wait_for_replug:
        helper = (
            "import json, os, re, shutil, subprocess, sys\n"
            + parser_src
            + "pfx = sys.argv[1]\n"
            "print(pfx + 'Scanning existing kernel VRR logs (read-only)…', flush=True)\n"
            "dmesg = '/usr/bin/dmesg' if os.path.exists('/usr/bin/dmesg') else (shutil.which('dmesg') or '/bin/dmesg')\n"
            "raw = subprocess.check_output([dmesg, '--time-format=raw'], text=True, stderr=subprocess.DEVNULL, errors='replace', timeout=10)\n"
            "res = {'saw_caps_line': False}\n"
            "_parse_lines(raw.splitlines(), res)\n"
            "print(json.dumps(res), flush=True)\n"
        )
        cmd = [runner, _python_exe(), "-I", "-c", helper, prefix]
        timeout_s = 60
    else:
        helper = (
            "import json, os, pathlib, re, shutil, signal, subprocess, sys, time\n"
            + parser_src
            + "def _on_term(_sig, _frm): raise SystemExit(143)\n"
            "signal.signal(signal.SIGTERM, _on_term)\n"
            "card_num, conn, pfx = sys.argv[1], sys.argv[2], sys.argv[3]\n"
            "def _st(m): print(pfx + m, flush=True)\n"
            "dbg = pathlib.Path('/sys/module/drm/parameters/debug')\n"
            "status_p = pathlib.Path(f'/sys/class/drm/card{card_num}-{conn}/status')\n"
            "if not dbg.is_file() or not status_p.is_file():\n"
            "    raise RuntimeError('Required drm.debug or connector status interface is unavailable')\n"
            "dmesg = '/usr/bin/dmesg' if os.path.exists('/usr/bin/dmesg') else (shutil.which('dmesg') or '/bin/dmesg')\n"
            "orig = dbg.read_text(encoding='utf-8', errors='replace').strip()\n"
            "orig_int = int(orig, 0) if orig else 0\n"
            "res = {'saw_caps_line': False, 'replug_detected': False, 'restore_failed': False}\n"
            "_st('Enabling drm.debug bits 0x06 temporarily…')\n"
            "modified = False\n"
            "try:\n"
            "    before = subprocess.check_output([dmesg, '--time-format=raw'], text=True, stderr=subprocess.DEVNULL, errors='replace', timeout=10).splitlines()\n"
            "    marker = before[-1] if before else ''\n"
            "    dbg.write_text(str(orig_int | 0x06), encoding='utf-8')\n"
            "    modified = True\n"
            "    deadline = time.monotonic() + 30.0\n"
            "    saw_unplug = False\n"
            "    saw_replug = False\n"
            "    last_sec = -1\n"
            "    while time.monotonic() < deadline:\n"
            "        rem = max(0, int(deadline - time.monotonic() + 0.99))\n"
            "        st = status_p.read_text(encoding='utf-8', errors='replace').strip()\n"
            "        if not saw_unplug:\n"
            "            if st != 'connected':\n"
            "                saw_unplug = True\n"
            "                _st('Cable unplugged — plug it back in now…')\n"
            "            elif rem != last_sec:\n"
            "                last_sec = rem\n"
            "                _st(f'Unplug and reconnect monitor cable now ({rem}s left)…')\n"
            "        else:\n"
            "            if st == 'connected':\n"
            "                saw_replug = True\n"
            "                _st('Cable reconnected — reading kernel VRR log…')\n"
            "                break\n"
            "            elif rem != last_sec:\n"
            "                last_sec = rem\n"
            "                _st(f'Cable unplugged — plug it back in now ({rem}s left)…')\n"
            "        time.sleep(0.25)\n"
            "    if saw_replug:\n"
            "        res['replug_detected'] = True\n"
            "        time.sleep(2.0)\n"
            "        after = subprocess.check_output([dmesg, '--time-format=raw'], text=True, stderr=subprocess.DEVNULL, errors='replace', timeout=10).splitlines()\n"
            "        start = 0\n"
            "        if marker:\n"
            "            for idx in range(len(after) - 1, -1, -1):\n"
            "                if after[idx] == marker:\n"
            "                    start = idx + 1\n"
            "                    break\n"
            "        _parse_lines(after[start:], res)\n"
            "finally:\n"
            "    if modified:\n"
            "        _st('Restoring original drm.debug value…')\n"
            "        try:\n"
            "            dbg.write_text(str(orig_int), encoding='utf-8')\n"
            "        except OSError as exc:\n"
            "            res['restore_failed'] = True\n"
            "            print(f'WARNING: failed to restore drm.debug to {orig_int}: {exc}', file=sys.stderr, flush=True)\n"
            "print(json.dumps(res), flush=True)\n"
        )
        cmd = [runner, _python_exe(), "-I", "-c", helper, card_num, short_name, prefix]
        timeout_s = 120

    stdout_text, _ = _run_with_progress(cmd, timeout=timeout_s, progress_cb=progress_cb, stage_prefix=prefix)
    allowed_ints = (
        "signal",
        "hdmi_vrr",
        "mrange_min",
        "mrange_max",
        "hdmi_vrr_sup",
        "hdmi_vrr_min",
        "hdmi_vrr_max",
        "vrr_capable",
        "min_vfreq",
        "max_vfreq",
    )
    try:
        payload = json.loads(stdout_text.strip().splitlines()[-1])
        if not isinstance(payload, dict):
            raise ValueError("Expected JSON object")
    except (IndexError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("Could not parse kernel VRR log scan output.") from exc
    cleaned: dict[str, Any] = {"saw_caps_line": bool(payload.get("saw_caps_line"))}
    if "replug_detected" in payload:
        cleaned["replug_detected"] = bool(payload.get("replug_detected"))
    if payload.get("restore_failed"):
        cleaned["restore_failed"] = True
    for key in allowed_ints:
        val = payload.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 100000:
            cleaned[key] = val
    return cleaned
