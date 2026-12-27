# BC250 VRR Diagnostics (`vrr-doctor`)

Read-only FreeSync / VRR diagnostic tool and safe 2-byte EDID `range->flags` patcher for Linux (with a native PyQt6 UI for KDE / Bazzite plus a CLI).

## Why This Exists

Some monitors support FreeSync / Adaptive-Sync cleanly over DisplayPort (`DPCD 0x00007` sets `IGNORE_MSA_TIMING_PARAM=1`), advertise continuous frequencies in EDID 1.4, and even include an AMD FreeSync VSDB — yet Linux reports:

```text
vrr_capable: 0
vrr_range: Min: 0 / Max: 0
```

In many cases, the root cause is a **single byte** in the monitor's Base EDID Display Range Limits (`0xFD`) descriptor:

- Linux `drivers/gpu/drm/drm_edid.c` (`get_monitor_range()`) requires `range->flags == 0x01` (`DRM_EDID_RANGE_LIMITS_ONLY_FLAG`).
- If the monitor sets `range->flags = 0x00` (`Default GTF`), the kernel discards the entire refresh-rate range (`mrange[0-0]`).
- Over native DisplayPort, `amdgpu` relies on `display_info.monitor_range` (or DisplayID Adaptive-Sync tag `0x25`) — not the AMD FreeSync VSDB.

## Bazzite / `rpm-ostree` Initramfs Finding

On Bazzite (`rpm-ostree`), `/usr/local` is a symlink to `../var/usrlocal`, which is **not** populated inside `rpm-ostree`'s `dracut` build sandbox. An EDID placed in `/usr/local/lib/firmware/edid/` will **not** be bundled into the regenerated initramfs.

Placing the patched EDID at **`/etc/firmware/edid/<name>.bin`** with:

- `/etc/dracut.conf.d/vrr-doctor-edid.conf`:
  ```text
  install_items+=" /etc/firmware/edid/<name>.bin "
  ```
- Kernel arguments:
  ```text
  firmware_class.path=/etc/firmware
  drm.edid_firmware=DP-1:edid/<name>.bin
  ```

bundles cleanly into `rpm-ostree`'s initramfs (verifiable with `lsinitrd`) and persists across Bazzite updates.

## Safety & Privacy Guarantees

- **Read-only by default.** No files, debugfs nodes, or kernel arguments are modified unless you explicitly confirm.
- **Strict 2-byte patch preconditions:** Only patches EDID 1.4+ with valid checksums, `CONTINUOUS_FREQ=1`, a valid `0xFD` descriptor with `range->flags == 0x00`, and `max_vfreq - min_vfreq > 10`. Verifies only 2 bytes change (`range->flags` `0x00 → 0x01` and base EDID checksum `0x7F`).
- **Two-step workflow:**
  1. **RAM-only runtime test** via debugfs `edid_override` + `trigger_hotplug` (rebooting always restores stock state).
  2. **Persistent install** on Bazzite / `rpm-ostree` using `/etc/firmware/edid/`, with a preview dialog, private backup, journal, and auto-generated `revert_persistent.sh`.
- **Zero personal data in reports:** Sanitized reports intentionally omit usernames, hostnames, home paths, monitor serial numbers (binary and ASCII `0xFF`), display UUIDs, PCI slot IDs, and raw EDID bytes.
- **Private local backups:** Backups and journals are stored under `~/.local/state/vrr-doctor/` (`chmod 700`) and excluded via `.gitignore`. Never upload raw `.bin` EDID backups publicly.

## Requirements

- Python 3.10+
- `PyQt6` (optional, for GUI; preinstalled on Bazzite KDE)
- `pkexec` (for GUI privileged actions) or `sudo` (for CLI)

## Quick Install (1 Command, App Menu Icon Included)

User-space only — no `sudo` and no `rpm-ostree` changes required:

```bash
git clone https://github.com/mrtsrdrp/bc250-vrr-diagnostics.git && cd bc250-vrr-diagnostics && ./install.sh
```

This adds **vrr-doctor** (with its icon) to your Start Menu / Application Launcher and installs:
- `vrr-doctor` (GUI) and `vrr-doctor-cli` (CLI) in `~/.local/bin/`
- App files in `~/.local/share/vrr-doctor/`
- Icon in `~/.local/share/icons/hicolor/scalable/apps/vrr-doctor.svg`
- Launcher in `~/.local/share/applications/vrr-doctor.desktop`

To uninstall cleanly (leaves any backups and `/etc/firmware/edid/` overrides untouched):

```bash
~/.local/share/vrr-doctor/uninstall.sh
```

## Usage

### GUI (native KDE / Bazzite)
```bash
./run.sh
```

### CLI
```bash
# Read-only sanitized report (no root needed)
python3 -m vrr_doctor.cli report

# Include read-only sudo probe for debugfs vrr_range + DPCD 0x00007
python3 -m vrr_doctor.cli report --probe

# Save backup + 2-byte patched EDID under ~/.local/state/vrr-doctor/
python3 -m vrr_doctor.cli patch

# Apply or revert RAM-only test
python3 -m vrr_doctor.cli test
python3 -m vrr_doctor.cli revert-test

# Print exact persistent install & revert commands (does not run them)
python3 -m vrr_doctor.cli install-plan
```

## Reverting a Persistent Bazzite Install

Run the `revert_persistent.sh` saved inside your `~/.local/state/vrr-doctor/<timestamp>-<connector>/` folder, or pick the previous deployment in GRUB (`sudo rpm-ostree rollback`).

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

All tests use synthetic EDID byte arrays; no real monitor dumps are committed.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

Diagnostics, root-cause analysis, code implementation, unit tests, and the security/privacy audit were built in collaboration with Antigravity (Google DeepMind AI coding assistant).
