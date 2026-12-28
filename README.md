# BC250 VRR Diagnostics

A clean, read-only **FreeSync / VRR diagnostic app and safe 2-byte EDID patcher** for Linux (with a native KDE / Bazzite PyQt6 UI and CLI).

> Built after debugging why a DisplayPort FreeSync monitor showed `vrr_capable: 0` / `Min: 0 / Max: 0` on an AMD BC-250 running Bazzite — it came down to a single EDID byte (`0x00` GTF → `0x01` Range Limits Only) and a Bazzite initramfs path gotcha.
>
> For kernel/EDID internals, DPCD checks, and manual instructions, see **[TECHNICAL.md](TECHNICAL.md)**.

---

## Quick Install (1 Command)

User-space only — **no `sudo`** and **no `rpm-ostree` changes**:

```bash
git clone https://github.com/mrtsrdrp/bc250-vrr-diagnostics.git && cd bc250-vrr-diagnostics && ./install.sh
```

Then open **BC250 VRR Diagnostics** from your Start Menu (**Settings**), or run:
- `vrr-doctor` — launch the GUI
- `vrr-doctor-cli report` — print a sanitized diagnostic report

---

## What It Does

1. **Inspects every layer read-only** — connection type, EDID range limits & flags, DRM `vrr_capable`, HDR/color depth, and KDE Plasma Adaptive Sync policy. Optional **Deep Probe** checks `debugfs vrr_range` and live DisplayPort DPCD.
2. **Explains every button** — click the **`i`** icon next to any button for a plain-English summary of what it reads/changes, whether it needs a password, and how to revert.
3. **Safe 2-step fix (only when your EDID matches the exact bug):**
   - **Step 1 — Test Fix (RAM-only):** temporary override lost on reboot; instant **Revert RAM Test** button.
   - **Step 2 — Install Permanently…:** Bazzite / `rpm-ostree` install via `/etc/firmware/edid/` (survives updates), with preview dialog, private backup, journal, and auto-generated `revert_persistent.sh`.
4. **Manual Update Check** — click **Check for Updates** whenever you want (never runs automatically in the background).

---

## Privacy & Safety

- **Read-only by default** — nothing changes until you explicitly confirm.
- **Zero personal data in reports** — serial numbers, usernames, hostnames, home paths, display UUIDs, PCI slots, raw cmdline values, and raw EDID bytes are excluded.
- **No silent telemetry or auto-updates** — network access only happens when you click **Check for Updates**.
- Backups are stored privately under `~/.local/state/vrr-doctor/` (`chmod 700`) and ignored by git.

---

## Uninstall

Removes the app, launchers, and icons (leaves any backups and `/etc/firmware/edid/` overrides untouched):

```bash
~/.local/share/vrr-doctor/uninstall.sh
```

To also revert a persistent EDID override, see **[TECHNICAL.md](TECHNICAL.md#4-reverting-a-persistent-install)**.

---

## Feedback / Report an Unsupported Setup

If the app reports **CHECK NEEDED** (couldn't fix your setup automatically), click **Copy & Report on GitHub** or **Copy & Open Reddit Thread** right inside the app, or share your sanitized report directly:

- **GitHub Issue form:** [Report a diagnostic result](https://github.com/mrtsrdrp/bc250-vrr-diagnostics/issues/new?template=diagnostic-report.yml)
- **Reddit thread (`r/BC250Gaming`):** [My fix for missing VRR on my BC250 (Bazzite)](https://www.reddit.com/r/BC250Gaming/comments/1yvkmz9/my_fix_for_missing_vrr_on_my_bc250_bazzite/)

No email address or account telemetry is used — those buttons simply copy the sanitized markdown report to your clipboard and open your browser so you can review it before posting. **Please do not upload raw EDID `.bin` dumps.**

---

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

Diagnostics, root-cause analysis, code implementation, unit tests, and the security/privacy audits were built in collaboration with Antigravity (Google DeepMind AI coding assistant).
