"""Command-line interface for vrr-doctor."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .actions import (
    STATE_ROOT,
    apply_runtime_test,
    build_bazzite_install_plan,
    make_edid_filename,
    prepare_patch_bundle,
    revert_runtime_test,
    run_privileged_probe,
)
from .core import (
    apply_privileged_probe,
    build_sanitized_report,
    scan_connectors,
    scan_system,
)
from .updater import check_for_updates


def _select_connector(name: str | None):
    connectors = scan_connectors()
    if not connectors:
        print("No connected DRM display connectors found.", file=sys.stderr)
        sys.exit(1)
    if name:
        for rep in connectors:
            if name in (rep.short_name, rep.connector):
                return rep
        print(f"Connector {name!r} not found. Connected: {[c.short_name for c in connectors]}", file=sys.stderr)
        sys.exit(1)
    return connectors[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vrr-doctor-cli",
        description="Read-only FreeSync/VRR diagnostics and safe EDID range->flags patcher.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_report = sub.add_parser("report", help="Print a PII-scrubbed markdown diagnostic report.")
    p_report.add_argument("--probe", action="store_true", help="Also run read-only sudo probe for vrr_range and DPCD.")
    p_report.add_argument("--connector", help="Target connector (e.g. DP-1).")

    p_patch = sub.add_parser("patch", help="Save backup + 2-byte patched EDID under ~/.local/state/vrr-doctor/.")
    p_patch.add_argument("--connector", help="Target connector (e.g. DP-1).")

    p_test = sub.add_parser("test", help="Prepare patch and apply RAM-only debugfs edid_override.")
    p_test.add_argument("--connector", help="Target connector (e.g. DP-1).")

    p_rev = sub.add_parser("revert-test", help="Clear RAM-only debugfs edid_override.")
    p_rev.add_argument("--connector", help="Target connector (e.g. DP-1).")

    p_plan = sub.add_parser("install-plan", help="Show persistent install and revert commands without writing files.")
    p_plan.add_argument("--connector", help="Target connector (e.g. DP-1).")

    sub.add_parser("check-update", help="Manually check GitHub for a newer version (read-only).")

    args = parser.parse_args(argv)
    if args.command == "check-update":
        try:
            res = check_for_updates()
        except Exception as exc:
            print(f"Update check failed: {exc}", file=sys.stderr)
            return 1
        print(res.message)
        return 0

    sys_info = scan_system()

    if args.command == "report":
        connectors = [_select_connector(args.connector)] if args.connector else scan_connectors()
        if args.probe:
            for rep in connectors:
                probe = run_privileged_probe(rep, use_pkexec=False)
                apply_privileged_probe(rep, probe)
        print(build_sanitized_report(sys_info, connectors), end="")
        return 0

    rep = _select_connector(args.connector)

    if args.command == "patch":
        bundle_dir, orig_path, patched_path, meta = prepare_patch_bundle(rep)
        print(f"Saved private bundle: {bundle_dir}")
        print(f"  Original backup: {orig_path}")
        print(f"  Patched EDID:    {patched_path}")
        print(
            f"  Exact 2-byte diff: {meta['flags_offset']} {meta['old_flag']}->{meta['new_flag']}, "
            f"0x7f {meta['old_checksum']}->{meta['new_checksum']}"
        )
        return 0

    if args.command == "test":
        bundle_dir, _, patched_path, meta = prepare_patch_bundle(rep)
        print(f"Saved private bundle: {bundle_dir}")
        print(
            f"Applying RAM-only override ({meta['flags_offset']} {meta['old_flag']}->{meta['new_flag']}) "
            f"to {rep.short_name}. Screen may blink briefly."
        )
        apply_runtime_test(rep, patched_path, use_pkexec=False)
        print("Done. Reboot or run `vrr-doctor-cli revert-test` to restore native EDID.")
        return 0

    if args.command == "revert-test":
        revert_runtime_test(rep, use_pkexec=False)
        print(f"Reverted RAM-only override on {rep.short_name}.")
        return 0

    if args.command == "install-plan":
        # Pure read-only preview: does not create a bundle or write any files.
        preview_path = Path(STATE_ROOT) / "<timestamp>" / make_edid_filename(rep)
        plan = build_bazzite_install_plan(sys_info, rep, preview_path)
        print(f"Supported auto-install: {plan['supported']}")
        print(f"Note: {plan['reason']}\n")
        print("Install commands (run `vrr-doctor-cli patch` first to generate the patched file):")
        for line in plan["install_commands"]:
            print(f"  {line}")
        print("\nRevert commands:")
        for line in plan["revert_commands"]:
            print(f"  {line}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
