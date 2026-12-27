"""Modern native KDE/Bazzite PyQt6 UI for BC250 VRR Diagnostics."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtGui import QFont, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .actions import (
    STATE_ROOT,
    apply_bazzite_persistent,
    apply_runtime_test,
    build_bazzite_install_plan,
    make_edid_filename,
    prepare_patch_bundle,
    revert_runtime_test,
    run_privileged_probe,
)
from .core import (
    ConnectorReport,
    SystemInfo,
    apply_privileged_probe,
    build_sanitized_report,
    patch_edid_range_flag,
    scan_connectors,
    scan_system,
)
from .updater import check_for_updates, perform_user_space_update

APP_DISPLAY_NAME = "BC250 VRR Diagnostics"

_LEVEL_STYLE = {
    "ok": ("#22c55e", "OK", "rgba(34, 197, 94, 0.14)"),
    "warn": ("#f59e0b", "WARN", "rgba(245, 158, 11, 0.14)"),
    "error": ("#ef4444", "ISSUE", "rgba(239, 68, 68, 0.14)"),
    "info": ("#38bdf8", "INFO", "rgba(56, 189, 248, 0.14)"),
}

_STYLESHEET = """
QFrame#HeroCard, QFrame#SectionCard, QFrame#FindingCard, QFrame#StatTile, QFrame#PrivacyBanner {
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-radius: 10px;
    background-color: rgba(148, 163, 184, 0.08);
}
QFrame#PrivacyBanner {
    border: 1px solid rgba(45, 212, 191, 0.40);
    background-color: rgba(45, 212, 191, 0.10);
}
QPushButton#PrimaryBtn {
    background-color: #0d9488;
    color: #ffffff;
    border: none;
    border-radius: 7px;
    padding: 8px 16px;
    font-weight: 600;
}
QPushButton#PrimaryBtn:hover {
    background-color: #0f766e;
}
QPushButton#PrimaryBtn:disabled {
    background-color: rgba(148, 163, 184, 0.25);
    color: rgba(148, 163, 184, 0.85);
}
QPushButton#SecondaryBtn {
    border: 1px solid rgba(148, 163, 184, 0.35);
    border-radius: 7px;
    padding: 7px 14px;
}
QPushButton#SecondaryBtn:hover {
    background-color: rgba(148, 163, 184, 0.14);
}
QPushButton#SecondaryBtn:disabled {
    color: rgba(148, 163, 184, 0.45);
    border-color: rgba(148, 163, 184, 0.18);
}
QTabWidget::pane {
    border: none;
    margin-top: 6px;
}
QTabBar::tab {
    padding: 8px 18px;
    border: none;
    border-bottom: 2px solid transparent;
    font-weight: 600;
}
QTabBar::tab:selected {
    border-bottom: 2px solid #14b8a6;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea > QWidget > QWidget {
    background: transparent;
}
QPlainTextEdit#ReportBox {
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-radius: 10px;
    padding: 10px;
    background-color: rgba(15, 23, 42, 0.18);
}
"""


def _format_exc(exc: Exception) -> str:
    if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
        return f"{exc}\n\n{exc.stderr.strip()}"
    return str(exc)


def _find_app_icon() -> QIcon:
    here = Path(__file__).resolve().parent.parent
    candidates = [
        here / "assets" / "vrr-doctor.svg",
        Path.home() / ".local" / "share" / "icons" / "hicolor" / "256x256" / "apps" / "bc250-vrr-diagnostics.png",
        Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps" / "bc250-vrr-diagnostics.svg",
    ]
    for p in candidates:
        if p.is_file():
            return QIcon(str(p))
    return QIcon.fromTheme("bc250-vrr-diagnostics")


def _make_stat_tile(title: str, value: str) -> QFrame:
    tile = QFrame()
    tile.setObjectName("StatTile")
    tile.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
    lay = QVBoxLayout(tile)
    lay.setContentsMargins(12, 8, 12, 8)
    lay.setSpacing(2)
    lbl_t = QLabel(title.upper())
    lbl_t.setStyleSheet("font-size: 10px; letter-spacing: 0.6px; color: #94a3b8;")
    lbl_v = QLabel(value)
    lbl_v.setTextFormat(Qt.TextFormat.PlainText)
    lbl_v.setStyleSheet("font-size: 13px; font-weight: 700;")
    lay.addWidget(lbl_t)
    lay.addWidget(lbl_v)
    return tile


def _make_finding_card(level: str, message: str) -> QFrame:
    color, badge_text, bg = _LEVEL_STYLE.get(level, ("#94a3b8", level.upper(), "rgba(148,163,184,0.12)"))
    card = QFrame()
    card.setObjectName("FindingCard")
    lay = QHBoxLayout(card)
    lay.setContentsMargins(12, 9, 12, 9)
    lay.setSpacing(10)

    badge = QLabel(badge_text)
    badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
    badge.setFixedWidth(56)
    badge.setStyleSheet(
        f"color: {color}; background-color: {bg}; border: 1px solid {color}; "
        "border-radius: 5px; padding: 2px 4px; font-size: 10px; font-weight: 700;"
    )
    msg_lbl = QLabel(message)
    msg_lbl.setTextFormat(Qt.TextFormat.PlainText)
    msg_lbl.setWordWrap(True)
    msg_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

    lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
    lay.addWidget(msg_lbl, 1)
    return card


class VrrDoctorWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_DISPLAY_NAME}  v{__version__}")
        self.setMinimumSize(780, 620)
        self.resize(900, 720)
        self.app_icon = _find_app_icon()
        if not self.app_icon.isNull():
            self.setWindowIcon(self.app_icon)

        self.sys_info: Optional[SystemInfo] = None
        self.connectors: list[ConnectorReport] = []
        # Keyed by connector name (e.g. "card1-DP-1") to prevent cross-monitor mix-ups
        self.bundles: dict[str, tuple[Path, Path]] = {}

        root = QWidget()
        root.setStyleSheet(_STYLESHEET)
        main_lay = QVBoxLayout(root)
        main_lay.setContentsMargins(16, 16, 16, 12)
        main_lay.setSpacing(12)

        # --- Hero Header Card ---
        hero = QFrame()
        hero.setObjectName("HeroCard")
        hero_lay = QHBoxLayout(hero)
        hero_lay.setContentsMargins(16, 14, 16, 14)
        hero_lay.setSpacing(14)

        icon_lbl = QLabel()
        if not self.app_icon.isNull():
            icon_lbl.setPixmap(self.app_icon.pixmap(QSize(52, 52)))
        hero_lay.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_lbl = QLabel(APP_DISPLAY_NAME)
        title_lbl.setStyleSheet("font-size: 19px; font-weight: 700;")
        subtitle_lbl = QLabel(
            "Read-only FreeSync / VRR inspector and safe 2-byte EDID range-flag patcher"
        )
        subtitle_lbl.setStyleSheet("font-size: 12px; color: #94a3b8;")
        title_col.addWidget(title_lbl)
        title_col.addWidget(subtitle_lbl)
        hero_lay.addLayout(title_col, 1)

        self.status_pill = QLabel("SCANNING")
        self.status_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_pill.setMinimumWidth(128)
        hero_lay.addWidget(self.status_pill, 0, Qt.AlignmentFlag.AlignVCenter)
        main_lay.addWidget(hero)

        # --- Display selector & probe toolbar ---
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        lbl_disp = QLabel("Display:")
        lbl_disp.setStyleSheet("font-weight: 600;")
        toolbar.addWidget(lbl_disp)
        self.conn_combo = QComboBox()
        self.conn_combo.currentIndexChanged.connect(self._render_selected)
        toolbar.addWidget(self.conn_combo, 1)

        self.btn_refresh = QPushButton("Rescan")
        self.btn_refresh.setObjectName("SecondaryBtn")
        self.btn_refresh.clicked.connect(self.refresh)
        toolbar.addWidget(self.btn_refresh)

        self.btn_probe = QPushButton("Deep Probe DPCD / debugfs")
        self.btn_probe.setObjectName("SecondaryBtn")
        self.btn_probe.setToolTip("Runs a read-only pkexec check for DPCD 0x00007 and debugfs vrr_range")
        self.btn_probe.clicked.connect(self.deep_probe)
        toolbar.addWidget(self.btn_probe)

        self.btn_update = QPushButton("Check for Updates")
        self.btn_update.setObjectName("SecondaryBtn")
        self.btn_update.setToolTip("Manual HTTPS check against GitHub (never runs automatically)")
        self.btn_update.clicked.connect(self.check_updates)
        toolbar.addWidget(self.btn_update)
        main_lay.addLayout(toolbar)

        # --- Tabs ---
        self.tabs = QTabWidget()

        # Tab 1: Overview & Fix
        tab_overview = QWidget()
        ov_lay = QVBoxLayout(tab_overview)
        ov_lay.setContentsMargins(0, 6, 0, 0)
        ov_lay.setSpacing(10)

        self.stats_row = QHBoxLayout()
        self.stats_row.setSpacing(8)
        ov_lay.addLayout(self.stats_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        self.findings_container = QWidget()
        self.findings_lay = QVBoxLayout(self.findings_container)
        self.findings_lay.setContentsMargins(0, 2, 4, 2)
        self.findings_lay.setSpacing(7)
        scroll.setWidget(self.findings_container)
        ov_lay.addWidget(scroll, 1)

        # Action Card
        action_card = QFrame()
        action_card.setObjectName("SectionCard")
        act_lay = QVBoxLayout(action_card)
        act_lay.setContentsMargins(14, 12, 14, 12)
        act_lay.setSpacing(8)

        self.patch_status_lbl = QLabel("")
        self.patch_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.patch_status_lbl.setWordWrap(True)
        self.patch_status_lbl.setStyleSheet("font-size: 12px;")
        act_lay.addWidget(self.patch_status_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_test = QPushButton("Step 1: Test Fix (RAM-Only)")
        self.btn_test.setObjectName("PrimaryBtn")
        self.btn_test.clicked.connect(self.test_runtime_fix)
        btn_row.addWidget(self.btn_test)

        self.btn_revert = QPushButton("Revert RAM Test")
        self.btn_revert.setObjectName("SecondaryBtn")
        self.btn_revert.clicked.connect(self.revert_test)
        btn_row.addWidget(self.btn_revert)

        btn_row.addStretch(1)

        self.btn_persist = QPushButton("Step 2: Install Permanently…")
        self.btn_persist.setObjectName("SecondaryBtn")
        self.btn_persist.clicked.connect(self.install_persistent)
        btn_row.addWidget(self.btn_persist)
        act_lay.addLayout(btn_row)
        ov_lay.addWidget(action_card)

        self.tabs.addTab(tab_overview, "Overview && Fix")

        # Tab 2: Shareable Report
        tab_report = QWidget()
        rep_lay = QVBoxLayout(tab_report)
        rep_lay.setContentsMargins(0, 6, 0, 0)
        rep_lay.setSpacing(10)

        banner = QFrame()
        banner.setObjectName("PrivacyBanner")
        b_lay = QHBoxLayout(banner)
        b_lay.setContentsMargins(12, 9, 12, 9)
        b_lbl = QLabel(
            "<b>Privacy protected:</b> Serial numbers, usernames, hostnames, home paths, "
            "display UUIDs, PCI slots, and raw EDID bytes are stripped from this report."
        )
        b_lbl.setTextFormat(Qt.TextFormat.RichText)
        b_lbl.setWordWrap(True)
        b_lay.addWidget(b_lbl, 1)
        self.btn_copy = QPushButton("Copy Report")
        self.btn_copy.setObjectName("PrimaryBtn")
        self.btn_copy.clicked.connect(self.copy_report)
        b_lay.addWidget(self.btn_copy)
        rep_lay.addWidget(banner)

        self.report_box = QPlainTextEdit()
        self.report_box.setObjectName("ReportBox")
        self.report_box.setReadOnly(True)
        mono = QFont("monospace")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.report_box.setFont(mono)
        rep_lay.addWidget(self.report_box, 1)

        self.tabs.addTab(tab_report, "Shareable Report")
        main_lay.addWidget(self.tabs, 1)

        self.setCentralWidget(root)
        self.statusBar().showMessage("Ready — read-only scan only.")
        self.refresh()

    def _clear_layout(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    def _set_pill(self, text: str, color: str, bg: str) -> None:
        self.status_pill.setText(text)
        self.status_pill.setStyleSheet(
            f"color: {color}; background-color: {bg}; border: 1px solid {color}; "
            "border-radius: 13px; padding: 5px 12px; font-size: 11px; font-weight: 700;"
        )

    def _current_connector(self) -> Optional[ConnectorReport]:
        idx = self.conn_combo.currentIndex()
        if 0 <= idx < len(self.connectors):
            return self.connectors[idx]
        return None

    def refresh(self) -> None:
        prev_conn = self._current_connector().connector if self._current_connector() else None
        self.sys_info = scan_system()
        self.connectors = scan_connectors()
        self.conn_combo.blockSignals(True)
        self.conn_combo.clear()
        restore_idx = 0
        for i, rep in enumerate(self.connectors):
            label = rep.short_name
            if rep.edid:
                label += f"  —  {rep.edid.manufacturer} {rep.edid.model_name}"
            self.conn_combo.addItem(label)
            if rep.connector == prev_conn:
                restore_idx = i
        if self.connectors:
            self.conn_combo.setCurrentIndex(restore_idx)
        self.conn_combo.blockSignals(False)
        self._render_selected()
        self.statusBar().showMessage(f"Scanned {len(self.connectors)} connected display(s) read-only.")

    def _render_selected(self) -> None:
        self._clear_layout(self.stats_row)
        self._clear_layout(self.findings_lay)

        rep = self._current_connector()
        if not self.sys_info or not rep:
            self._set_pill("NO DISPLAY", "#94a3b8", "rgba(148,163,184,0.14)")
            self.patch_status_lbl.setText("No connected DRM display found.")
            self.report_box.setPlainText("")
            self.btn_probe.setEnabled(False)
            self.btn_test.setEnabled(False)
            self.btn_revert.setEnabled(False)
            self.btn_persist.setEnabled(False)
            return

        self.btn_probe.setEnabled(True)
        patchable = bool(rep.edid and rep.edid.patchable_range_flag)
        has_bundle = rep.connector in self.bundles
        self.btn_test.setEnabled(patchable)
        self.btn_revert.setEnabled(True)
        self.btn_persist.setEnabled(patchable or has_bundle)

        if rep.vrr_capable == 1:
            self._set_pill("VRR CAPABLE", "#22c55e", "rgba(34, 197, 94, 0.16)")
        elif patchable:
            self._set_pill("FIX AVAILABLE", "#f59e0b", "rgba(245, 158, 11, 0.16)")
        else:
            self._set_pill("CHECK NEEDED", "#ef4444", "rgba(239, 68, 68, 0.16)")

        # Stat tiles
        range_str = "n/a"
        flag_str = "n/a"
        if rep.edid and rep.edid.range_desc:
            rd = rep.edid.range_desc
            range_str = f"{rd.min_vfreq}–{rd.max_vfreq} Hz"
            flag_str = f"0x{rd.flags:02x}"
        color_str = f"{rep.max_bpc}-bit" if rep.max_bpc else "auto"
        if rep.hdr_metadata_active:
            color_str += " HDR"

        self.stats_row.addWidget(_make_stat_tile("Connection", f"{rep.short_name} ({rep.subconnector or '?'})"))
        self.stats_row.addWidget(_make_stat_tile("DRM VRR", "Capable (1)" if rep.vrr_capable == 1 else f"Incapable ({rep.vrr_capable})"))
        self.stats_row.addWidget(_make_stat_tile("EDID Range", range_str))
        self.stats_row.addWidget(_make_stat_tile("Range Flag", flag_str))
        self.stats_row.addWidget(_make_stat_tile("Color / HDR", color_str))

        for level, msg in rep.findings:
            self.findings_lay.addWidget(_make_finding_card(level, msg))
        self.findings_lay.addStretch(1)

        patch_note = rep.edid.patch_reason if rep.edid else "EDID unavailable."
        self.patch_status_lbl.setText(patch_note)
        self.report_box.setPlainText(build_sanitized_report(self.sys_info, [rep]))

    def copy_report(self) -> None:
        QApplication.clipboard().setText(self.report_box.toPlainText())
        self.statusBar().showMessage("Copied sanitized report to clipboard (no serials/paths/usernames).")

    def check_updates(self) -> None:
        self.btn_update.setEnabled(False)
        self.statusBar().showMessage("Checking GitHub for updates (manual request)...")
        QApplication.processEvents()
        try:
            result = check_for_updates()
        except Exception as exc:
            self.statusBar().showMessage("Update check failed.")
            QMessageBox.warning(self, "Update Check Failed", _format_exc(exc))
            self.btn_update.setEnabled(True)
            return

        if not result.update_available:
            self.statusBar().showMessage(result.message)
            QMessageBox.information(self, "Up to Date", result.message)
            self.btn_update.setEnabled(True)
            return

        confirm = QMessageBox.question(
            self,
            "Update Available",
            f"{result.message}\n\n"
            f"Target ref: {result.target_ref}\n"
            "This clones from GitHub into a temporary directory "
            "and runs user-space install.sh (no sudo, backups and /etc/firmware/edid/ untouched).",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            self.statusBar().showMessage(f"Update skipped (v{result.latest_version} available).")
            self.btn_update.setEnabled(True)
            return

        try:
            self.statusBar().showMessage("Downloading and installing update...")
            QApplication.processEvents()
            output = perform_user_space_update(target_ref=result.target_ref)
            self.statusBar().showMessage(
                f"Updated to v{result.latest_version}. Restart the app to load the new version."
            )
            QMessageBox.information(
                self,
                "Update Complete",
                f"Updated to v{result.latest_version}. Please close and reopen {APP_DISPLAY_NAME}.\n\n{output}",
            )
        except Exception as exc:
            self.statusBar().showMessage("Update failed.")
            QMessageBox.critical(self, "Update Failed", _format_exc(exc))
        finally:
            self.btn_update.setEnabled(True)

    def deep_probe(self) -> None:
        rep = self._current_connector()
        if not rep:
            return
        try:
            probe = run_privileged_probe(rep, use_pkexec=True)
            apply_privileged_probe(rep, probe)
            self._render_selected()
            self.statusBar().showMessage("Read-only DPCD / debugfs probe complete.")
        except Exception as exc:
            QMessageBox.warning(self, "Deep Probe Failed", _format_exc(exc))

    def test_runtime_fix(self) -> None:
        rep = self._current_connector()
        if not rep or not rep.edid or not rep.edid.patchable_range_flag:
            return
        try:
            raw = Path(rep.edid_path).read_bytes()
            _, meta = patch_edid_range_flag(raw)
        except Exception as exc:
            QMessageBox.critical(self, "Patch Validation Failed", _format_exc(exc))
            return

        confirm = QMessageBox.question(
            self,
            "Confirm RAM-Only Test",
            "This saves a private backup + patched EDID under ~/.local/state/vrr-doctor/ "
            "and applies a temporary debugfs override.\n\n"
            f"Connector: {rep.short_name}\n"
            f"Exact 2-byte diff: {meta['flags_offset']} {meta['old_flag']} -> {meta['new_flag']}, "
            f"0x7f {meta['old_checksum']} -> {meta['new_checksum']}\n\n"
            "Nothing is saved to boot/firmware. Your screen will blink once.\n"
            "If anything goes wrong, rebooting restores stock state immediately.\n\n"
            "Proceed?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        try:
            bundle_dir, _, patched_path, _ = prepare_patch_bundle(rep)
            apply_runtime_test(rep, patched_path, use_pkexec=True)
            self.bundles[rep.connector] = (bundle_dir, patched_path)
            self.refresh()
            self.statusBar().showMessage(
                f"RAM-only override applied on {rep.short_name}. "
                "Enable Adaptive Sync in Display Settings and test in a game."
            )
        except Exception as exc:
            QMessageBox.critical(self, "Runtime Test Failed", _format_exc(exc))

    def revert_test(self) -> None:
        rep = self._current_connector()
        if not rep:
            return
        try:
            revert_runtime_test(rep, use_pkexec=True)
            self.bundles.pop(rep.connector, None)
            self.refresh()
            self.statusBar().showMessage(f"Reverted RAM-only override on {rep.short_name}.")
        except Exception as exc:
            QMessageBox.critical(self, "Revert Failed", _format_exc(exc))

    def install_persistent(self) -> None:
        rep = self._current_connector()
        if not rep or not self.sys_info:
            return
        bundle = self.bundles.get(rep.connector)
        if not bundle and not (rep.edid and rep.edid.patchable_range_flag):
            return
        try:
            preview_path = bundle[1] if bundle else Path(STATE_ROOT) / "<timestamp>" / make_edid_filename(rep)
            plan = build_bazzite_install_plan(self.sys_info, rep, preview_path)
        except Exception as exc:
            QMessageBox.critical(self, "Install Plan Failed", _format_exc(exc))
            return

        if not plan["supported"]:
            QMessageBox.information(
                self,
                "Manual Install Needed",
                f"{plan['reason']}\n\nUse `vrr-doctor-cli patch` or Step 1 first to generate a patched EDID.",
            )
            return

        preview = (
            f"Exact persistent changes for {rep.short_name} (Bazzite / rpm-ostree):\n\n"
            + "\n".join(f"• {c}" for c in plan["install_commands"])
            + "\n\nNote: "
            + plan["reason"]
            + "\n\nYour previous GRUB deployment remains intact as a fallback.\n"
            "A revert script will be saved in your private backup folder.\n\n"
            "Apply these persistent changes now?"
        )
        confirm = QMessageBox.question(self, "Confirm Persistent Install", preview)
        if confirm != QMessageBox.StandardButton.Yes:
            return

        try:
            if not bundle:
                bundle_dir, _, patched_path, _ = prepare_patch_bundle(rep)
                bundle = (bundle_dir, patched_path)
                self.bundles[rep.connector] = bundle
            bundle_dir, patched_path = bundle
            output = apply_bazzite_persistent(
                self.sys_info, rep, patched_path, bundle_dir, use_pkexec=True
            )
            QMessageBox.information(self, "Persistent Install Result", output)
            self.statusBar().showMessage("Persistent install staged. Reboot to verify before deleting any backup.")
        except Exception as exc:
            QMessageBox.critical(self, "Persistent Install Failed", _format_exc(exc))


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("bc250-vrr-diagnostics")
    app.setApplicationDisplayName(APP_DISPLAY_NAME)
    app.setDesktopFileName("bc250-vrr-diagnostics")
    icon = _find_app_icon()
    if not icon.isNull():
        app.setWindowIcon(icon)
    win = VrrDoctorWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
