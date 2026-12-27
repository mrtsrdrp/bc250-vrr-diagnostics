"""Native KDE/Bazzite PyQt6 UI for vrr-doctor."""

from __future__ import annotations

import html
import subprocess
import sys
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .actions import (
    apply_bazzite_persistent,
    apply_runtime_test,
    build_bazzite_install_plan,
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

_LEVEL_COLORS = {
    "ok": "#2e7d32",
    "warn": "#b26a00",
    "error": "#c62828",
    "info": "#1565c0",
}
_LEVEL_BADGE = {
    "ok": "OK",
    "warn": "WARN",
    "error": "ISSUE",
    "info": "INFO",
}


def _format_exc(exc: Exception) -> str:
    if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
        return f"{exc}\n\n{exc.stderr.strip()}"
    return str(exc)


class VrrDoctorWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"vrr-doctor v{__version__}")
        self.resize(820, 680)

        self.sys_info: Optional[SystemInfo] = None
        self.connectors: list[ConnectorReport] = []
        # Keyed by connector name (e.g. "card1-DP-1") to prevent cross-monitor mix-ups
        self.bundles: dict[str, tuple[Path, Path]] = {}

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setSpacing(10)

        header = QLabel("<b>FreeSync / VRR Diagnostics &amp; Safe EDID Patcher</b>")
        header.setTextFormat(Qt.TextFormat.RichText)
        sub = QLabel(
            "Read-only by default. Nothing is modified until you confirm. "
            "Diagnostic reports scrub serials, usernames, hostnames, and UUIDs."
        )
        sub.setWordWrap(True)
        layout.addWidget(header)
        layout.addWidget(sub)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("Display:"))
        self.conn_combo = QComboBox()
        self.conn_combo.currentIndexChanged.connect(self._render_selected)
        top_row.addWidget(self.conn_combo, 1)

        self.btn_refresh = QPushButton("Rescan (Read-Only)")
        self.btn_refresh.clicked.connect(self.refresh)
        top_row.addWidget(self.btn_refresh)

        self.btn_probe = QPushButton("Deep Probe DPCD/debugfs (pkexec)")
        self.btn_probe.clicked.connect(self.deep_probe)
        top_row.addWidget(self.btn_probe)
        layout.addLayout(top_row)

        self.summary_view = QTextBrowser()
        self.summary_view.setOpenExternalLinks(False)
        layout.addWidget(self.summary_view, 3)

        self.report_box = QPlainTextEdit()
        self.report_box.setReadOnly(True)
        mono = QFont("monospace")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.report_box.setFont(mono)
        layout.addWidget(QLabel("Sanitized Diagnostic Report (safe to share publicly):"))
        layout.addWidget(self.report_box, 2)

        btn_row1 = QHBoxLayout()
        self.btn_copy = QPushButton("Copy Sanitized Report")
        self.btn_copy.clicked.connect(self.copy_report)
        btn_row1.addWidget(self.btn_copy)

        self.btn_test = QPushButton("Step 1: Test Fix (RAM-Only)")
        self.btn_test.clicked.connect(self.test_runtime_fix)
        btn_row1.addWidget(self.btn_test)

        self.btn_revert = QPushButton("Revert RAM Test")
        self.btn_revert.clicked.connect(self.revert_test)
        btn_row1.addWidget(self.btn_revert)

        self.btn_persist = QPushButton("Step 2: Install Permanently…")
        self.btn_persist.clicked.connect(self.install_persistent)
        btn_row1.addWidget(self.btn_persist)
        layout.addLayout(btn_row1)

        self.status_label = QLabel("")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.setCentralWidget(root)
        self.refresh()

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
                label += f" — {rep.edid.manufacturer} {rep.edid.model_name}"
            self.conn_combo.addItem(label)
            if rep.connector == prev_conn:
                restore_idx = i
        if self.connectors:
            self.conn_combo.setCurrentIndex(restore_idx)
        self.conn_combo.blockSignals(False)
        self._render_selected()
        self.status_label.setText(f"Scanned {len(self.connectors)} connected display(s) read-only.")

    def _render_selected(self) -> None:
        rep = self._current_connector()
        if not self.sys_info or not rep:
            self.summary_view.setHtml("<p>No connected DRM display found.</p>")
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
        # Keep Step 2 enabled after Step 1 succeeded on this connector!
        self.btn_persist.setEnabled(patchable or has_bundle)

        rows = []
        for level, msg in rep.findings:
            color = _LEVEL_COLORS.get(level, "#444")
            badge = _LEVEL_BADGE.get(level, level.upper())
            safe_msg = html.escape(msg)
            rows.append(
                f'<tr><td style="color:{color};font-weight:bold;padding:3px 8px 3px 0;">[{badge}]</td>'
                f'<td style="padding:3px 0;">{safe_msg}</td></tr>'
            )
        patch_note = rep.edid.patch_reason if rep.edid else "EDID unavailable."
        safe_patch_note = html.escape(patch_note)

        body = (
            f"<h3>{html.escape(rep.short_name)} — DRM vrr_capable: {html.escape(str(rep.vrr_capable))}</h3>"
            f"<table>{''.join(rows)}</table>"
            f"<p><b>Patch status:</b> {safe_patch_note}</p>"
        )
        self.summary_view.setHtml(body)
        self.report_box.setPlainText(build_sanitized_report(self.sys_info, [rep]))

    def copy_report(self) -> None:
        QApplication.clipboard().setText(self.report_box.toPlainText())
        self.status_label.setText("Copied sanitized report to clipboard (no serials/paths/usernames included).")

    def deep_probe(self) -> None:
        rep = self._current_connector()
        if not rep:
            return
        try:
            probe = run_privileged_probe(rep, use_pkexec=True)
            apply_privileged_probe(rep, probe)
            self._render_selected()
            self.status_label.setText("Read-only DPCD/debugfs probe complete.")
        except Exception as exc:
            QMessageBox.warning(self, "Deep Probe Failed", _format_exc(exc))

    def test_runtime_fix(self) -> None:
        rep = self._current_connector()
        if not rep or not rep.edid or not rep.edid.patchable_range_flag:
            return
        try:
            # Preview purely in memory first — write NOTHING if user cancels!
            raw = Path(rep.edid_path).read_bytes()
            _, meta = patch_edid_range_flag(raw)
        except Exception as exc:
            QMessageBox.critical(self, "Patch Validation Failed", _format_exc(exc))
            return

        confirm = QMessageBox.question(
            self,
            "Confirm RAM-Only Test",
            "This will save a private backup + patched EDID under ~/.local/state/vrr-doctor/ "
            "and apply a temporary debugfs override.\n\n"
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
            self.status_label.setText(
                f"RAM-only override applied on {rep.short_name}. "
                "Check System Settings -> Display & Monitor for Adaptive Sync and test in a game."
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
            self.status_label.setText(f"Reverted RAM-only override on {rep.short_name}.")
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
            from .actions import STATE_ROOT, make_edid_filename

            preview_path = bundle[1] if bundle else Path(STATE_ROOT) / "<timestamp>" / make_edid_filename(rep)
            plan = build_bazzite_install_plan(self.sys_info, rep, preview_path)
        except Exception as exc:
            QMessageBox.critical(self, "Install Plan Failed", _format_exc(exc))
            return

        if not plan["supported"]:
            QMessageBox.information(
                self,
                "Manual Install Needed",
                f"{plan['reason']}\n\nUse `vrr-doctor patch` or Step 1 first to generate a patched EDID.",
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
            self.status_label.setText("Persistent install staged. Reboot to verify before deleting any backup.")
        except Exception as exc:
            QMessageBox.critical(self, "Persistent Install Failed", _format_exc(exc))


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("vrr-doctor")
    win = VrrDoctorWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
