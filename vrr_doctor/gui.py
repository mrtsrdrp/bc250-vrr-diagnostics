"""Modern native KDE/Bazzite PyQt6 UI for BC250 VRR Diagnostics."""

from __future__ import annotations

import html
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Optional

from PyQt6.QtCore import QObject, QProcess, QSize, QThread, QTimer, QUrl, Qt, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QFont, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPlainTextEdit,
    QProgressBar,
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
    capture_kernel_vrr_log,
    make_edid_filename,
    prepare_patch_bundle,
    revert_runtime_test,
    run_privileged_probe,
)
from .core import (
    ConnectorReport,
    OverviewItem,
    PipelineNode,
    SystemInfo,
    apply_kernel_vrr_log,
    apply_privileged_probe,
    build_overview_items,
    build_pipeline_nodes,
    build_sanitized_report,
    carry_forward_probe,
    patch_edid_range_flag,
    scan_connectors,
    scan_system,
)
from .updater import check_for_updates, perform_user_space_update

APP_DISPLAY_NAME = "BC250 VRR Diagnostics"
GITHUB_ISSUE_URL = (
    "https://github.com/mrtsrdrp/bc250-vrr-diagnostics/issues/new"
    "?template=diagnostic-report.yml"
)
REDDIT_THREAD_URL = (
    "https://www.reddit.com/r/BC250Gaming/comments/1yvkmz9/"
    "my_fix_for_missing_vrr_on_my_bc250_bazzite/"
)
_ALLOWED_FEEDBACK_HOSTS = frozenset({"github.com", "www.reddit.com"})

_LEVEL_STYLE = {
    "ok": ("#22c55e", "OK", "rgba(34, 197, 94, 0.14)"),
    "warn": ("#f59e0b", "WARN", "rgba(245, 158, 11, 0.14)"),
    "error": ("#ef4444", "ISSUE", "rgba(239, 68, 68, 0.14)"),
    "info": ("#38bdf8", "INFO", "rgba(56, 189, 248, 0.14)"),
    "pending": ("#94a3b8", "—", "rgba(148, 163, 184, 0.12)"),
}

_DIALOG_BADGE = {
    "info": ("#38bdf8", "i", "rgba(56, 189, 248, 0.14)"),
    "success": ("#22c55e", "✓", "rgba(34, 197, 94, 0.14)"),
    "update": ("#14b8a6", "↑", "rgba(20, 184, 166, 0.14)"),
    "question": ("#f59e0b", "?", "rgba(245, 158, 11, 0.14)"),
    "warning": ("#f59e0b", "!", "rgba(245, 158, 11, 0.14)"),
    "error": ("#ef4444", "×", "rgba(239, 68, 68, 0.14)"),
}

# Consistent check-source accents linking toolbar buttons -> section headers -> Hero pipeline chips
_SOURCE_COLOR = {
    "auto": "#14b8a6",   # teal: Automatic / read-only on launch (no password)
    "probe": "#38bdf8",  # sky: Deep Probe (root read-only)
    "log": "#a78bfa",    # violet: Live VRR Log (replug capture)
}

_NODE_STATUS_STYLE = {
    "ok": ("#22c55e", "rgba(34, 197, 94, 0.14)"),
    "warn": ("#f59e0b", "rgba(245, 158, 11, 0.14)"),
    "error": ("#ef4444", "rgba(239, 68, 68, 0.14)"),
    "na": ("#94a3b8", "rgba(148, 163, 184, 0.12)"),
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
QFrame#HelpBanner {
    border: 1px solid rgba(245, 158, 11, 0.45);
    border-radius: 10px;
    background-color: rgba(245, 158, 11, 0.10);
}
QFrame#ProgressBanner {
    border: 1px solid rgba(56, 189, 248, 0.40);
    border-radius: 10px;
    background-color: rgba(56, 189, 248, 0.10);
}
QProgressBar#TaskProgress {
    border: none;
    border-radius: 3px;
    background-color: rgba(148, 163, 184, 0.22);
    max-height: 6px;
    min-height: 6px;
}
QProgressBar#TaskProgress::chunk {
    border-radius: 3px;
    background-color: #14b8a6;
}
QPushButton#PrimaryBtn {
    background-color: #0d9488;
    color: #ffffff;
    border: none;
    border-radius: 7px;
    padding: 6px 13px;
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
    padding: 5px 12px;
}
QPushButton#SecondaryBtn:hover {
    background-color: rgba(148, 163, 184, 0.14);
}
QPushButton#SecondaryBtn:disabled {
    color: rgba(148, 163, 184, 0.45);
    border-color: rgba(148, 163, 184, 0.18);
}
QPushButton#SecondaryBtn[source="auto"] {
    border-left: 3px solid #14b8a6;
}
QPushButton#SecondaryBtn[source="probe"] {
    border-left: 3px solid #38bdf8;
}
QPushButton#SecondaryBtn[source="log"] {
    border-left: 3px solid #a78bfa;
}
QPushButton#SecondaryBtn[source="auto"]:disabled,
QPushButton#SecondaryBtn[source="probe"]:disabled,
QPushButton#SecondaryBtn[source="log"]:disabled {
    border-left-color: rgba(148, 163, 184, 0.25);
}
QPushButton#InfoBtn {
    min-width: 20px;
    max-width: 20px;
    min-height: 20px;
    max-height: 20px;
    border-radius: 10px;
    border: 1px solid rgba(148, 163, 184, 0.50);
    background-color: rgba(148, 163, 184, 0.10);
    color: #94a3b8;
    font-size: 11px;
    font-weight: 700;
    padding: 0px;
}
QPushButton#InfoBtn:hover {
    border-color: #38bdf8;
    color: #38bdf8;
    background-color: rgba(56, 189, 248, 0.14);
}
QTabWidget::pane {
    border: none;
    margin-top: 3px;
}
QTabBar::tab {
    padding: 6px 15px;
    border: none;
    border-bottom: 2px solid transparent;
    font-weight: 600;
}
QTabBar::tab:selected {
    border-bottom: 2px solid #14b8a6;
}
QScrollArea#ChecksScroll {
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 10px;
    background-color: rgba(148, 163, 184, 0.03);
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea > QWidget > QWidget {
    background: transparent;
}
QScrollBar:vertical {
    border: none;
    background: rgba(148, 163, 184, 0.14);
    width: 12px;
    margin: 3px 1px 3px 1px;
    border-radius: 5px;
}
QScrollBar::handle:vertical {
    background: rgba(148, 163, 184, 0.65);
    min-height: 28px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover {
    background: #14b8a6;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
}
QScrollBar:horizontal {
    border: none;
    background: rgba(148, 163, 184, 0.14);
    height: 10px;
    margin: 1px 3px 1px 3px;
    border-radius: 4px;
}
QScrollBar::handle:horizontal {
    background: rgba(148, 163, 184, 0.65);
    min-width: 28px;
    border-radius: 4px;
}
QScrollBar::handle:horizontal:hover {
    background: #14b8a6;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: none;
}
QPlainTextEdit#ReportBox {
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-radius: 10px;
    padding: 10px;
    background-color: rgba(15, 23, 42, 0.18);
}
"""

_INFO_TEXTS = {
    "rescan": (
        "Rescan",
        "Refreshes your monitor info and checks if FreeSync / VRR is available right now.\n\n"
        "• Password needed: No\n• Changes anything: No (read-only)",
    ),
    "probe": (
        "Deep Probe (DPCD)",
        "Asks for your password once to read two extra details directly from the graphics driver and cable:\n"
        "• The exact refresh-rate range (Hz) Linux accepted for FreeSync / VRR\n"
        "• Whether your monitor is actually allowing FreeSync over the DisplayPort cable\n\n"
        "• Password needed: Yes\n• Changes anything: No (read-only)",
    ),
    "update": (
        "Check for Updates",
        "Checks GitHub once to see if a newer version of this app is out.\n"
        "Never runs on its own in the background, and never sends personal info.\n\n"
        "• Password needed: No\n• Changes anything: Only if you click Update Now",
    ),
    "test": (
        "Step 1: Test Fix (RAM-Only)",
        "Tests a safe 2-byte monitor-info fix in memory only so you can see if FreeSync starts working.\n\n"
        "• Saves a private backup first.\n"
        "• Your screen will blink once.\n"
        "• Nothing is saved permanently — a simple reboot restores everything.\n"
        "• Password needed: Yes",
    ),
    "revert": (
        "Revert RAM Test",
        "Undoes the temporary Step 1 test and goes right back to your monitor's built-in settings.\n\n"
        "Why this stays clickable even when Step 1 is greyed out: once Step 1 is active, your monitor "
        "looks fixed so Step 1 greys out — keeping Revert clickable lets you undo anytime (even after "
        "closing and reopening the app) without asking for your password on startup.\n\n"
        "• Password needed: Yes\n• Touches permanent Step 2 install: No",
    ),
    "persist": (
        "Step 2: Install Permanently…",
        "Saves the tested 2-byte fix so FreeSync keeps working after reboots and Bazzite updates.\n\n"
        "You'll see the exact steps before confirming, a backup + revert script is saved automatically, "
        "and your previous boot entry stays available as a safety net.\n\n"
        "• Password needed: Yes\n• Reboot needed: Yes",
    ),
    "copy": (
        "Copy Report",
        "Copies a clean, privacy-safe summary of your setup so you can paste it into a GitHub issue "
        "or Reddit comment (whether asking for help or confirming a monitor works).\n\n"
        "If Deep Probe or VRR Log is missing or cached from an earlier run, you'll be asked if you "
        "want to run/refresh it first so your report is accurate.\n\n"
        "Never includes serial numbers, usernames, hostnames, home paths, display UUIDs, PCI slots, "
        "raw cmdline values, or raw EDID dumps.",
    ),
    "pipeline": (
        "VRR Status Chain",
        "Shows every link from your monitor to your desktop left-to-right:\n"
        "• Monitor (EDID): Green = OK (0x01) · Amber = Fix Avail (patchable 0x00) · Red = unfixable issue\n"
        "• Cable (DPCD): Green = OK · Red = OSD Off · Amber = PCON (active DP-to-HDMI adapter; even when "
        "DPCD says OK, downstream HDMI VRR depends on adapter firmware & kernel PCON support) · Gray = Unchecked / N/A\n"
        "• Kernel (DRM): Green = vrr_capable=1 · Red = Blocked · Gray = unknown\n"
        "• OS (KDE / GNOME): Gray = N/A while Kernel blocks VRR (toggle is hidden until vrr_capable=1) · "
        "Green = enabled · Amber = turned off in OS\n\n"
        "Left-edge accent color shows WHICH button checks each layer:\n"
        "• Teal = Automatic read-only (Rescan)\n"
        "• Sky blue = Deep Probe (DPCD)\n"
        "• Violet = Live VRR Log (cable replug)",
    ),
    "feedback": (
        "Share Report",
        "Copies your privacy-safe report and opens the GitHub Issue form or Reddit thread in your "
        "browser so you can paste it yourself.\n\n"
        "• Nothing is sent automatically — you review it before posting.\n"
        "• No email address or personal info needed.",
    ),
    "klog": (
        "VRR Log (Live Capture)",
        "Captures the exact yes/no decision your graphics driver makes about FreeSync / VRR when your "
        "monitor reconnects.\n\n"
        "How it works:\n"
        "1. Click VRR Log and enter your password.\n"
        "2. Unplug and plug back in your monitor cable within 30 seconds.\n"
        "3. Temporary logging turns right back off automatically.\n\n"
        "• Safe: uses a real cable replug (never forces a software screen reset).\n"
        "• Private: saves only simple numbers and flags — no raw logs or personal info.\n"
        "• Password needed: Yes",
    ),
}


def _is_allowed_feedback_url(url: str) -> bool:
    qurl = QUrl(url, QUrl.ParsingMode.StrictMode)
    return (
        qurl.isValid()
        and qurl.scheme() == "https"
        and qurl.userInfo() == ""
        and qurl.port(-1) in (-1, 443)
        and qurl.host() in _ALLOWED_FEEDBACK_HOSTS
    )


def _is_auth_cancelled(exc: Exception) -> bool:
    if isinstance(exc, subprocess.CalledProcessError):
        if exc.returncode == 126:
            return True
        if exc.returncode == 127:
            stderr = (exc.stderr or "").lower()
            if any(tok in stderr for tok in ("dismissed", "cancelled", "canceled", "user did not")):
                return True
    return False


def _format_exc(exc: Exception) -> str:
    if isinstance(exc, subprocess.TimeoutExpired):
        return (
            f"Command timed out after {exc.timeout} seconds. "
            "If an administrator operation (such as rpm-ostree) was running, "
            "it may still be finishing in the background — verify before rebooting."
        )
    if isinstance(exc, subprocess.CalledProcessError):
        stderr = (exc.stderr or "").strip()
        if _is_auth_cancelled(exc):
            return "Authentication was cancelled. No changes were made."
        if exc.returncode == 127 and ("not authorized" in stderr.lower() or "authorization" in stderr.lower()):
            return "Authorization was denied. No changes were made."
        if stderr:
            return stderr
        return f"Command failed (exit code {exc.returncode})."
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


def _mono_font() -> QFont:
    mono = QFont("monospace")
    mono.setStyleHint(QFont.StyleHint.Monospace)
    return mono


class StyledDialog(QDialog):
    """Unified, plain-text-safe modal dialog matching the main dashboard style."""

    def __init__(
        self,
        parent: QWidget,
        *,
        window_title: str,
        heading: str,
        message: str,
        kind: str = "info",
        preview_label: str = "",
        preview_text: str = "",
        details_text: str = "",
        details_label: str = "Show Details",
        accept_text: str = "OK",
        middle_text: Optional[str] = None,
        cancel_text: Optional[str] = None,
        default_accept: bool = True,
        min_width: int = 470,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(window_title)
        self.setModal(True)
        self.setMinimumWidth(min_width)
        self.setStyleSheet(_STYLESHEET)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)

        color, glyph, bg = _DIALOG_BADGE.get(kind, _DIALOG_BADGE["info"])

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 16)
        lay.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(14)
        badge = QLabel(glyph)
        badge.setTextFormat(Qt.TextFormat.PlainText)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setFixedSize(42, 42)
        badge.setStyleSheet(
            f"color: {color}; background-color: {bg}; "
            f"border: 1.5px solid {color}; border-radius: 21px; "
            "font-size: 20px; font-weight: 700;"
        )
        top.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)

        text_col = QVBoxLayout()
        text_col.setSpacing(4)
        hdr = QLabel(heading)
        hdr.setTextFormat(Qt.TextFormat.PlainText)
        hdr.setWordWrap(True)
        hdr.setStyleSheet("font-size: 16px; font-weight: 700;")
        msg = QLabel(message)
        msg.setTextFormat(Qt.TextFormat.PlainText)
        msg.setWordWrap(True)
        msg.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        msg.setStyleSheet("font-size: 12px;")
        text_col.addWidget(hdr)
        text_col.addWidget(msg)
        top.addLayout(text_col, 1)
        lay.addLayout(top)

        if preview_text:
            if preview_label:
                plbl = QLabel(preview_label.upper())
                plbl.setTextFormat(Qt.TextFormat.PlainText)
                plbl.setStyleSheet("font-size: 10px; font-weight: 700; letter-spacing: 0.6px; color: #94a3b8;")
                lay.addWidget(plbl)
            pbox = QPlainTextEdit()
            pbox.setObjectName("ReportBox")
            pbox.setReadOnly(True)
            pbox.setFont(_mono_font())
            pbox.setPlainText(preview_text)
            line_count = max(4, min(12, len(preview_text.splitlines()) + 2))
            pbox.setFixedHeight(min(240, max(116, line_count * 22 + 24)))
            lay.addWidget(pbox)

        self._details_label = details_label
        self._details: Optional[QPlainTextEdit] = None
        self._toggle_btn: Optional[QPushButton] = None
        if details_text:
            self._details = QPlainTextEdit()
            self._details.setObjectName("ReportBox")
            self._details.setReadOnly(True)
            self._details.setFont(_mono_font())
            self._details.setPlainText(details_text)
            self._details.setFixedHeight(140)
            self._details.setVisible(False)
            lay.addWidget(self._details)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        if self._details is not None:
            self._toggle_btn = QPushButton(details_label)
            self._toggle_btn.setObjectName("SecondaryBtn")
            self._toggle_btn.setAutoDefault(False)
            self._toggle_btn.clicked.connect(self._toggle_details)
            btn_row.addWidget(self._toggle_btn)

        btn_row.addStretch(1)

        cancel_btn: Optional[QPushButton] = None
        if cancel_text:
            cancel_btn = QPushButton(cancel_text)
            cancel_btn.setObjectName("SecondaryBtn")
            cancel_btn.clicked.connect(self.reject)
            btn_row.addWidget(cancel_btn)

        if middle_text:
            middle_btn = QPushButton(middle_text)
            middle_btn.setObjectName("SecondaryBtn")
            middle_btn.setAutoDefault(False)
            middle_btn.clicked.connect(lambda: self.done(2))
            btn_row.addWidget(middle_btn)

        accept_btn = QPushButton(accept_text)
        accept_btn.setObjectName("PrimaryBtn")
        accept_btn.clicked.connect(self.accept)
        btn_row.addWidget(accept_btn)

        if cancel_btn is not None and not default_accept:
            accept_btn.setAutoDefault(False)
            cancel_btn.setDefault(True)
            self._default_btn = cancel_btn
        else:
            if cancel_btn is not None:
                cancel_btn.setAutoDefault(False)
            accept_btn.setDefault(True)
            self._default_btn = accept_btn
        lay.addLayout(btn_row)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._default_btn is not None:
            self._default_btn.setFocus()

    def _toggle_details(self) -> None:
        if self._details is None or self._toggle_btn is None:
            return
        show = not self._details.isVisible()
        self._details.setVisible(show)
        hide_label = self._details_label.replace("Show ", "Hide ", 1)
        self._toggle_btn.setText(hide_label if show else self._details_label)
        self.adjustSize()


def _show_styled_message(
    parent: QWidget,
    *,
    title: str,
    heading: str,
    message: str,
    kind: str = "info",
    details_text: str = "",
    details_label: str = "Show Details",
    accept_text: str = "OK",
) -> None:
    StyledDialog(
        parent,
        window_title=title,
        heading=heading,
        message=message,
        kind=kind,
        details_text=details_text,
        details_label=details_label,
        accept_text=accept_text,
        default_accept=True,
    ).exec()


def _ask_styled_confirm(
    parent: QWidget,
    *,
    title: str,
    heading: str,
    message: str,
    kind: str = "question",
    preview_label: str = "",
    preview_text: str = "",
    accept_text: str = "Apply",
    cancel_text: str = "Cancel",
    min_width: int = 520,
) -> bool:
    dlg = StyledDialog(
        parent,
        window_title=title,
        heading=heading,
        message=message,
        kind=kind,
        preview_label=preview_label,
        preview_text=preview_text,
        accept_text=accept_text,
        cancel_text=cancel_text,
        default_accept=False,
        min_width=min_width,
    )
    return dlg.exec() == QDialog.DialogCode.Accepted


def _make_stat_tile(title: str, value: str) -> QFrame:
    tile = QFrame()
    tile.setObjectName("StatTile")
    tile.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
    lay = QHBoxLayout(tile)
    lay.setContentsMargins(10, 5, 10, 5)
    lay.setSpacing(6)
    lbl_t = QLabel(title.upper())
    lbl_t.setTextFormat(Qt.TextFormat.PlainText)
    lbl_t.setStyleSheet("font-size: 10px; letter-spacing: 0.5px; color: #94a3b8; font-weight: 600;")
    lbl_v = QLabel(value)
    lbl_v.setTextFormat(Qt.TextFormat.PlainText)
    lbl_v.setStyleSheet("font-size: 12px; font-weight: 700;")
    lay.addWidget(lbl_t)
    lay.addWidget(lbl_v)
    lay.addStretch(1)
    return tile


def _make_section_header(
    title: str,
    pill_text: str = "",
    pill_color: str = "#94a3b8",
    action_widget: Optional[QWidget] = None,
    source: str = "auto",
) -> QWidget:
    row = QWidget()
    lay = QHBoxLayout(row)
    lay.setContentsMargins(2, 4, 2, 1)
    lay.setSpacing(6)
    dot = QLabel("●")
    dot.setTextFormat(Qt.TextFormat.PlainText)
    dot.setStyleSheet(f"color: {_SOURCE_COLOR.get(source, '#14b8a6')}; font-size: 9px;")
    lay.addWidget(dot)
    lbl = QLabel(title.upper())
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setStyleSheet("font-size: 10px; font-weight: 700; letter-spacing: 0.6px; color: #94a3b8;")
    lay.addWidget(lbl)
    lay.addStretch(1)
    if action_widget is not None:
        lay.addWidget(action_widget)
    if pill_text:
        pill = QLabel(pill_text)
        pill.setTextFormat(Qt.TextFormat.PlainText)
        pill.setStyleSheet(
            f"color: {pill_color}; border: 1px solid {pill_color}; "
            "border-radius: 9px; padding: 1px 8px; font-size: 10px; font-weight: 600;"
        )
        lay.addWidget(pill)
    return row


def _make_pipeline_chip(node: PipelineNode) -> QFrame:
    fg, bg = _NODE_STATUS_STYLE.get(node.status, _NODE_STATUS_STYLE["na"])
    src_color = _SOURCE_COLOR.get(node.source, "#14b8a6")
    chip = QFrame()
    chip.setAccessibleName(f"{node.title}: {node.value}")
    chip.setAccessibleDescription(node.tooltip)
    chip.setToolTip(html.escape(f"{node.title}: {node.value}\n{node.tooltip}", quote=True).replace("\n", "<br>"))
    chip.setStyleSheet(
        f"QFrame {{ background-color: {bg}; border: 1px solid {fg}; "
        f"border-left: 3px solid {src_color}; border-radius: 6px; }}"
    )
    lay = QHBoxLayout(chip)
    lay.setContentsMargins(7, 3, 7, 3)
    lay.setSpacing(4)
    lbl_t = QLabel(f"{node.title}:")
    lbl_t.setTextFormat(Qt.TextFormat.PlainText)
    lbl_t.setStyleSheet("border: none; background: transparent; font-size: 10px; font-weight: 600; color: #94a3b8;")
    lbl_v = QLabel(node.value)
    lbl_v.setTextFormat(Qt.TextFormat.PlainText)
    lbl_v.setStyleSheet(f"border: none; background: transparent; font-size: 11px; font-weight: 700; color: {fg};")
    lay.addWidget(lbl_t)
    lay.addWidget(lbl_v)
    return chip


def _make_overview_row(parent: QWidget, item: OverviewItem) -> QFrame:
    color, badge_text, bg = _LEVEL_STYLE.get(item.level, ("#94a3b8", item.level.upper(), "rgba(148,163,184,0.12)"))
    card = QFrame()
    card.setObjectName("FindingCard")
    lay = QHBoxLayout(card)
    lay.setContentsMargins(8, 3, 8, 3)
    lay.setSpacing(10)

    badge = QLabel(badge_text)
    badge.setTextFormat(Qt.TextFormat.PlainText)
    badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
    badge.setFixedWidth(50)
    badge.setStyleSheet(
        f"color: {color}; background-color: {bg}; border: 1px solid {color}; "
        "border-radius: 5px; padding: 1px 3px; font-size: 10px; font-weight: 700;"
    )
    lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)

    lbl_name = QLabel(item.label)
    lbl_name.setTextFormat(Qt.TextFormat.PlainText)
    lbl_name.setMinimumWidth(296)
    lbl_name.setMaximumWidth(320)
    lbl_name.setWordWrap(True)
    lbl_name.setStyleSheet("font-size: 12px; font-weight: 600;")
    lay.addWidget(lbl_name, 0, Qt.AlignmentFlag.AlignVCenter)

    lbl_val = QLabel(item.summary)
    lbl_val.setTextFormat(Qt.TextFormat.PlainText)
    lbl_val.setWordWrap(True)
    lbl_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if item.level == "pending":
        lbl_val.setStyleSheet("font-size: 12px; color: #94a3b8; font-style: italic;")
    else:
        lbl_val.setStyleSheet("font-size: 12px;")
    lay.addWidget(lbl_val, 1, Qt.AlignmentFlag.AlignVCenter)

    detail_text = f"What this checks:\n{item.what_it_is}\n\nWhat your result means:\n{item.what_it_means}"
    info_btn = QPushButton("i")
    info_btn.setObjectName("InfoBtn")
    info_btn.setCursor(Qt.CursorShape.PointingHandCursor)
    info_btn.setToolTip(html.escape(detail_text, quote=True).replace("\n", "<br>"))
    info_btn.setAccessibleName(f"Info about {item.label}")
    info_btn.clicked.connect(
        lambda _checked=False, lbl=item.label, msg=detail_text: _show_styled_message(
            parent,
            title="Check Details",
            heading=lbl,
            message=msg,
            kind="info",
            accept_text="Got It",
        )
    )
    lay.addWidget(info_btn, 0, Qt.AlignmentFlag.AlignVCenter)
    return card


def _make_info_btn(parent: QWidget, info_key: str) -> QPushButton:
    title, text = _INFO_TEXTS[info_key]
    btn = QPushButton("i")
    btn.setObjectName("InfoBtn")
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    btn.setToolTip(html.escape(text, quote=True).replace("\n", "<br>"))
    btn.setAccessibleName(f"Info about {title}")
    btn.clicked.connect(
        lambda: _show_styled_message(parent, title="About This Action", heading=title, message=text, kind="info", accept_text="Got It")
    )
    return btn


def _with_info(btn: QPushButton, parent: QWidget, info_key: str) -> QWidget:
    wrap = QWidget()
    lay = QHBoxLayout(wrap)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(4)
    lay.addWidget(btn)
    lay.addWidget(_make_info_btn(parent, info_key))
    return wrap


# Module-level retention keeps unparented QThreads & workers alive until they exit cleanly,
# preventing premature GC of workers and Qt SIGABRT on window close.
_ORPHAN_TASKS: dict[QThread, "_TaskWorker"] = {}


class _TaskWorker(QObject):
    """Runs a single blocking operation on a worker QThread with live stage updates."""

    progress = pyqtSignal(str)
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(object)
    finished = pyqtSignal()

    def __init__(self, fn: Callable[[Callable[[str], None]], Any]) -> None:
        super().__init__()
        self._fn = fn

    def run(self) -> None:
        try:
            result = self._fn(self.progress.emit)
        except Exception as exc:
            self.failed.emit(exc)
        else:
            self.succeeded.emit(result)
        finally:
            self.finished.emit()


class VrrDoctorWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_DISPLAY_NAME}  v{__version__}")
        self.setMinimumSize(920, 620)
        self.resize(1060, 780)
        self.app_icon = _find_app_icon()
        if not self.app_icon.isNull():
            self.setWindowIcon(self.app_icon)

        self.sys_info: Optional[SystemInfo] = None
        self.connectors: list[ConnectorReport] = []
        # Keyed by connector name (e.g. "card1-DP-1") to prevent cross-monitor mix-ups
        self.bundles: dict[str, tuple[Path, Path]] = {}
        self._running_threads: set[QThread] = set()
        self._closing = False
        self._busy = False
        self._task_elapsed_s = 0
        self._task_timer = QTimer(self)
        self._task_timer.setInterval(1000)
        self._task_timer.timeout.connect(self._tick_elapsed)

        root = QWidget()
        root.setStyleSheet(_STYLESHEET)
        main_lay = QVBoxLayout(root)
        main_lay.setContentsMargins(12, 10, 12, 8)
        main_lay.setSpacing(8)

        # --- Hero Header Card (single-line compact layout) ---
        hero = QFrame()
        hero.setObjectName("HeroCard")
        hero_lay = QHBoxLayout(hero)
        hero_lay.setContentsMargins(12, 8, 12, 8)
        hero_lay.setSpacing(10)

        icon_lbl = QLabel()
        if not self.app_icon.isNull():
            icon_lbl.setPixmap(self.app_icon.pixmap(QSize(34, 34)))
        hero_lay.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setContentsMargins(0, 0, 0, 0)
        title_col.setSpacing(0)
        title_lbl = QLabel(APP_DISPLAY_NAME)
        title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        title_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        subtitle_lbl = QLabel("Read-only FreeSync / VRR inspector & safe 2-byte EDID patcher")
        subtitle_lbl.setTextFormat(Qt.TextFormat.PlainText)
        subtitle_lbl.setWordWrap(True)
        subtitle_lbl.setStyleSheet("font-size: 11px; color: #94a3b8;")
        title_col.addWidget(title_lbl)
        title_col.addWidget(subtitle_lbl)
        hero_lay.addLayout(title_col, 1)

        chain_wrap = QHBoxLayout()
        chain_wrap.setSpacing(5)
        self.pipeline_lay = QHBoxLayout()
        self.pipeline_lay.setContentsMargins(0, 0, 0, 0)
        self.pipeline_lay.setSpacing(4)
        chain_wrap.addLayout(self.pipeline_lay)
        chain_wrap.addWidget(_make_info_btn(self, "pipeline"))
        hero_lay.addLayout(chain_wrap)
        main_lay.addWidget(hero)

        # --- Display selector & probe toolbar (color-coded left accent matches pipeline & sections) ---
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        lbl_disp = QLabel("Display:")
        lbl_disp.setStyleSheet("font-weight: 600;")
        toolbar.addWidget(lbl_disp)
        self.conn_combo = QComboBox()
        self.conn_combo.currentIndexChanged.connect(self._render_selected)
        toolbar.addWidget(self.conn_combo, 1)

        self.btn_refresh = QPushButton("Rescan")
        self.btn_refresh.setObjectName("SecondaryBtn")
        self.btn_refresh.setProperty("source", "auto")
        self.btn_refresh.clicked.connect(lambda: self.refresh())
        toolbar.addWidget(_with_info(self.btn_refresh, self, "rescan"))

        self.btn_probe = QPushButton("Deep Probe (DPCD)")
        self.btn_probe.setObjectName("SecondaryBtn")
        self.btn_probe.setProperty("source", "probe")
        self.btn_probe.clicked.connect(self.deep_probe)
        toolbar.addWidget(_with_info(self.btn_probe, self, "probe"))

        self.btn_klog = QPushButton("VRR Log")
        self.btn_klog.setObjectName("SecondaryBtn")
        self.btn_klog.setProperty("source", "log")
        self.btn_klog.clicked.connect(self.capture_vrr_log)
        toolbar.addWidget(_with_info(self.btn_klog, self, "klog"))

        self.btn_update = QPushButton("Check for Updates")
        self.btn_update.setObjectName("SecondaryBtn")
        self.btn_update.clicked.connect(self.check_updates)
        toolbar.addWidget(_with_info(self.btn_update, self, "update"))
        main_lay.addLayout(toolbar)

        # --- Inline Progress Banner (hidden when idle) ---
        self.progress_banner = QFrame()
        self.progress_banner.setObjectName("ProgressBanner")
        pb_lay = QVBoxLayout(self.progress_banner)
        pb_lay.setContentsMargins(14, 9, 14, 10)
        pb_lay.setSpacing(6)
        pb_top = QHBoxLayout()
        pb_top.setSpacing(8)
        self.progress_title_lbl = QLabel("")
        self.progress_title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.progress_title_lbl.setStyleSheet("font-size: 12px; font-weight: 700; color: #38bdf8;")
        self.progress_stage_lbl = QLabel("")
        self.progress_stage_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.progress_stage_lbl.setWordWrap(True)
        self.progress_stage_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.progress_stage_lbl.setStyleSheet("font-size: 12px;")
        self.progress_elapsed_lbl = QLabel("")
        self.progress_elapsed_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.progress_elapsed_lbl.setStyleSheet("font-size: 11px; color: #94a3b8;")
        pb_top.addWidget(self.progress_title_lbl)
        pb_top.addWidget(self.progress_stage_lbl, 1)
        pb_top.addWidget(self.progress_elapsed_lbl)
        pb_lay.addLayout(pb_top)
        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("TaskProgress")
        self.progress_bar.setRange(0, 0)  # smooth indeterminate animation
        self.progress_bar.setTextVisible(False)
        pb_lay.addWidget(self.progress_bar)
        self.progress_banner.setVisible(False)
        main_lay.addWidget(self.progress_banner)

        # --- Tabs ---
        self.tabs = QTabWidget()

        # Tab 1: Overview & Fix
        tab_overview = QWidget()
        ov_lay = QVBoxLayout(tab_overview)
        ov_lay.setContentsMargins(0, 4, 0, 0)
        ov_lay.setSpacing(6)

        self.stats_row = QHBoxLayout()
        self.stats_row.setSpacing(6)
        ov_lay.addLayout(self.stats_row)

        scroll = QScrollArea()
        scroll.setObjectName("ChecksScroll")
        scroll.setWidgetResizable(True)
        self.findings_container = QWidget()
        self.findings_lay = QVBoxLayout(self.findings_container)
        self.findings_lay.setContentsMargins(8, 5, 8, 5)
        self.findings_lay.setSpacing(3)
        scroll.setWidget(self.findings_container)
        ov_lay.addWidget(scroll, 1)

        # Couldn't-fix-automatically help banner (shown only when vrr_capable != 1 and not patchable)
        self.help_banner = QFrame()
        self.help_banner.setObjectName("HelpBanner")
        hb_lay = QVBoxLayout(self.help_banner)
        hb_lay.setContentsMargins(12, 7, 12, 7)
        hb_lay.setSpacing(4)
        hb_top = QHBoxLayout()
        hb_top.setSpacing(8)
        self.hb_title = QLabel("Couldn't fix this setup automatically")
        self.hb_title.setTextFormat(Qt.TextFormat.PlainText)
        self.hb_title.setStyleSheet("font-size: 12px; font-weight: 700;")
        hb_top.addWidget(self.hb_title, 1)
        self.btn_help_github = QPushButton("Copy && Report on GitHub")
        self.btn_help_github.setObjectName("SecondaryBtn")
        self.btn_help_github.clicked.connect(self.copy_and_open_github)
        hb_top.addWidget(self.btn_help_github)
        self.btn_help_reddit = QPushButton("Copy && Open Reddit Thread")
        self.btn_help_reddit.setObjectName("SecondaryBtn")
        self.btn_help_reddit.clicked.connect(self.copy_and_open_reddit)
        hb_top.addWidget(self.btn_help_reddit)
        hb_top.addWidget(_make_info_btn(self, "feedback"))
        hb_lay.addLayout(hb_top)
        self.hb_msg = QLabel(
            "This display does not match the safe 2-byte EDID range-flag patch. "
            "If FreeSync/VRR is turned on in your monitor OSD, please share the sanitized report "
            "on GitHub or in the Reddit thread comments so this case can be investigated."
        )
        self.hb_msg.setTextFormat(Qt.TextFormat.PlainText)
        self.hb_msg.setWordWrap(True)
        self.hb_msg.setStyleSheet("font-size: 11px;")
        hb_lay.addWidget(self.hb_msg)
        self.help_banner.setVisible(False)
        ov_lay.addWidget(self.help_banner)

        # Action Card
        action_card = QFrame()
        action_card.setObjectName("SectionCard")
        act_lay = QVBoxLayout(action_card)
        act_lay.setContentsMargins(12, 8, 12, 8)
        act_lay.setSpacing(6)

        self.patch_status_lbl = QLabel("")
        self.patch_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.patch_status_lbl.setWordWrap(True)
        self.patch_status_lbl.setStyleSheet("font-size: 12px;")
        act_lay.addWidget(self.patch_status_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(12)
        self.btn_test = QPushButton("Step 1: Test Fix (RAM-Only)")
        self.btn_test.setObjectName("PrimaryBtn")
        self.btn_test.clicked.connect(self.test_runtime_fix)
        btn_row.addWidget(_with_info(self.btn_test, self, "test"))

        self.btn_revert = QPushButton("Revert RAM Test")
        self.btn_revert.setObjectName("SecondaryBtn")
        self.btn_revert.clicked.connect(self.revert_test)
        btn_row.addWidget(_with_info(self.btn_revert, self, "revert"))

        btn_row.addStretch(1)

        self.btn_persist = QPushButton("Step 2: Install Permanently…")
        self.btn_persist.setObjectName("SecondaryBtn")
        self.btn_persist.clicked.connect(self.install_persistent)
        btn_row.addWidget(_with_info(self.btn_persist, self, "persist"))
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
        b_lay.addWidget(_with_info(self.btn_copy, self, "copy"))
        rep_lay.addWidget(banner)

        fb_row = QHBoxLayout()
        fb_row.setContentsMargins(2, 0, 2, 0)
        fb_row.setSpacing(10)
        fb_lbl = QLabel("Share your sanitized report (troubleshooting or confirming a working setup):")
        fb_lbl.setTextFormat(Qt.TextFormat.PlainText)
        fb_lbl.setWordWrap(True)
        fb_lbl.setStyleSheet("font-size: 12px; color: #94a3b8;")
        fb_row.addWidget(fb_lbl, 1)
        self.btn_rep_github = QPushButton("Copy && Report on GitHub")
        self.btn_rep_github.setObjectName("SecondaryBtn")
        self.btn_rep_github.clicked.connect(self.copy_and_open_github)
        fb_row.addWidget(self.btn_rep_github)
        self.btn_rep_reddit = QPushButton("Copy && Open Reddit Thread")
        self.btn_rep_reddit.setObjectName("SecondaryBtn")
        self.btn_rep_reddit.clicked.connect(self.copy_and_open_reddit)
        fb_row.addWidget(self.btn_rep_reddit)
        fb_row.addWidget(_make_info_btn(self, "feedback"))
        rep_lay.addLayout(fb_row)

        self.report_box = QPlainTextEdit()
        self.report_box.setObjectName("ReportBox")
        self.report_box.setReadOnly(True)
        self.report_box.setFont(_mono_font())
        rep_lay.addWidget(self.report_box, 1)

        self.tabs.addTab(tab_report, "Shareable Report")
        main_lay.addWidget(self.tabs, 1)

        self.setCentralWidget(root)
        self.statusBar().showMessage("Ready — scanning displays…")
        self._apply_enabled_state()
        QTimer.singleShot(0, self.refresh)

    def _tick_elapsed(self) -> None:
        self._task_elapsed_s += 1
        self.progress_elapsed_lbl.setText(f"{self._task_elapsed_s}s")

    def _apply_enabled_state(self) -> None:
        if self._busy:
            self.conn_combo.setEnabled(False)
            self.btn_refresh.setEnabled(False)
            self.btn_probe.setEnabled(False)
            self.btn_update.setEnabled(False)
            self.btn_test.setEnabled(False)
            self.btn_revert.setEnabled(False)
            self.btn_persist.setEnabled(False)
            self.btn_copy.setEnabled(False)
            self.btn_help_github.setEnabled(False)
            self.btn_help_reddit.setEnabled(False)
            self.btn_rep_github.setEnabled(False)
            self.btn_rep_reddit.setEnabled(False)
            self.btn_klog.setEnabled(False)
            return

        rep = self._current_connector()
        has_rep = bool(self.sys_info and rep)
        self.conn_combo.setEnabled(len(self.connectors) > 0)
        self.btn_refresh.setEnabled(True)
        self.btn_update.setEnabled(True)
        self.btn_probe.setEnabled(has_rep)
        self.btn_copy.setEnabled(has_rep)
        self.btn_help_github.setEnabled(has_rep)
        self.btn_help_reddit.setEnabled(has_rep)
        self.btn_rep_github.setEnabled(has_rep)
        self.btn_rep_reddit.setEnabled(has_rep)
        self.btn_klog.setEnabled(has_rep)
        if not has_rep or rep is None:
            self.btn_test.setEnabled(False)
            self.btn_revert.setEnabled(False)
            self.btn_persist.setEnabled(False)
            self.help_banner.setVisible(False)
            return
        patchable = bool(rep.edid and rep.edid.patchable_range_flag)
        has_bundle = rep.connector in self.bundles
        self.btn_test.setEnabled(patchable)
        self.btn_revert.setEnabled(True)
        self.btn_persist.setEnabled(patchable or has_bundle)

    def _start_task(
        self,
        title: str,
        initial_stage: str,
        fn: Callable[[Callable[[str], None]], Any],
        on_success: Callable[[Any], None],
        on_error: Callable[[Exception], None],
    ) -> bool:
        if self._busy:
            self.statusBar().showMessage("Another task is already running — please wait.")
            return False

        self._busy = True
        self._task_elapsed_s = 0
        self.progress_title_lbl.setText(f"{title} —")
        self.progress_stage_lbl.setText(initial_stage)
        self.progress_elapsed_lbl.setText("0s")
        self.progress_banner.setVisible(True)
        self.statusBar().showMessage(f"{title}: {initial_stage}")
        self._apply_enabled_state()
        self._task_timer.start()

        # Unparented QThread prevents SIGABRT if the window closes while a blocking call runs.
        thread = QThread()
        worker = _TaskWorker(fn)
        worker.moveToThread(thread)

        self._running_threads.add(thread)
        _ORPHAN_TASKS[thread] = worker

        def _on_progress(msg: str) -> None:
            if self._closing:
                return
            self.progress_stage_lbl.setText(msg)
            self.statusBar().showMessage(f"{title}: {msg}")

        def _on_done() -> None:
            if self._closing:
                return
            self._task_timer.stop()
            self.progress_banner.setVisible(False)
            self._busy = False
            self._apply_enabled_state()

        def _on_thread_finished() -> None:
            self._running_threads.discard(thread)
            _ORPHAN_TASKS.pop(thread, None)

        worker.progress.connect(_on_progress)
        worker.succeeded.connect(lambda res: None if self._closing else (_on_done(), on_success(res)))
        worker.failed.connect(lambda exc: None if self._closing else (_on_done(), on_error(exc)))
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(_on_thread_finished)
        thread.finished.connect(thread.deleteLater)
        thread.started.connect(worker.run)
        thread.start()
        return True

    def closeEvent(self, event) -> None:
        if self._busy:
            confirm = _ask_styled_confirm(
                self,
                title="Task Still Running",
                heading="Close While Task Is Running?",
                message=(
                    "A background operation (probe, test, install, or update) is still running. "
                    "Closing now hides the window, while an active administrator operation may "
                    "still finish in the background."
                ),
                kind="warning",
                accept_text="Close Anyway",
                cancel_text="Keep Open",
                min_width=460,
            )
            if not confirm:
                event.ignore()
                return
        self._closing = True
        self._task_timer.stop()
        for th in list(self._running_threads):
            if th.isRunning():
                th.quit()
        super().closeEvent(event)

    def _clear_layout(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _set_pill(self, text: str, color: str, bg: str) -> None:
        self._clear_layout(self.pipeline_lay)
        lbl = QLabel(text)
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl.setStyleSheet(
            f"color: {color}; background-color: {bg}; border: 1px solid {color}; "
            "border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )
        self.pipeline_lay.addWidget(lbl)

    def _set_pipeline(self, nodes: list[PipelineNode]) -> None:
        self._clear_layout(self.pipeline_lay)
        for idx, node in enumerate(nodes):
            if idx > 0:
                arrow = QLabel("›")
                arrow.setTextFormat(Qt.TextFormat.PlainText)
                arrow.setStyleSheet("color: #64748b; font-size: 13px; font-weight: 700;")
                self.pipeline_lay.addWidget(arrow)
            self.pipeline_lay.addWidget(_make_pipeline_chip(node))

    def _current_connector(self) -> Optional[ConnectorReport]:
        idx = self.conn_combo.currentIndex()
        if 0 <= idx < len(self.connectors):
            return self.connectors[idx]
        return None

    def refresh(self, after_msg: Optional[str] = None, preserve_probe: bool = True) -> None:
        if self._busy:
            return
        prev_conn = self._current_connector().connector if self._current_connector() else None
        prev_connectors = {r.connector: r for r in self.connectors} if preserve_probe else {}

        def _do_scan(cb: Callable[[str], None]):
            cb("Inspecting system & kernel info…")
            sys_info = scan_system()
            cb("Reading connected displays & EDIDs…")
            connectors = scan_connectors()
            return sys_info, connectors

        def _on_ok(payload) -> None:
            sys_info, connectors = payload
            preserved_count = 0
            if prev_connectors:
                for rep in connectors:
                    old = prev_connectors.get(rep.connector)
                    if old is not None and carry_forward_probe(old, rep):
                        preserved_count += 1
            self.sys_info = sys_info
            self.connectors = connectors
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
            if after_msg:
                self.statusBar().showMessage(after_msg)
            elif preserved_count:
                self.statusBar().showMessage(
                    f"Scanned {len(self.connectors)} display(s); kept prior Deep Probe values "
                    "(re-run Deep Probe after OSD/cable changes)."
                )
            else:
                self.statusBar().showMessage(f"Scanned {len(self.connectors)} connected display(s) read-only.")

        def _on_err(exc: Exception) -> None:
            if self.sys_info is None:
                self._set_pill("SCAN FAILED", "#ef4444", "rgba(239, 68, 68, 0.16)")
            self.statusBar().showMessage("Display scan failed.")
            _show_styled_message(self, title="Scan Failed", heading="Could Not Scan Displays", message=_format_exc(exc), kind="error")

        self._start_task("Scanning Displays", "Inspecting system & kernel info…", _do_scan, _on_ok, _on_err)

    def _render_selected(self) -> None:
        self._clear_layout(self.stats_row)
        self._clear_layout(self.findings_lay)

        rep = self._current_connector()
        if not self.sys_info or not rep:
            self._set_pill("NO DISPLAY", "#94a3b8", "rgba(148,163,184,0.14)")
            self.patch_status_lbl.setText("No connected DRM display found.")
            self.report_box.setPlainText("")
            self._apply_enabled_state()
            return

        patchable = bool(rep.edid and rep.edid.patchable_range_flag)
        self._apply_enabled_state()

        self._set_pipeline(build_pipeline_nodes(rep, sys_info=self.sys_info))

        if rep.vrr_capable == 1:
            self.help_banner.setVisible(False)
        elif patchable:
            self.help_banner.setVisible(False)
        else:
            if rep.dpcd_ignore_msa is False and rep.dpcd_max_downspread is not None:
                range_ok = (
                    rep.vrr_range_min is not None
                    and rep.vrr_range_max is not None
                    and rep.vrr_range_max > rep.vrr_range_min
                )
                if range_ok:
                    self.hb_title.setText("Blocked by monitor DPCD (not an EDID bug)")
                    lead = (
                        f"Your monitor reports DPCD 0x00007=0x{rep.dpcd_max_downspread:02x} "
                        "(IGNORE_MSA_TIMING_PARAM=False). Your EDID range is already accepted by the kernel, "
                        "and an EDID patch cannot fix this."
                    )
                else:
                    self.hb_title.setText("Monitor DPCD blocks Adaptive-Sync")
                    lead = (
                        f"Your monitor reports DPCD 0x00007=0x{rep.dpcd_max_downspread:02x} "
                        "(IGNORE_MSA_TIMING_PARAM=False); an EDID patch alone cannot fix this."
                    )
                ext_note = (
                    " Note: extended cap 0x02207 reports True — see findings below."
                    if rep.dpcd_ext_ignore_msa is True
                    else ""
                )
                self.hb_msg.setText(
                    f"{lead} In your monitor OSD, try toggling FreeSync/Adaptive-Sync OFF→ON, switching "
                    "DP 1.4 vs 1.2, turning off PIP/PBP or MPRT/DSC conflicts, testing another "
                    f"DP port/cable, and power-cycling the monitor.{ext_note} Still stuck? Share your report below."
                )
            elif rep.edid is None:
                self.hb_title.setText("Couldn't fix this setup automatically")
                self.hb_msg.setText(
                    "This display's EDID could not be read, so automatic patching is unavailable. "
                    "If FreeSync/VRR is turned on in your monitor OSD, please share the sanitized report "
                    "on GitHub or in the Reddit thread comments so this case can be investigated."
                )
            else:
                self.hb_title.setText("Couldn't fix this setup automatically")
                self.hb_msg.setText(
                    "This display does not match the safe 2-byte EDID range-flag patch. "
                    "If FreeSync/VRR is turned on in your monitor OSD, please share the sanitized report "
                    "on GitHub or in the Reddit thread comments so this case can be investigated."
                )
            self.help_banner.setVisible(True)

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

        overview_items = build_overview_items(rep, sys_info=self.sys_info)
        basic_items = [it for it in overview_items if it.section == "basic"]
        probe_items = [it for it in overview_items if it.section == "probe"]
        log_items = [it for it in overview_items if it.section == "log"]

        self.findings_lay.addWidget(_make_section_header("Automatic Checks · Read-Only (no password)", source="auto"))
        for item in basic_items:
            self.findings_lay.addWidget(_make_overview_row(self, item))

        if not rep.probe_executed:
            probe_pill, probe_color = "Needs Deep Probe", "#f59e0b"
        elif rep.probe_cached:
            probe_pill, probe_color = "Cached · re-run after OSD changes", "#38bdf8"
        else:
            probe_pill, probe_color = "Updated", "#22c55e"
        self.findings_lay.addWidget(
            _make_section_header(
                "Deep Probe Checks · Root Read-Only",
                pill_text=probe_pill,
                pill_color=probe_color,
                source="probe",
            )
        )
        for item in probe_items:
            self.findings_lay.addWidget(_make_overview_row(self, item))

        if rep.kernel_vrr_log is None:
            log_pill, log_color = "Not captured yet", "#94a3b8"
        elif rep.kernel_vrr_log.get("restore_failed"):
            log_pill, log_color = "Restore warning", "#ef4444"
        elif rep.kernel_vrr_log.get("replug_detected") is False:
            log_pill, log_color = "Timed out", "#f59e0b"
        elif rep.log_cached:
            log_pill, log_color = "Cached · re-run after OSD changes", "#38bdf8"
        else:
            log_pill, log_color = "Captured", "#22c55e"
        self.findings_lay.addWidget(
            _make_section_header(
                "Live VRR Log · Replug Capture",
                pill_text=log_pill,
                pill_color=log_color,
                source="log",
            )
        )
        for item in log_items:
            self.findings_lay.addWidget(_make_overview_row(self, item))
        self.findings_lay.addStretch(1)

        patch_note = rep.edid.patch_reason if rep.edid else "EDID unavailable."
        self.patch_status_lbl.setText(patch_note)
        self.report_box.setPlainText(build_sanitized_report(self.sys_info, [rep]))

    def _confirm_report_readiness(self, *, is_open_browser: bool) -> bool:
        """Combined single pre-flight dialog for missing AND/OR cached Deep Probe & VRR Log.

        Returns True to proceed copying/sharing now, False if cancelled or a check was started.
        """
        rep = self._current_connector()
        if rep is None:
            return True
        missing_probe = not rep.probe_executed
        missing_log = (
            rep.kernel_vrr_log is None
            or rep.kernel_vrr_log.get("replug_detected") is False
        )
        cached_probe = rep.probe_executed and rep.probe_cached
        cached_log = rep.kernel_vrr_log is not None and not missing_log and rep.log_cached

        if not (missing_probe or missing_log or cached_probe or cached_log):
            return True

        is_dp = rep.short_name.startswith("DP-")
        is_working = rep.vrr_capable == 1
        any_cached = cached_probe or cached_log
        any_missing = missing_probe or missing_log

        sections: list[str] = []
        if any_missing:
            m_bullets: list[str] = []
            if missing_probe:
                if is_dp:
                    m_bullets.append(
                        "• Deep Probe (DPCD): accepted Hz range and whether your monitor allows FreeSync over DisplayPort."
                    )
                else:
                    m_bullets.append(
                        "• Deep Probe: accepted Hz range for VRR (DPCD applies only to DisplayPort)."
                    )
            if missing_log:
                if rep.kernel_vrr_log is not None and rep.kernel_vrr_log.get("replug_detected") is False:
                    m_bullets.append(
                        "• VRR Log (cable replug): previous attempt timed out without detecting a replug — try again (~10s)."
                    )
                else:
                    m_bullets.append(
                        "• VRR Log (cable replug): exact yes/no decision your graphics driver made on reconnect (~10s)."
                    )
            if is_working:
                lead = "VRR is already working — if possible, please run the missing check(s) for a complete reference report:"
            else:
                st_txt = (
                    "VRR status could not be confirmed yet."
                    if rep.vrr_capable is None
                    else "VRR is not working on this display yet."
                )
                lead = f"{st_txt} Please run the missing check(s) below before sending — otherwise troubleshooting is very limited:"
            sections.append(lead + "\n" + "\n".join(m_bullets))

        if any_cached:
            probe_lbl = "Deep Probe (DPCD)" if is_dp else "Deep Probe"
            c_names: list[str] = []
            if cached_probe:
                c_names.append(f"• {probe_lbl}")
            if cached_log:
                c_names.append("• VRR Log (cable replug)")
            sections.append(
                "Cached results from an earlier run (kept across Rescan):\n"
                + "\n".join(c_names)
                + "\nIf you changed monitor OSD settings, DP version, cables, or adapters since then, "
                "these values may be outdated — re-run them for fresh data."
            )

        need_count = int(missing_probe or cached_probe) + int(missing_log or cached_log)
        if missing_probe:
            accept_text, action = "Run Deep Probe First", "probe"
        elif missing_log:
            accept_text, action = "Run VRR Log First", "log"
        elif cached_probe:
            accept_text, action = "Re-run Deep Probe", "probe"
        else:
            accept_text, action = "Re-run VRR Log", "log"

        if need_count > 1:
            probe_lbl = "Deep Probe (DPCD)" if is_dp else "Deep Probe"
            other = "VRR Log" if action == "probe" else probe_lbl
            sections.append(f"After this finishes, run/re-run {other} right beside it for a complete, fresh report.")

        if any_cached:
            middle_text = "Acknowledge, Copy && Open" if is_open_browser else "Acknowledge && Copy"
            kind = "warning"
            title = "Cached Results May Be Outdated" if not any_missing else "Incomplete & Cached Report"
            heading = "Refresh Cached Checks Before Sending?" if not any_missing else "Complete & Refresh Report First?"
        elif is_working:
            middle_text = "Copy && Open Anyway" if is_open_browser else "Copy Anyway"
            kind = "info"
            title = "Complete Report Recommended"
            heading = "Add Missing Check(s) If Possible"
        else:
            middle_text = "Copy && Open Anyway" if is_open_browser else "Copy Anyway"
            kind = "warning"
            title = "Complete Report Needed"
            heading = "Please Run Missing Check(s) First"

        dlg = StyledDialog(
            self,
            window_title=title,
            heading=heading,
            message="\n\n".join(sections),
            kind=kind,
            accept_text=accept_text,
            middle_text=middle_text,
            cancel_text="Cancel",
            default_accept=False,
            min_width=530,
        )
        rc = dlg.exec()
        if rc == 2:
            return True
        if rc == QDialog.DialogCode.Accepted:
            if action == "probe":
                self.deep_probe()
            else:
                self.capture_vrr_log()
            return False
        return False

    def copy_report(self) -> None:
        report = self.report_box.toPlainText()
        if not report.strip():
            self.statusBar().showMessage("No diagnostic report is ready to copy yet.")
            return
        if not self._confirm_report_readiness(is_open_browser=False):
            return
        QApplication.clipboard().setText(report)
        self.statusBar().showMessage("Copied sanitized report to clipboard (no serials/paths/usernames).")

    def _copy_and_open_feedback(self, url: str, target_name: str) -> None:
        report = self.report_box.toPlainText()
        copied = bool(report.strip())
        if copied and not self._confirm_report_readiness(is_open_browser=True):
            return
        if copied:
            QApplication.clipboard().setText(report)
        qurl = QUrl(url, QUrl.ParsingMode.StrictMode)
        if not _is_allowed_feedback_url(url) or not QDesktopServices.openUrl(qurl):
            prefix = (
                "Your sanitized report has been copied to the clipboard. "
                if copied
                else "No diagnostic report was ready to copy. "
            )
            _show_styled_message(
                self,
                title="Open Link Manually",
                heading=f"Could Not Open {target_name}",
                message=(
                    f"{prefix}"
                    f"Please open this link manually in your browser:\n\n{url}"
                ),
                kind="warning",
            )
            status_prefix = "Copied report — " if copied else ""
            self.statusBar().showMessage(f"{status_prefix}could not launch browser for {target_name}.")
            return
        if copied:
            self.statusBar().showMessage(
                f"Copied sanitized report & opened {target_name}. Review and paste it when ready."
            )
        else:
            self.statusBar().showMessage(f"Opened {target_name} (no report was ready to copy).")

    def copy_and_open_github(self) -> None:
        self._copy_and_open_feedback(GITHUB_ISSUE_URL, "GitHub Issues")

    def copy_and_open_reddit(self) -> None:
        self._copy_and_open_feedback(REDDIT_THREAD_URL, "the Reddit thread")

    def check_updates(self) -> None:
        if self._busy:
            return

        def _on_checked(result) -> None:
            if not result.update_available:
                self.statusBar().showMessage(result.message)
                _show_styled_message(self, title="Up to Date", heading="You're Up to Date", message=result.message, kind="success")
                return

            confirmed = _ask_styled_confirm(
                self,
                title="Update Available",
                heading=f"v{result.current_version} → v{result.latest_version}",
                message=(
                    f"Target ref: {result.target_ref}. Clones from GitHub into a temporary directory "
                    "and runs user-space install.sh (no sudo; backups and /etc/firmware/edid/ untouched)."
                ),
                kind="update",
                preview_label="Release Notes" if result.release_notes else "",
                preview_text=result.release_notes,
                accept_text="Update Now",
                cancel_text="Not Now",
                min_width=540,
            )
            if not confirmed:
                self.statusBar().showMessage(f"Update skipped (v{result.latest_version} available).")
                return

            def _on_updated(output: str) -> None:
                self.statusBar().showMessage(
                    f"Updated to v{result.latest_version}. Restart the app to load the new version."
                )
                dlg = StyledDialog(
                    self,
                    window_title="Update Complete",
                    heading=f"Updated to v{result.latest_version}",
                    message=(
                        f"{APP_DISPLAY_NAME} has been updated successfully. "
                        "Restart the app to start using the new version."
                    ),
                    kind="success",
                    details_text=output,
                    details_label="Show Install Details",
                    accept_text="Restart Now",
                    cancel_text="Later",
                    default_accept=True,
                    min_width=480,
                )
                if dlg.exec() == QDialog.DialogCode.Accepted:
                    launcher = Path.home() / ".local" / "bin" / "vrr-doctor"
                    ok = False
                    if launcher.is_file() and not launcher.is_symlink() and os.access(launcher, os.X_OK):
                        ok, _ = QProcess.startDetached(str(launcher), [])
                    if not ok:
                        ok, _ = QProcess.startDetached(sys.executable, ["-m", "vrr_doctor.gui"])
                    if ok:
                        self._closing = True
                        self._task_timer.stop()
                        for th in list(self._running_threads):
                            th.wait(500)
                        QApplication.quit()
                    else:
                        _show_styled_message(
                            self,
                            title="Restart Manually",
                            heading="Update Installed",
                            message=f"Could not relaunch automatically. Please close and reopen {APP_DISPLAY_NAME}.",
                            kind="warning",
                        )

            def _on_update_err(exc: Exception) -> None:
                self.statusBar().showMessage("Update failed.")
                _show_styled_message(self, title="Update Failed", heading="Update Failed", message=_format_exc(exc), kind="error")

            self._start_task(
                f"Updating to v{result.latest_version}",
                f"Downloading {result.target_ref} from GitHub…",
                lambda cb: perform_user_space_update(target_ref=result.target_ref, progress_cb=cb),
                _on_updated,
                _on_update_err,
            )

        def _on_check_err(exc: Exception) -> None:
            self.statusBar().showMessage("Update check failed.")
            _show_styled_message(self, title="Update Check Failed", heading="Could Not Check Updates", message=_format_exc(exc), kind="warning")

        self._start_task(
            "Checking for Updates",
            "Checking latest GitHub release…",
            lambda cb: check_for_updates(progress_cb=cb),
            _on_checked,
            _on_check_err,
        )

    def deep_probe(self) -> None:
        rep = self._current_connector()
        if not rep or self._busy:
            return

        def _on_ok(probe: dict[str, Any]) -> None:
            apply_privileged_probe(rep, probe)
            self._render_selected()
            self.statusBar().showMessage("Read-only DPCD / debugfs probe complete.")

        def _on_err(exc: Exception) -> None:
            if _is_auth_cancelled(exc):
                self.statusBar().showMessage("Deep Probe cancelled — no password entered, nothing changed.")
                return
            _show_styled_message(self, title="Deep Probe Failed", heading="Deep Probe Failed", message=_format_exc(exc), kind="warning")

        self._start_task(
            "Deep Probe",
            "Waiting for administrator authorization…",
            lambda cb: run_privileged_probe(rep, use_pkexec=True, progress_cb=cb),
            _on_ok,
            _on_err,
        )

    def capture_vrr_log(self) -> None:
        rep = self._current_connector()
        if not rep or self._busy:
            return

        if not _ask_styled_confirm(
            self,
            title="Capture Live VRR Log",
            heading="Unplug & Replug Monitor to Capture VRR Log",
            message=(
                "This captures the exact reason your graphics driver allows or blocks FreeSync / VRR:\n\n"
                "1. Enter your password when asked.\n"
                "2. Unplug and plug back in your monitor cable within 30 seconds.\n"
                "3. Temporary logging turns right back off automatically.\n\n"
                "Safe & private: uses a real cable replug (no forced screen reset) and keeps only "
                "simple numbers and flags — no raw logs or personal info."
            ),
            kind="info",
            accept_text="Start Live Capture",
            cancel_text="Cancel",
            min_width=500,
        ):
            return

        def _on_ok(log_data: dict[str, Any]) -> None:
            if log_data.get("restore_failed"):
                apply_kernel_vrr_log(rep, log_data)
                self._render_selected()
                _show_styled_message(
                    self,
                    title="Logging Restore Warning",
                    heading="Turn Temporary Logging Off Manually",
                    message=(
                        "Temporary graphics logging could not be turned back off automatically. "
                        "Run this command to reset it safely:\n\n"
                        "echo 0 | sudo tee /sys/module/drm/parameters/debug"
                    ),
                    kind="warning",
                )
                self.statusBar().showMessage("WARNING: could not turn temporary logging back off — see notice.")
                return
            if log_data.get("replug_detected") is False and rep.kernel_vrr_log is not None and rep.kernel_vrr_log.get("saw_caps_line"):
                self.statusBar().showMessage("No cable replug detected within 30s — kept previous log; logging turned off.")
                return
            apply_kernel_vrr_log(rep, log_data)
            self._render_selected()
            if log_data.get("replug_detected") is False:
                self.statusBar().showMessage("No cable replug detected within 30s — logging turned back off.")
            else:
                self.statusBar().showMessage("VRR log captured — temporary logging turned back off.")

        def _on_err(exc: Exception) -> None:
            if _is_auth_cancelled(exc):
                self.statusBar().showMessage("VRR log cancelled — nothing changed.")
                return
            _show_styled_message(
                self,
                title="VRR Log Failed",
                heading="Could Not Capture VRR Log",
                message=_format_exc(exc),
                kind="warning",
            )

        self._start_task(
            "Live VRR Log",
            "Waiting for administrator authorization…",
            lambda cb: capture_kernel_vrr_log(rep, use_pkexec=True, progress_cb=cb),
            _on_ok,
            _on_err,
        )

    def test_runtime_fix(self) -> None:
        rep = self._current_connector()
        if not rep or self._busy or not rep.edid or not rep.edid.patchable_range_flag:
            return
        try:
            raw = Path(rep.edid_path).read_bytes()
            _, meta = patch_edid_range_flag(raw)
        except Exception as exc:
            _show_styled_message(self, title="Patch Validation Failed", heading="Cannot Patch EDID", message=_format_exc(exc), kind="error")
            return

        diff_preview = (
            f"Connector:    {rep.short_name}\n"
            f"Range flag:   {meta['flags_offset']}  {meta['old_flag']} -> {meta['new_flag']} (Range Limits Only)\n"
            f"EDID csum:    0x7f  {meta['old_checksum']} -> {meta['new_checksum']}"
        )
        if not _ask_styled_confirm(
            self,
            title="Confirm RAM-Only Test",
            heading=f"Test 2-Byte EDID Fix on {rep.short_name}?",
            message=(
                "Saves a private backup + patched EDID under ~/.local/state/vrr-doctor/ and loads "
                "a temporary debugfs override. Nothing is saved to boot or firmware — your screen "
                "will blink once, and rebooting always restores stock state."
            ),
            kind="question",
            preview_label="Exact 2-Byte Diff",
            preview_text=diff_preview,
            accept_text="Run RAM Test",
            cancel_text="Cancel",
        ):
            return

        try:
            bundle_dir, _, patched_path, _ = prepare_patch_bundle(rep)
        except Exception as exc:
            _show_styled_message(self, title="Runtime Test Failed", heading="Could Not Create Backup", message=_format_exc(exc), kind="error")
            return

        def _on_ok(_) -> None:
            self.bundles[rep.connector] = (bundle_dir, patched_path)
            self.refresh(
                after_msg=(
                    f"RAM-only override applied on {rep.short_name}. "
                    "Enable Adaptive Sync in Display Settings and test in a game."
                ),
                preserve_probe=False,
            )

        def _on_err(exc: Exception) -> None:
            if _is_auth_cancelled(exc):
                self.statusBar().showMessage("RAM-only test cancelled — no override applied.")
                return
            _show_styled_message(self, title="Runtime Test Failed", heading="RAM-Only Test Failed", message=_format_exc(exc), kind="error")

        self._start_task(
            "Step 1: RAM-Only Test",
            "Waiting for administrator authorization…",
            lambda cb: apply_runtime_test(rep, patched_path, use_pkexec=True, progress_cb=cb),
            _on_ok,
            _on_err,
        )

    def revert_test(self) -> None:
        rep = self._current_connector()
        if not rep or self._busy:
            return

        def _on_ok(_) -> None:
            self.bundles.pop(rep.connector, None)
            self.refresh(after_msg=f"Reverted RAM-only override on {rep.short_name}.", preserve_probe=False)

        def _on_err(exc: Exception) -> None:
            if _is_auth_cancelled(exc):
                self.statusBar().showMessage("Revert cancelled — nothing changed.")
                return
            _show_styled_message(self, title="Revert Failed", heading="Revert Failed", message=_format_exc(exc), kind="error")

        self._start_task(
            "Revert RAM Test",
            "Waiting for administrator authorization…",
            lambda cb: revert_runtime_test(rep, use_pkexec=True, progress_cb=cb),
            _on_ok,
            _on_err,
        )

    def install_persistent(self) -> None:
        rep = self._current_connector()
        if not rep or self._busy or not self.sys_info:
            return
        sys_info = self.sys_info
        bundle = self.bundles.get(rep.connector)
        if not bundle and not (rep.edid and rep.edid.patchable_range_flag):
            return
        try:
            preview_path = bundle[1] if bundle else Path(STATE_ROOT) / "<timestamp>" / make_edid_filename(rep)
            plan = build_bazzite_install_plan(sys_info, rep, preview_path)
        except Exception as exc:
            _show_styled_message(self, title="Install Plan Failed", heading="Could Not Build Plan", message=_format_exc(exc), kind="error")
            return

        if not plan["supported"]:
            _show_styled_message(
                self,
                title="Manual Install Needed",
                heading="Automatic Install Unavailable",
                message=f"{plan['reason']}\n\nUse `vrr-doctor-cli patch` or Step 1 first to generate a patched EDID.",
                kind="info",
            )
            return

        if not _ask_styled_confirm(
            self,
            title="Confirm Persistent Install",
            heading=f"Install Persistent Fix for {rep.short_name}?",
            message=(
                f"{plan['reason']}\n\nYour previous GRUB deployment stays intact as a fallback, "
                "and a revert script is saved in your private backup folder."
            ),
            kind="question",
            preview_label="Exact Changes (Bazzite / rpm-ostree)",
            preview_text="\n".join(plan["install_commands"]),
            accept_text="Install Permanently",
            cancel_text="Cancel",
            min_width=580,
        ):
            return

        try:
            if not bundle:
                bundle_dir, _, patched_path, _ = prepare_patch_bundle(rep)
            else:
                bundle_dir, patched_path = bundle
        except Exception as exc:
            _show_styled_message(self, title="Persistent Install Failed", heading="Could Not Create Backup", message=_format_exc(exc), kind="error")
            return

        def _on_ok(output: str) -> None:
            self.bundles[rep.connector] = (bundle_dir, patched_path)
            _show_styled_message(
                self,
                title="Persistent Install Complete",
                heading="Persistent Fix Staged",
                message=(
                    "The EDID override and kernel arguments have been staged for your next boot. "
                    "Reboot when ready to verify FreeSync / VRR stays active."
                ),
                kind="success",
                details_text=output,
                details_label="Show Install Details",
                accept_text="Done",
            )
            self.statusBar().showMessage("Persistent install staged. Reboot to verify before deleting any backup.")

        def _on_err(exc: Exception) -> None:
            if _is_auth_cancelled(exc):
                self.statusBar().showMessage("Persistent install cancelled — nothing changed.")
                return
            _show_styled_message(self, title="Persistent Install Failed", heading="Install Failed", message=_format_exc(exc), kind="error")

        self._start_task(
            "Step 2: Installing Permanently",
            "Waiting for administrator authorization…",
            lambda cb: apply_bazzite_persistent(sys_info, rep, patched_path, bundle_dir, use_pkexec=True, progress_cb=cb),
            _on_ok,
            _on_err,
        )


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
