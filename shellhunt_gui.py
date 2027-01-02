from __future__ import annotations

import json
import math
import sys
import time
from datetime import datetime
from pathlib import Path
from threading import Event

try:
    from PySide6.QtCore import QObject, QThread, Signal, Qt, QPropertyAnimation, QEasingCurve, QPointF, QRectF, QTimer, QUrl
    from PySide6.QtGui import QAction, QFont, QPainter, QPainterPath, QPen, QBrush, QColor, QPolygonF, QLinearGradient, QIcon, QPixmap, QDesktopServices, QGuiApplication, QTextCursor, QTextCharFormat
    from PySide6.QtWidgets import (
        QApplication, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel,
        QMainWindow, QMessageBox, QPushButton, QProgressBar, QStackedWidget, QButtonGroup,
        QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget, QComboBox, QLineEdit, QGraphicsOpacityEffect,
        QGridLayout, QScrollArea, QTabWidget, QProgressDialog, QSizePolicy, QDialog, QTextBrowser, QDialogButtonBox, QToolTip, QGraphicsDropShadowEffect, QListWidget, QInputDialog, QMenu, QPlainTextEdit, QTextEdit, QCheckBox, QStackedLayout
    )
except ModuleNotFoundError as exc:
    if exc.name and exc.name.startswith("PySide6"):
        print(
            "ShellHunt GUI dependency is missing. Install it with: "
            "python -m pip install -r requirements-gui.txt",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    raise

from shellhunt import __version__
from shellhunt.scanner import (Allowlist, FileResult, apply_allowlist, apply_wordpress_check,
    compare_baseline, create_baseline, load_allowlist, load_rules, save_allowlist, scan_directory)
from shellhunt.wordpress import check_wordpress
from shellhunt.yara_rules import default_yara_rules, load_yara_rules
from shellhunt.remediation import build_remediation_guide, guide_to_text
from shellhunt.reporting import build_report, write_html_report, write_json_report, write_pdf_report, write_text_report
from shellhunt.i18n import tr
from shellhunt import preferences as prefs
from shellhunt import updater
from shellhunt.findings import unified_rows, filter_rows, badge_counts


APP_NAME = "ShellHunt Desktop"
APP_VERSION = __version__


def _scrollable(page):
    """Wrap a page so small windows / high DPI scroll instead of clipping."""
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setWidget(page)
    scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    return scroll


def _fit_to_screen(widget, width, height):
    """Size a dialog/window to fit the available screen (any DPI)."""
    screen = QGuiApplication.primaryScreen()
    if screen is not None:
        avail = screen.availableGeometry()
        width = min(width, max(320, int(avail.width() * 0.94)))
        height = min(height, max(240, int(avail.height() * 0.92)))
    widget.setMinimumSize(min(320, width), min(240, height))
    widget.resize(width, height)


def _qt_alive(obj) -> bool:
    """True while the underlying C++ Qt object still exists.

    Widgets scheduled with deleteLater() (e.g. expired toasts) leave a
    Python wrapper behind; touching it raises "Internal C++ object
    already deleted". Always guard stored widget references with this.
    """
    if obj is None:
        return False
    try:
        from shiboken6 import isValid
        return bool(isValid(obj))
    except Exception:
        try:
            obj.objectName()
            return True
        except RuntimeError:
            return False


DARK_STYLE = """
QWidget { background:#0a1020; color:#e7edf7; font-family:'Segoe UI','Arial',sans-serif; font-size:13px; }
QMainWindow { background:#0a1020; }
QMenuBar { background:#0d1628; color:#aab8cc; border-bottom:1px solid #1c2b43; padding:5px 10px; }
QMenuBar::item { padding:7px 11px; border-radius:6px; }
QMenuBar::item:selected { background:#1b2b45; color:#fff; }
QMenu { background:#111d31; color:#e7edf7; border:1px solid #2a3b56; padding:6px; }
QMenu::item { padding:8px 24px; border-radius:5px; }
QMenu::item:selected { background:#1c3555; }
QFrame#Sidebar { background:#080f20; border-right:1px solid #182c4b; }
QLabel#Brand { color:#f7faff; font-size:22px; font-weight:800; padding:2px 3px; }
QLabel#BrandAccent { color:#25c7ff; font-size:11px; font-weight:700; }
QLabel#Muted { color:#b8cbe4; } /* readable body text, never purple */
QLabel#PageTitle { color:#f4f7fc; font-size:27px; font-weight:700; }
QLabel#Metric { color:#f5f8ff; font-size:26px; font-weight:750; }
QLabel#Eyebrow { color:#8ea2bd; font-size:10px; font-weight:700; }
QPushButton#HistoryButton { background:#101c31; border:1px solid #24405f; border-radius:8px; padding:6px 14px; font-size:16px; font-weight:800; color:#cfe6ff; }
QPushButton#HistoryButton:hover:enabled { background:#1b2b45; color:#fff; }
QPushButton#HistoryButton:disabled { color:#43536b; border-color:#1a3022; background:#0b1425; }
QLabel#Badge { color:#fff; background:#e8264a; border-radius:9px; padding:1px 7px; font-size:11px; font-weight:800; }
QFrame#SystemCard { background:#07231f; border:1px solid #0d7a5c; border-radius:13px; }
QLabel#SystemTitle { color:#19e39a; font-size:14px; font-weight:800; }
QLabel#VersionPill { color:#04150e; background:#19e39a; border-radius:9px; padding:3px 10px; font-weight:800; }
QPushButton#LinkButton { background:transparent; border:0; color:#25c7ff; padding:4px 6px; font-weight:700; }
QPushButton#LinkButton:hover { color:#8fe9ff; background:transparent; }
QLabel#StatusPill { color:#79e3c1; background:#102d2c; border:1px solid #1d5b51; border-radius:10px; padding:7px 12px; font-size:11px; font-weight:700; }
QFrame#TopBar { background:#0d1729; border:1px solid #1e2d45; border-radius:13px; }
QFrame#Panel, QFrame#MetricCard { background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0b1d3a,stop:0.55 #09172e,stop:1 #120f2e); border:1px solid #1d4e8a; border-radius:14px; }
QFrame#Panel:hover, QFrame#MetricCard:hover { border-color:#27aaff; }
QFrame#MetricCard { padding:3px; }
QPushButton { background:#183021; color:#dce7f5; border:1px solid #2a405d; border-radius:9px; padding:7px 10px; font-weight:650; }
QPushButton#CompactButton { padding:6px 8px; font-size:12px; }
QPushButton:hover { background:#203653; border-color:#3b587b; }
QPushButton:pressed { background:#142238; }
QPushButton#Primary { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #087fca,stop:1 #5228b8); color:#fff; border:1px solid #28baff; }
QPushButton#Primary:hover { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0a9be8,stop:1 #6a3ee0); }
QPushButton#Primary:pressed { background:#1068b0; }
QPushButton#StopButton { background:#3a1220; color:#ff8fa8; border:1px solid #8a2440; }
QPushButton#StopButton:hover { background:#4d1629; border-color:#e8264a; }
QLabel#Verdict { font-size:13px; font-weight:800; padding:5px 12px; border-radius:9px; }
QLabel#StatValue { color:#f5f8ff; font-size:15px; font-weight:800; }
QLabel#StatLabel { color:#8fd8ff; font-size:10px; font-weight:700; }
QTableWidget#ReportTable { background:#081426; border:1px solid #1c3559; border-radius:9px; }
QTableWidget#ReportTable::item { padding:4px 8px; }
QScrollArea { border:0; background:transparent; }
QPushButton#NavButton { background:transparent; color:#9aabc2; border:1px solid transparent; border-radius:9px; text-align:left; padding:7px 12px; font-weight:600; }
QPushButton#NavButton:hover { background:#14243a; color:#eaf2ff; }
QPushButton#NavButton:checked { color:#fff; background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #087fca,stop:1 #5228b8); border:1px solid #28baff; }
QPushButton:disabled { color:#64748b; background:#131f31; border-color:#202e43; }
QLineEdit, QComboBox { background:#0d192b; color:#e7edf7; border:1px solid #2a3d58; border-radius:9px; padding:9px 11px; selection-background-color:#176eb4; }
QLineEdit:focus, QComboBox:focus { border:1px solid #278bd0; }
QComboBox::drop-down { border:0; width:26px; }
QComboBox QAbstractItemView { background:#111d31; color:#e7edf7; border:1px solid #2a3d58; selection-background-color:#1c3555; }
QTableWidget { background:#0e192b; alternate-background-color:#121f33; color:#dce6f4; border:1px solid #263852; border-radius:11px; gridline-color:#1c2b42; selection-background-color:#1b3b5e; selection-color:#fff; }
QHeaderView::section { background:#15243a; color:#9fb0c6; padding:12px 10px; border:0; border-bottom:1px solid #2a3b55; font-weight:700; }
QTableWidget::item { padding:9px; border-bottom:1px solid #1b2a40; }
QProgressBar { background:#1a2a40; border:0; border-radius:5px; height:9px; text-align:center; color:#dce7f5; }
QProgressBar::chunk { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #087fca,stop:0.6 #20c8ff,stop:1 #7b4dff); border-radius:5px; }
QStatusBar { background:#0d1729; color:#8497b1; border-top:1px solid #1c2b43; }
QToolTip { color:#f4f7fc; background:#17263d; border:1px solid #3a5272; padding:6px 8px; }
QScrollBar:vertical { background:#0d1729; width:10px; margin:2px; }
QScrollBar::handle:vertical { background:#30445f; min-height:25px; border-radius:4px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
"""


class ScanWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)
    progress = Signal(int, int, str)
    stopped = Signal()

    def __init__(self, root: Path, rules_path: Path | None, cancel_event: Event, yara_path: Path | None = None):
        super().__init__()
        self.root = root
        self.rules_path = rules_path
        self.yara_path = yara_path
        self.cancel_event = cancel_event

    def run(self):
        try:
            if self.rules_path:
                rules = load_rules(self.rules_path)
            else:
                from shellhunt.rules_feed import user_rules_path
                updated = user_rules_path()
                rules = load_rules(updated) if updated else load_rules()
            results = scan_directory(
                self.root,
                rules=rules,
                progress_callback=self.progress.emit,
                cancel_check=self.cancel_event.is_set,
                yara_rules=(default_yara_rules() + load_yara_rules(self.yara_path))
                if self.yara_path else None, workers=4, cms_whitelist=True,
            )
            if self.cancel_event.is_set():
                self.stopped.emit()
            self.finished.emit(results)
        except Exception as exc:
            self.failed.emit(str(exc))

class _AiKeyTestWorker(QObject):
    done = Signal(dict)

    def __init__(self, key):
        super().__init__(); self.key = key

    def run(self):
        from shellhunt.assistant import test_api_key
        self.done.emit(test_api_key(self.key))


class FrontendWorker(QObject):
    """Runs the v5.6/v5.7 remote frontend scan off the UI thread."""
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, url: str):
        super().__init__()
        self.url = url

    def run(self):
        try:
            from shellhunt.frontend import scan_url
            self.finished.emit(scan_url(self.url))
        except Exception as exc:
            self.failed.emit(str(exc))


def format_count(value: int) -> str:
    """Comma-format a real count for dashboard display."""
    return f"{int(value):,}"


def share_text(part: int, whole: int, noun: str = "of scanned files") -> str:
    if whole <= 0:
        return "No scan yet"
    return f"{100 * part / whole:.1f}% {noun}"


def donut_center_text(counts):
    """(percent, label) for the donut centre — largest share, no overlap."""
    values = [counts.get(k, 0) for k in ("High", "Medium", "Low")]
    total = sum(values)
    if not total:
        return "0", "No scan"
    largest = ("High", "Medium", "Low")[values.index(max(values))]
    return f"{100 * max(values) / total:.0f}%", largest


def severity_dot_text(name, count):
    return f"● {count:,}"


class ShineProgressBar(QProgressBar):
    """Progress bar with a moving shine sweep while scanning."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(40)
        self._timer.timeout.connect(self._tick)

    def _tick(self):
        self._phase = (self._phase + 0.04) % 1.4
        self.update()

    def setValue(self, value):  # noqa: N802 - Qt API name
        super().setValue(value)
        active = self.maximum() > 0 and 0 < value < self.maximum()
        if active and not self._timer.isActive():
            self._timer.start()
        elif not active:
            self._timer.stop()
        self.update()

    def paintEvent(self, event):
        super().paintEvent(event)
        if not self._timer.isActive() or self.maximum() <= 0:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        fill_w = self.width() * max(0, min(1, self.value() / self.maximum()))
        shine_x = fill_w * self._phase - 30
        gradient = QLinearGradient(shine_x, 0, shine_x + 60, 0)
        gradient.setColorAt(0, QColor(255, 255, 255, 0))
        gradient.setColorAt(0.5, QColor(255, 255, 255, 110))
        gradient.setColorAt(1, QColor(255, 255, 255, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawRoundedRect(QRectF(0, 0, fill_w, self.height()), 5, 5)
        painter.end()


def _gradient_text(painter, rect, text, font, colors=("#ffffff", "#25c7ff"), alignment=Qt.AlignmentFlag.AlignLeft):
    painter.setFont(font)
    text_width = painter.fontMetrics().horizontalAdvance(text)
    start_x = rect.left() + max(0, (rect.width() - text_width) / 2) if alignment == Qt.AlignmentFlag.AlignCenter else rect.left()
    gradient = QLinearGradient(start_x, 0, start_x + max(text_width, 1), 0)
    gradient.setColorAt(0, QColor(colors[0]))
    gradient.setColorAt(1, QColor(colors[1]))
    painter.setPen(QPen(QBrush(gradient), 1))
    painter.drawText(rect, alignment | Qt.AlignmentFlag.AlignVCenter, text)


class GradientLabel(QLabel):
    """Gradient brand/title label; colors follow the active theme so the
    title stays readable on the light theme too (v5.7.7)."""

    _colors = ("#ffffff", "#25c7ff")

    @classmethod
    def set_theme_colors(cls, light: bool) -> None:
        cls._colors = ("#0b1c33", "#087fca") if light else ("#ffffff", "#25c7ff")

    def __init__(self, text, font_size=22, alignment=Qt.AlignmentFlag.AlignLeft):
        super().__init__(text)
        self._font_size = font_size
        self._alignment = alignment
        self.setMinimumHeight(font_size + 12)
        # Never let a decorative heading dictate the window width: it
        # shrinks/elides with its panel instead of pushing cards off-screen.
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)

    def sizeHint(self):
        from PySide6.QtGui import QFontMetrics
        font = QFont("Segoe UI", self._font_size, QFont.Weight.ExtraBold)
        return QFontMetrics(font).size(0, self.text()) + type(self.minimumSize())(4, 12)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = self._font_size
        font = QFont("Segoe UI", size, QFont.Weight.ExtraBold)
        painter.setFont(font)
        while size > 9 and painter.fontMetrics().horizontalAdvance(self.text()) > max(0, self.width() - 4):
            size -= 1
            font = QFont("Segoe UI", size, QFont.Weight.ExtraBold)
            painter.setFont(font)
        text = painter.fontMetrics().elidedText(
            self.text(), Qt.TextElideMode.ElideRight, max(0, self.width() - 4))
        _gradient_text(painter, self.rect(), text, font, colors=self._colors, alignment=self._alignment)
        painter.end()


class Sparkline(QWidget):
    """Mini line drawn only from real per-file scores; empty before a scan."""

    def __init__(self, accent, parent=None):
        super().__init__(parent)
        self.accent = QColor(accent)
        self.values = []
        self.setFixedHeight(14)

    def set_values(self, values):
        self.values = [max(0, min(100, int(v))) for v in values]
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if len(self.values) < 2:
            painter.setPen(QPen(QColor(90, 120, 160, 90), 1, Qt.PenStyle.DashLine))
            painter.drawLine(2, self.height() - 4, self.width() - 2, self.height() - 4)
            painter.end()
            return
        rect = self.rect().adjusted(2, 3, -2, -3)
        points = [QPointF(rect.left() + rect.width() * i / (len(self.values) - 1),
                           rect.bottom() - rect.height() * v / 100) for i, v in enumerate(self.values)]
        area = QPainterPath(points[0])
        for pt in points[1:]:
            area.lineTo(pt)
        area.lineTo(rect.right(), rect.bottom())
        area.lineTo(rect.left(), rect.bottom())
        area.closeSubpath()
        fill = QColor(self.accent)
        fill.setAlpha(55)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(fill)
        painter.drawPath(area)
        painter.setPen(QPen(self.accent, 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPolyline(QPolygonF(points))
        painter.end()


class MetricCard(QFrame):
    def __init__(self, label: str, icon: str = "●", accent: str = "#12bfff", value: str = "0"):
        super().__init__()
        self.setObjectName("MetricCard")
        self.accent = accent
        layout = QVBoxLayout(self)
        layout.setSpacing(2)
        layout.setContentsMargins(8, 6, 8, 6)
        top = QHBoxLayout()
        tile = QLabel(icon)
        tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        tile.setFixedSize(28, 28)
        c = QColor(accent)
        tile.setStyleSheet(f"background:rgba({c.red()},{c.green()},{c.blue()},38); color:{accent}; border:1px solid {accent}; border-radius:10px; font-size:18px; font-weight:800;")
        top.addWidget(tile)
        caption = QLabel(label)
        self.caption = caption
        caption.setWordWrap(True)
        caption.setStyleSheet("color:#c7d5ea; font-size:12px; font-weight:650;")
        caption.setMinimumWidth(0)
        caption.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        top.addWidget(caption, 1)
        layout.addLayout(top)
        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        self.value = QLabel(value)
        self.value.setObjectName("Metric")
        bottom.addWidget(self.value)
        self.sublabel = QLabel("No scan yet")
        self.sublabel.setObjectName("Muted")
        self.sublabel.setWordWrap(True)
        self.sublabel.setMinimumWidth(0)
        self.sublabel.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        bottom.addWidget(self.sublabel, 1)
        layout.addLayout(bottom)
        self.sparkline = Sparkline(accent)
        layout.addWidget(self.sparkline)
        self._displayed = 0
        self._target = 0
        self._count_timer = QTimer(self)
        self._count_timer.setInterval(16)
        self._count_timer.timeout.connect(self._count_tick)
        self._alert = False
        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(60)
        self._pulse_timer.timeout.connect(self._pulse_tick)
        self._pulse_phase = 0.0
        self._base_style = ""

    def set_caption(self, text):
        self.caption.setText(text)

    def _count_tick(self):
        step = max(1, abs(self._target - self._displayed) // 6)
        if self._displayed < self._target:
            self._displayed = min(self._target, self._displayed + step)
        else:
            self._displayed = max(self._target, self._displayed - step)
        self.value.setText(format_count(self._displayed))
        if self._displayed == self._target:
            self._count_timer.stop()

    def finish_count_up(self):
        self._count_timer.stop()
        self._displayed = self._target
        self.value.setText(format_count(self._displayed))

    def set_alert(self, active: bool):
        """Subtle red glow pulse, only while High findings exist."""
        if active == self._alert:
            return
        self._alert = active
        if active:
            if not self._base_style:
                self._base_style = self.styleSheet()
            shadow = QGraphicsDropShadowEffect(self)
            shadow.setColor(QColor("#ff365e"))
            shadow.setOffset(0, 0)
            shadow.setBlurRadius(18)
            self.setGraphicsEffect(shadow)
            self._pulse_timer.start()
        else:
            self._pulse_timer.stop()
            self.setGraphicsEffect(None)
            if self._base_style:
                self.setStyleSheet(self._base_style)

    def _pulse_tick(self):
        self._pulse_phase += 0.35
        glow = 14 + int(10 * (0.5 + 0.5 * math.sin(self._pulse_phase)))
        effect = self.graphicsEffect()
        if effect is not None:
            effect.setBlurRadius(glow)

    def set_value(self, value, sublabel=None, spark_values=None):
        if isinstance(value, int):
            self._target = value
            if value == self._displayed:
                self.value.setText(format_count(value))
            else:
                self._count_timer.start()
        else:
            self._count_timer.stop()
            self.value.setText(str(value))
        if sublabel is not None:
            self.sublabel.setText(sublabel)
        if spark_values is not None:
            self.sparkline.set_values(spark_values)


class WaveFooter(QWidget):
    """Decorative neon wave under the sidebar status card (reference motif)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(44)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        for color, amp, phase in (("#12bfff", 13, 0.0), ("#7b4dff", 17, 1.4)):
            path = QPainterPath()
            for x in range(0, self.width() + 4, 4):
                y = self.height() / 2 + amp * math.sin(phase + x / 34)
                path.moveTo(x, y) if x == 0 else path.lineTo(x, y)
            painter.setPen(QPen(QColor(color), 2))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)
        painter.end()


def draw_brand_mark(painter: QPainter, rect: QRectF) -> None:
    """Draw the ShellHunt-Pro logo inside *rect* (v5.7.6 redesign).

    Ultra-professional red-blue neon mark: dark rounded tile, bold
    gradient shield (cyan-blue left, red right edge), hooded analyst
    silhouette with glowing eyes, and a thick white magnifier. Designed
    on a 150x150 canvas with heavy strokes and no fine detail, so it
    stays crisp and recognizable from 16px taskbar to large installer
    artwork, on light and dark desktops alike. Single shared drawing:
    sidebar, window/taskbar icon and scripts/make_icon.py (EXE +
    installer + wizard) can never drift apart.
    """
    painter.save()
    painter.translate(rect.left(), rect.top())
    painter.scale(rect.width() / 150, rect.height() / 150)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    # Dark rounded tile with red-blue neon rim (contrast on any desktop).
    tile = QPainterPath()
    tile.addRoundedRect(QRectF(4, 4, 142, 142), 30, 30)
    bg = QLinearGradient(0, 0, 150, 150)
    bg.setColorAt(0, QColor("#0b1e3f"))
    bg.setColorAt(1, QColor("#050a18"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(bg)
    painter.drawPath(tile)
    rim = QLinearGradient(0, 0, 150, 150)
    rim.setColorAt(0, QColor("#22d3ff"))
    rim.setColorAt(0.55, QColor("#3b82f6"))
    rim.setColorAt(1, QColor("#ff2d55"))
    painter.setPen(QPen(rim, 5))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(tile)
    # Bold shield: blue gradient body, red accent on the right edge.
    shield = QPainterPath()
    shield.moveTo(75, 18)
    shield.lineTo(118, 36)
    shield.lineTo(112, 88)
    shield.quadTo(108, 112, 75, 130)
    shield.quadTo(42, 112, 38, 88)
    shield.lineTo(32, 36)
    shield.closeSubpath()
    body = QLinearGradient(32, 18, 118, 130)
    body.setColorAt(0, QColor("#0e3a75"))
    body.setColorAt(1, QColor("#071a38"))
    painter.setPen(QPen(QColor("#38e1ff"), 6, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.setBrush(body)
    painter.drawPath(shield)
    painter.setPen(QPen(QColor("#ff2d55"), 6, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    painter.drawLine(118, 36, 112, 88)
    # Hooded analyst silhouette + glowing eyes (kept bold, no fine detail).
    hood = QPainterPath()
    hood.moveTo(52, 96)
    hood.quadTo(50, 58, 62, 44)
    hood.quadTo(75, 34, 88, 44)
    hood.quadTo(100, 58, 98, 96)
    hood.quadTo(86, 106, 75, 106)
    hood.quadTo(64, 106, 52, 96)
    hood.closeSubpath()
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#020817"))
    painter.drawPath(hood)
    painter.setPen(QPen(QColor("#4be1ff"), 5, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    painter.drawLine(60, 72, 69, 69)
    painter.drawLine(81, 69, 90, 72)
    # Thick white magnifier overlapping the shield corner.
    painter.setPen(QPen(QColor("#ffffff"), 9))
    painter.setBrush(QColor(10, 42, 84, 235))
    painter.drawEllipse(QRectF(88, 84, 38, 38))
    painter.setPen(QPen(QColor("#22d3ff"), 4))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawEllipse(QRectF(97, 93, 20, 20))
    painter.setPen(QPen(QColor("#ffffff"), 11, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    painter.drawLine(118, 114, 134, 132)
    painter.restore()


def make_brand_pixmap(size: int = 256) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    draw_brand_mark(painter, QRectF(0, 0, size, size))
    painter.end()
    return pixmap


def draw_ai_mascot(painter: QPainter, rect: QRectF, notify: bool = False) -> None:
    """Cute professional AI mascot (v6.0.4): shield body + robot face.

    One shared vector drawing for the floating bubble, chat panel and
    installer wizard artwork (scripts/make_icon.py), so they never drift.
    Bold shapes only — crisp from 62px bubble to large artwork.
    """
    painter.save()
    painter.translate(rect.left(), rect.top())
    painter.scale(rect.width() / 150, rect.height() / 150)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    # Antenna with glowing tip
    painter.setPen(QPen(QColor("#2de2ff"), 6, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    painter.drawLine(75, 26, 75, 12)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#ff365e"))
    painter.drawEllipse(QRectF(66, 3, 18, 18))
    # Shield body, red-blue neon gradient like the brand mark
    shield = QPainterPath()
    shield.moveTo(75, 24); shield.lineTo(122, 42); shield.lineTo(116, 94)
    shield.quadTo(112, 122, 75, 140)
    shield.quadTo(38, 122, 34, 94); shield.lineTo(28, 42)
    shield.closeSubpath()
    body = QLinearGradient(28, 24, 122, 140)
    body.setColorAt(0, QColor("#123a7d")); body.setColorAt(1, QColor("#071a38"))
    painter.setPen(QPen(QColor("#2de2ff"), 6, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.setBrush(body); painter.drawPath(shield)
    painter.setPen(QPen(QColor("#ff2d55"), 6, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    painter.drawLine(122, 42, 116, 94)
    # Robot face screen
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#04101f"))
    painter.drawRoundedRect(QRectF(44, 48, 62, 52), 16, 16)
    # Happy glowing eyes + smile
    painter.setBrush(QColor("#4be1ff"))
    painter.drawEllipse(QRectF(56, 64, 11, 15))
    painter.drawEllipse(QRectF(83, 64, 11, 15))
    painter.setBrush(QColor("#ffffff"))
    painter.drawEllipse(QRectF(59, 66, 4, 5))
    painter.drawEllipse(QRectF(86, 66, 4, 5))
    painter.setPen(QPen(QColor("#4be1ff"), 5, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    smile = QPainterPath(); smile.moveTo(64, 86)
    smile.quadTo(75, 95, 86, 86); painter.drawPath(smile)
    # Cute cheeks
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(255, 92, 200, 170))
    painter.drawEllipse(QRectF(47, 82, 12, 8))
    painter.drawEllipse(QRectF(91, 82, 12, 8))
    if notify:  # chat badge
        painter.setBrush(QColor("#ff365e"))
        painter.setPen(QPen(QColor("#ffffff"), 4))
        painter.drawEllipse(QRectF(108, 18, 34, 34))
        painter.setPen(QColor("#ffffff"))
        painter.setFont(QFont("Segoe UI", 20, QFont.Weight.ExtraBold))
        painter.drawText(QRectF(108, 18, 34, 34),
                         Qt.AlignmentFlag.AlignCenter, "!")
    painter.restore()


def make_ai_mascot_pixmap(size: int = 128, notify: bool = False) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    draw_ai_mascot(painter, QRectF(0, 0, size, size), notify=notify)
    painter.end()
    return pixmap


class BrandMark(QWidget):
    """Neon shield logo with a hooded analyst and magnifier, drawn in vector."""
    def __init__(self, parent=None, size=118):
        super().__init__(parent)
        self.setFixedSize(size, size)

    def set_size(self, size):
        if self.width() != size:
            self.setFixedSize(size, size)

    def paintEvent(self, event):
        painter = QPainter(self)
        draw_brand_mark(painter, QRectF(self.rect()))
        painter.end()


class RiskTrendChart(QWidget):
    """Plots actual per-file scores from the most recent scan."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.values = []
        self.labels = []
        self.axis = "Finding"
        self._hover = None
        self.setMinimumHeight(92)
        self.setMouseTracking(True)

    def set_values(self, values, labels=None, axis="Finding"):
        self.values = [max(0, min(100, int(v))) for v in values[:20]]
        self.labels = list(labels or [])[:20]
        self.axis = axis or "Finding"
        self._hover = None
        self.update()

    def _plot_rect(self):
        return self.rect().adjusted(42, 12, -18, -30)

    def _points(self):
        rect = self._plot_rect()
        if len(self.values) < 2:
            return []
        return [QPointF(rect.left() + rect.width() * i / (len(self.values) - 1),
                        rect.bottom() - rect.height() * v / 100)
                for i, v in enumerate(self.values)]

    def mouseMoveEvent(self, event):  # noqa: N802 - Qt API name
        points = self._points()
        if not points:
            return
        pos = event.position()
        nearest = min(range(len(points)), key=lambda i: abs(points[i].x() - pos.x()))
        if abs(points[nearest].x() - pos.x()) <= 24:
            self._hover = nearest
            name = self.labels[nearest] if nearest < len(self.labels) else f"{self.axis} {nearest + 1}"
            QToolTip.showText(event.globalPosition().toPoint(),
                              f"{name}\nRisk score: {self.values[nearest]}/100", self)
        else:
            self._hover = None
            QToolTip.hideText()
        self.update()

    def leaveEvent(self, event):  # noqa: N802 - Qt API name
        self._hover = None
        QToolTip.hideText()
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect().adjusted(42, 12, -18, -30)
        painter.setPen(QPen(QColor("#1a3559"), 1, Qt.PenStyle.DashLine))
        for i in range(5):
            y = rect.top() + rect.height() * i / 4
            painter.drawLine(int(rect.left()), int(y), int(rect.right()), int(y))
            painter.setPen(QColor("#7e9cbd"))
            painter.drawText(3, int(y + 4), str(100 - i * 25))
            painter.setPen(QPen(QColor("#1a3559"), 1, Qt.PenStyle.DashLine))
        if len(self.values) < 2:
            painter.setPen(QColor("#91a5c2"))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, "Run a scan to view risk scores")
            painter.end()
            return
        points = []
        for i, value in enumerate(self.values):
            x = rect.left() + rect.width() * i / (len(self.values) - 1)
            y = rect.bottom() - rect.height() * value / 100
            points.append(QPointF(x, y))
        path = QPolygonF(points)
        gradient = QLinearGradient(rect.topLeft(), rect.bottomLeft())
        gradient.setColorAt(0, QColor(16, 190, 255, 150))
        gradient.setColorAt(1, QColor(92, 70, 255, 8))
        from PySide6.QtGui import QPainterPath
        curve = QPainterPath(points[0])
        for prev, point in zip(points, points[1:]):
            mid = QPointF((prev.x() + point.x()) / 2, (prev.y() + point.y()) / 2)
            curve.quadTo(prev, mid)
        curve.lineTo(points[-1])
        area = QPainterPath(curve)
        area.lineTo(rect.right(), rect.bottom())
        area.lineTo(rect.left(), rect.bottom())
        area.closeSubpath()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawPath(area)
        line_gradient = QLinearGradient(rect.topLeft(), rect.topRight())
        line_gradient.setColorAt(0, QColor("#16caff"))
        line_gradient.setColorAt(1, QColor("#7864ff"))
        painter.setPen(QPen(QBrush(line_gradient), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPath(curve)
        painter.setBrush(QColor("#06142a"))
        painter.setPen(QPen(QColor("#a7f1ff"), 2))
        for point in points:
            painter.drawEllipse(point, 4, 4)
        if self._hover is not None and self._hover < len(points):
            painter.setBrush(QColor("#ff5c7a"))
            painter.setPen(QPen(QColor("#ffffff"), 2))
            painter.drawEllipse(points[self._hover], 7, 7)
        # max-score callout (real value from this scan)
        peak = max(range(len(self.values)), key=lambda i: self.values[i])
        label = f"Max score {self.values[peak]}"
        painter.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        width = painter.fontMetrics().horizontalAdvance(label) + 18
        box = QRectF(min(max(points[peak].x() - width / 2, rect.left()), rect.right() - width),
                     max(points[peak].y() - 34, rect.top()), width, 24)
        painter.setPen(QPen(QColor("#2a6ea8"), 1))
        painter.setBrush(QColor(8, 22, 44, 235))
        painter.drawRoundedRect(box, 7, 7)
        painter.setPen(QColor("#dff4ff"))
        painter.drawText(box, Qt.AlignmentFlag.AlignCenter, label)
        painter.setFont(QFont("Segoe UI", 9))
        painter.setPen(QColor("#8298b8"))
        painter.drawText(int(rect.left()), int(rect.bottom() + 21), f"{self.axis} 1")
        tail = f"{self.axis} {len(self.values)}  →"
        painter.drawText(int(rect.right() - painter.fontMetrics().horizontalAdvance(tail)), int(rect.bottom() + 21), tail)
        painter.end()


class RiskDonutChart(QWidget):
    """Risk distribution ring derived from the current scan result counts."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.counts = {"High": 0, "Medium": 0, "Low": 0}
        self.setMinimumSize(76, 76)

    def set_counts(self, counts):
        self.counts = dict(counts)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = min(self.width(), self.height()) - 28
        rect = QRectF((self.width() - size) / 2, (self.height() - size) / 2, size, size)
        total = sum(self.counts.values())
        colors = [QColor("#ff365e"), QColor("#ffa51f"), QColor("#08d69b")]
        values = [self.counts.get(k, 0) for k in ("High", "Medium", "Low")]
        painter.setPen(QPen(QColor("#182e4b"), 18, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawArc(rect, 90 * 16, -360 * 16)
        if total:
            start = 90 * 16
            for value, color in zip(values, colors):
                span = int(-360 * 16 * value / total)
                painter.setPen(QPen(color, 18, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                painter.drawArc(rect, start, span)
                start += span
        percent, label = donut_center_text(self.counts)
        inner = rect.adjusted(12, 12, -12, -12)
        painter.setPen(QColor("#f5f8ff"))
        font_size = max(12, int(size * 0.17))
        painter.setFont(QFont("Segoe UI", font_size, QFont.Weight.ExtraBold))
        while font_size > 9 and painter.fontMetrics().horizontalAdvance(percent) > inner.width():
            font_size -= 1
            painter.setFont(QFont("Segoe UI", font_size, QFont.Weight.ExtraBold))
        painter.drawText(inner.adjusted(0, -9, 0, -9),
                         Qt.AlignmentFlag.AlignCenter, percent)
        label_size = max(7, int(size * 0.085))
        painter.setFont(QFont("Segoe UI", label_size, QFont.Weight.Bold))
        while label_size > 6 and painter.fontMetrics().horizontalAdvance(label) > inner.width():
            label_size -= 1
            painter.setFont(QFont("Segoe UI", label_size, QFont.Weight.Bold))
        painter.setPen(QColor("#9aacc6"))
        painter.drawText(inner.adjusted(0, 11, 0, 11),
                         Qt.AlignmentFlag.AlignCenter, label)
        painter.end()


LIGHT_STYLE = """
QWidget { background:#eef2f8; color:#16233a; font-family:'Segoe UI','Arial',sans-serif; font-size:13px; }
QMainWindow { background:#eef2f8; }
QMenuBar { background:#ffffff; color:#33465f; border-bottom:1px solid #cfdaea; padding:5px 10px; }
QMenuBar::item { padding:7px 11px; border-radius:6px; }
QMenuBar::item:selected { background:#dbe7f7; color:#0b1c33; }
QMenu { background:#ffffff; color:#16233a; border:1px solid #c3d2e6; padding:6px; }
QMenu::item { padding:8px 24px; border-radius:5px; }
QMenu::item:selected { background:#dbe7f7; }
QFrame#Sidebar { background:#e3ebf7; border-right:1px solid #c3d2e6; }
QLabel#Brand { color:#0b1c33; font-size:22px; font-weight:800; }
QLabel#Muted { color:#5a6f8c; }
QLabel#PageTitle { color:#0b1c33; font-size:27px; font-weight:700; }
QLabel#Metric { color:#0b1c33; font-size:26px; font-weight:750; }
QLabel#Eyebrow { color:#5a6f8c; font-size:10px; font-weight:700; }
QPushButton#HistoryButton { background:#ffffff; border:1px solid #b9cbe2; border-radius:8px; padding:6px 14px; font-size:16px; font-weight:800; color:#17507e; }
QPushButton#HistoryButton:disabled { color:#9db1c9; background:#eef2f8; }
QLabel#Badge { color:#fff; background:#e8264a; border-radius:9px; padding:1px 7px; font-size:11px; font-weight:800; }
QFrame#SystemCard { background:#dff5ec; border:1px solid #0d7a5c; border-radius:13px; }
QLabel#SystemTitle { color:#0a6b4f; font-size:14px; font-weight:800; }
QLabel#VersionPill { color:#04150e; background:#19e39a; border-radius:9px; padding:3px 10px; font-weight:800; }
QPushButton#LinkButton { background:transparent; border:0; color:#087fca; padding:4px 6px; font-weight:700; }
QLabel#StatusPill { color:#0a6b4f; background:#dff5ec; border:1px solid #7fc9ae; border-radius:10px; padding:7px 12px; font-size:11px; font-weight:700; }
QFrame#TopBar { background:#ffffff; border:1px solid #cfdaea; border-radius:13px; }
QFrame#Panel, QFrame#MetricCard { background:#ffffff; border:1px solid #b9cbe2; border-radius:14px; }
QFrame#Panel:hover, QFrame#MetricCard:hover { border-color:#27aaff; }
QPushButton { background:#ffffff; color:#1d3350; border:1px solid #b9cbe2; border-radius:9px; padding:7px 10px; font-weight:650; }
QPushButton#CompactButton { padding:6px 8px; font-size:12px; }
QPushButton:hover { background:#e7effa; border-color:#7fa8d4; }
QPushButton#Primary { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #087fca,stop:1 #5228b8); color:#fff; border:1px solid #28baff; }
QPushButton#StopButton { background:#fde7ec; color:#b31236; border:1px solid #e58aa0; }
QLabel#Verdict { font-size:13px; font-weight:800; padding:5px 12px; border-radius:9px; }
QLabel#StatValue { color:#0b1c33; font-size:15px; font-weight:800; }
QLabel#StatLabel { color:#5a6f8c; font-size:10px; font-weight:700; }
QTableWidget, QTableWidget#ReportTable { background:#ffffff; alternate-background-color:#f2f6fc; color:#1d3350; border:1px solid #c3d2e6; border-radius:11px; gridline-color:#dbe5f2; selection-background-color:#cfe4fb; }
QHeaderView::section { background:#e3ebf7; color:#33465f; padding:12px 10px; border:0; border-bottom:1px solid #c3d2e6; font-weight:700; }
QTableWidget::item { padding:9px; border-bottom:1px solid #e2eaf5; }
QPushButton#NavButton { background:transparent; color:#42597a; border:1px solid transparent; border-radius:9px; text-align:left; padding:7px 12px; font-weight:600; }
QPushButton#NavButton:hover { background:#d3e2f5; color:#0b1c33; }
QPushButton#NavButton:checked { color:#fff; background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #087fca,stop:1 #5228b8); border:1px solid #28baff; }
QPushButton:disabled { color:#93a7c0; background:#e6edf6; border-color:#cfdaea; }
QLineEdit, QComboBox, QPlainTextEdit, QTextBrowser { background:#ffffff; color:#16233a; border:1px solid #b9cbe2; border-radius:9px; padding:9px 11px; selection-background-color:#9fd0f5; }
QProgressBar { background:#d7e3f2; border:0; border-radius:5px; height:9px; text-align:center; color:#1d3350; }
QProgressBar::chunk { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #087fca,stop:0.6 #20c8ff,stop:1 #7b4dff); border-radius:5px; }
QStatusBar { background:#ffffff; color:#5a6f8c; border-top:1px solid #cfdaea; }
QToolTip { color:#0b1c33; background:#ffffff; border:1px solid #b9cbe2; padding:6px 8px; }
QScrollArea { border:0; background:transparent; }
"""


class Toast(QFrame):
    """Small auto-hiding notification pinned to the window corner."""

    def __init__(self, parent, title: str, message: str, accent="#20c8ff"):
        super().__init__(parent)
        self.setObjectName("Panel")
        self.setStyleSheet(
            f"QFrame#Panel {{ background:#0d1d36; border:1px solid {accent};"
            " border-left:4px solid " + accent + "; border-radius:12px; }")
        box = QVBoxLayout(self)
        box.setContentsMargins(14, 10, 14, 10)
        head = QLabel(title)
        head.setStyleSheet("color:#f4f7fc;font-weight:800;font-size:13px;")
        body = QLabel(message)
        body.setStyleSheet("color:#b9cbe2;font-size:12px;")
        body.setWordWrap(True)
        box.addWidget(head)
        box.addWidget(body)
        self.setFixedWidth(340)  # clamped to parent in show_at
        self.adjustSize()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.dismiss)

    def show_toast(self, duration_ms: int = 5200, stack_offset: int = 0):
        parent = self.parentWidget()
        if parent is not None:
            self.setFixedWidth(max(220, min(340, parent.width() - 36)))
            self.adjustSize()
            # Stack upward from above the status bar so toasts never
            # sit on top of each other or clip card text beneath a
            # translucent edge (v5.7.9); fully opaque background.
            self.move(max(8, parent.width() - self.width() - 18),
                      max(8, parent.height() - self.height() - 54
                          - stack_offset))
        self.show()
        self.raise_()
        self._timer.start(duration_ms)

    def dismiss(self):
        if not _qt_alive(self):
            return
        self._timer.stop()
        self.hide()
        self.deleteLater()


class CommandPalette(QDialog):
    """Ctrl+K fuzzy command launcher (VS Code style)."""

    def __init__(self, parent, commands):
        super().__init__(parent)
        self.setWindowTitle("Command Palette")
        self.setModal(True)
        _fit_to_screen(self, 560, 420)
        self._commands = commands
        self._visible = list(commands)
        self.chosen = None
        layout = QVBoxLayout(self)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Type a command…  (Enter to run, Esc to close)")
        self.search.textChanged.connect(self._refilter)
        self.search.returnPressed.connect(self._accept_current)
        layout.addWidget(self.search)
        self.listing = QListWidget()
        self.listing.itemDoubleClicked.connect(lambda _i: self._accept_current())
        layout.addWidget(self.listing)
        self._refilter("")
        self.search.setFocus()

    def _refilter(self, query):
        self._visible = prefs.filter_commands(self._commands, query)
        self.listing.clear()
        for command in self._visible:
            hint = command.get("hint", "")
            self.listing.addItem(
                command["title"] + (f"    —  {hint}" if hint else ""))
        if self.listing.count():
            self.listing.setCurrentRow(0)

    def _accept_current(self):
        row = self.listing.currentRow()
        if 0 <= row < len(self._visible):
            self.chosen = self._visible[row]
            self.accept()


class _FuncWorker(QObject):
    """Run a plain callable off the UI thread; emit its string result."""
    finished = Signal(str)
    def __init__(self, func):
        super().__init__()
        self._func = func
    def run(self):
        try:
            self.finished.emit(str(self._func()))
        except Exception as exc:  # never crash the GUI from a worker
            self.finished.emit(f"Failed: {exc}")


class _CallbackReceiver(QObject):
    """Deliver a worker result on the GUI thread.

    A plain closure/lambda connected to a worker signal runs in the
    WORKER thread (it has no QObject receiver), so touching widgets
    from it aborts the app on Windows — this was the v6.2.0 SiteGuard
    crash: clicking "SiteGuard check" closed the whole tool. Routing
    through this receiver (created on the GUI thread) makes Qt queue
    the call back to the GUI thread, where widgets may be touched.
    """
    def __init__(self, callback, parent=None):
        super().__init__(parent)
        self._callback = callback
    def deliver(self, text):
        try:
            self._callback(text)
        except Exception as exc:  # a result handler must never kill the app
            try:
                prefs.write_crash_log(f"Background result handler: {exc!r}")
            except Exception:
                pass


class UpdateWorker(QObject):
    finished = Signal(object)

    def run(self):
        self.finished.emit(prefs.check_for_update(APP_VERSION))


class UpdateDownloadWorker(QObject):
    """Downloads the update asset off the UI thread (progress + cancel)."""
    progress = Signal(int, int)
    finished = Signal(object)   # {"ok": True, "path": ...} / error dict

    def __init__(self, asset, dest_dir):
        super().__init__()
        self.asset = asset
        self.dest_dir = dest_dir
        self.cancel_event = Event()

    def run(self):
        try:
            path = updater.download_asset(
                self.asset, self.dest_dir,
                progress=lambda done, total: self.progress.emit(done, total),
                cancel_event=self.cancel_event)
            self.finished.emit({"ok": True, "path": str(path)})
        except updater.DownloadCancelled:
            self.finished.emit({"ok": False, "cancelled": True})
        except Exception as exc:  # UpdateError or unexpected: never crash
            self.finished.emit({"ok": False, "error": str(exc)})



class ShellHuntWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME}  •  v{APP_VERSION}")
        self.setMinimumSize(760, 480)
        _fit_to_screen(self, 1280, 800)
        self.setMinimumSize(760, 480)
        self.setToolTip("ShellHunt performs read-only static analysis of supported script files.")
        self.results: list[FileResult] = []
        self.visible_results: list[FileResult] = []
        self.scan_root: Path | None = None
        self.rules_path: Path | None = None
        self.yara_path: Path | None = None
        self.integrity_changes: dict | None = None
        self.allowlist = Allowlist()
        self.allowlist_path: Path | None = None
        self.wordpress_check: dict | None = None
        self.thread: QThread | None = None
        self.worker: ScanWorker | None = None
        self.cancel_event: Event | None = None
        self.chart_animations = []
        self.last_scan_at: datetime | None = None
        self.scan_started_at: datetime | None = None
        self._scan_started_mono: float | None = None
        self.scan_duration_s: float | None = None
        self.scan_origin = "scanner"
        self.activity_events: list[tuple[str, str, datetime]] = []
        self._nav_history: list[int] = [0]
        self._nav_pos = 0
        prefs.restore_settings()
        self.settings = prefs.load_settings()
        self.theme = self.settings.get("theme", "dark")
        self.accent_color = self.settings.get("accent", "#20c8ff")
        self.language = self.settings.get("language", "en")
        self.motion_enabled = bool(self.settings.get("motion", True))
        self._toasts = []
        self._update_thread = None
        self.setAcceptDrops(True)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(248)  # badge+dots must not clip Findings label (v5.7.9)
        self.sidebar = sidebar
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 16, 14, 14)
        side.setSpacing(8)
        logo_row = QHBoxLayout()
        logo_row.addStretch()
        self.brand_mark = BrandMark(size=96)
        logo_row.addWidget(self.brand_mark)
        logo_row.addStretch()
        side.addLayout(logo_row)
        brand = GradientLabel("ShellHunt-Pro", 23, Qt.AlignmentFlag.AlignCenter)
        self.brand_label = brand
        side.addWidget(brand)
        sub = QLabel("Advanced Security Scanner")
        self.brand_sub = sub
        sub.setObjectName("Muted")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addWidget(sub)
        side.addSpacing(10)

        self.dashboard_nav = QPushButton("▦   Overview")
        self.scan_nav = QPushButton("⌕   File Scanner")
        self.results_nav = QPushButton("▤   Findings")
        self.frontend_nav = QPushButton("🌐   Frontend Scan")
        self.monitor_nav = QPushButton("🛡️🤖   Monitor && AI")  # && = literal & (single & = mnemonic underline)
        self.suite_nav = QPushButton("🧰   Security Suite")
        self.custom_rules_nav = QPushButton("⬡   Custom Rules")
        self.help_nav = QPushButton("ⓘ   Help && About")
        self.settings_nav = QPushButton("⚙   Settings")
        self.reports_nav = QPushButton("▥   Reports")
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.findings_badge = QLabel("")
        self.findings_badge.setObjectName("Badge")
        self.findings_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.findings_badge.setFixedHeight(20)
        self.findings_badge.setMinimumWidth(24)
        self.findings_badge.hide()
        self.severity_dots = {}
        for _name, _color in (("High", "#ff365e"), ("Medium", "#ffa51f"), ("Low", "#08d69b")):
            dot = QLabel(severity_dot_text(_name, 0))
            dot.setStyleSheet(f"color:{_color};font-size:11px;font-weight:800;")
            dot.setToolTip(f"{_name} risk files in the last scan")
            dot.hide()
            self.severity_dots[_name] = dot
        for button in (self.dashboard_nav, self.scan_nav, self.results_nav, self.frontend_nav, self.monitor_nav, self.suite_nav, self.reports_nav, self.custom_rules_nav, self.settings_nav):
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setMinimumHeight(36)
            self.nav_group.addButton(button)
            if button is self.results_nav:
                row = QHBoxLayout()
                row.setContentsMargins(0, 0, 0, 0)
                row.addWidget(button, 1)
                for _dot in self.severity_dots.values():
                    row.addWidget(_dot, 0, Qt.AlignmentFlag.AlignVCenter)
                row.addWidget(self.findings_badge, 0, Qt.AlignmentFlag.AlignVCenter)
                side.addLayout(row)
            else:
                side.addWidget(button)
        self.dashboard_nav.setChecked(True)
        for _btn, _tip in ((self.dashboard_nav,"Overview (Ctrl+1)"),(self.scan_nav,"File Scanner (Ctrl+2)"),
                (self.results_nav,"Findings (Ctrl+3)"),(self.reports_nav,"Reports — export (Ctrl+4)"),
                (self.custom_rules_nav,"Custom Rules (Ctrl+5)"),(self.settings_nav,"Settings (Ctrl+6)"),
                (self.frontend_nav,"Frontend Scan"),(self.monitor_nav,"Monitor & AI (Ctrl+8)"),(self.suite_nav,"Security Suite — ScamShield, logs, backup, network (Ctrl+9)"),(self.help_nav,"Help & About (Ctrl+7 / F1)")):
            _btn.setToolTip(_tip)
        self.dashboard_nav.clicked.connect(lambda: self._navigate(0))
        self.scan_nav.clicked.connect(lambda: self._navigate(1))
        self.results_nav.clicked.connect(lambda: self._navigate(2))
        self.frontend_nav.clicked.connect(lambda: self._navigate(4))
        self.monitor_nav.clicked.connect(lambda: self._navigate(5))
        self.suite_nav.clicked.connect(lambda: self._navigate(6))
        self.custom_rules_nav.clicked.connect(self._open_custom_rules)
        self.settings_nav.clicked.connect(lambda: self._navigate(3))
        self.reports_nav.clicked.connect(self.export_reports)
        self.help_nav.setMinimumHeight(40)
        self.help_nav.setObjectName("NavButton")
        self.help_nav.clicked.connect(self.show_help)
        side.addWidget(self.help_nav)
        side.addStretch()
        system_card = QFrame()
        system_card.setObjectName("SystemCard")
        system_box = QVBoxLayout(system_card)
        self.system_title = QLabel("◈  No scan yet")
        self.system_title.setObjectName("SystemTitle")
        self.system_detail = QLabel("Last scan: —\nRun a scan to see real results.")
        self.system_detail.setObjectName("Muted")
        self.system_detail.setWordWrap(True)
        system_box.addWidget(self.system_title)
        system_box.addWidget(self.system_detail)
        self.system_card = system_card
        side.addWidget(system_card)
        self.wave_footer = WaveFooter()
        side.addWidget(self.wave_footer)
        version = QLabel(f"ShellHunt Desktop\nv{APP_VERSION}")
        self.version_label = version
        version.setObjectName("Muted")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addWidget(version)
        outer.addWidget(sidebar)

        content = QWidget()
        self.content_layout = QVBoxLayout(content)
        self.content_layout.setContentsMargins(12, 10, 12, 8)
        self.content_layout.setSpacing(10)
        outer.addWidget(content, 1)

        history_bar = QHBoxLayout(); history_bar.setSpacing(8)
        self.back_button = QPushButton("←"); self.back_button.setObjectName("HistoryButton")
        self.back_button.setToolTip("Back (Alt+Left)"); self.back_button.setEnabled(False)
        self.back_button.clicked.connect(self.go_back)
        self.forward_button = QPushButton("→"); self.forward_button.setObjectName("HistoryButton")
        self.forward_button.setToolTip("Forward (Alt+Right)"); self.forward_button.setEnabled(False)
        self.forward_button.clicked.connect(self.go_forward)
        self.history_label = QLabel("Overview"); self.history_label.setObjectName("Muted")
        history_bar.addWidget(self.back_button); history_bar.addWidget(self.forward_button)
        history_bar.addWidget(self.history_label); history_bar.addStretch()
        self.recent_button = QPushButton("🕘 Recent ▾")
        self.recent_button.setToolTip("Recent folders and scans — one click to rescan")
        self.recent_button.clicked.connect(self._show_recent_menu)
        history_bar.addWidget(self.recent_button)
        self.palette_button = QPushButton("⌘ Commands  Ctrl+K")
        self.palette_button.setToolTip("Command palette — search every feature (Ctrl+K)")
        self.palette_button.clicked.connect(self.open_command_palette)
        history_bar.addWidget(self.palette_button)
        hint = QLabel("Ctrl+K commands  •  Alt+←/→ navigate  •  Ctrl+Enter scan  •  F1 help")
        hint.setObjectName("Muted"); hint.setWordWrap(False); self.history_hint = hint; history_bar.addWidget(hint)
        self.content_layout.addLayout(history_bar)
        self.pages = QStackedWidget()
        self.content_layout.addWidget(self.pages)
        self.pages.addWidget(self._build_dashboard())
        self.pages.addWidget(_scrollable(self._build_scanner()))
        self.pages.addWidget(self._build_findings())
        self.pages.addWidget(_scrollable(self._build_settings()))
        self.pages.addWidget(_scrollable(self._build_frontend()))
        self.pages.addWidget(_scrollable(self._build_monitor()))
        self.pages.addWidget(_scrollable(self._build_suite()))
        # No graphics effect on the page stack: an opacity effect over
        # scrollable pages makes Qt repaint stale pixels, so the old
        # page ghosts over the new one during switches (v5.7.9 fix).
        self.ready_label = QLabel("●  Ready for Scan — source files untouched")
        self.ready_label.setStyleSheet("color:#19e39a; font-weight:700; padding-left:8px;")
        self.statusBar().addWidget(self.ready_label)
        center_version = QLabel(f"v{APP_VERSION} | Local read-only")
        self.center_version = center_version
        center_version.setObjectName("Muted")
        self.statusBar().addPermanentWidget(center_version)
        self.statusBar().clearMessage()  # ready_label carries the text; a message overlapped it
        # Long explanatory labels must wrap/shrink, never force the whole
        # window (and Overview cards) wider than a laptop screen.
        for label in self.findChildren(QLabel):
            if label.objectName() not in ("Badge", "VersionPill") and not isinstance(label, GradientLabel):
                label.setWordWrap(True)
                label.setMinimumWidth(0)
                label.setSizePolicy(QSizePolicy.Policy.Preferred,
                                    QSizePolicy.Policy.Preferred)
        # Status-bar labels must stay one line, never inflate the bar.
        for label in (self.ready_label, center_version):
            label.setWordWrap(False)
            label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.statusBar().setSizeGripEnabled(True)
        for w in self.findChildren(QTableWidget):
            w.setMinimumWidth(0)
        for w in self.findChildren(QPushButton):
            w.setMinimumWidth(0)
        self.setMinimumSize(760, 480)
        self.setWindowIcon(self._make_window_icon())
        self._apply_theme(self.theme, persist=False)
        self._apply_accent(self.accent_color, persist=False)
        if not self.motion_enabled:
            self.motion_button.setChecked(False)
            self.motion_button.setText("○   Smooth page animations: OFF")

        self._build_ai_bubble()
        file_menu = self.menuBar().addMenu("File")
        open_action = QAction("Select scan folder…", self)
        open_action.triggered.connect(self.choose_folder)
        file_menu.addAction(open_action)
        export_action = QAction("Export reports…", self)
        export_action.triggered.connect(self.export_reports)
        file_menu.addAction(export_action)
        open_action.setShortcut("Ctrl+O")
        export_action.setShortcut("Ctrl+E")
        scan_action = QAction("Start scan", self); scan_action.setShortcut("Ctrl+Return")
        scan_action.triggered.connect(lambda: self.start_scan("overview" if self.pages.currentIndex()==0 else "scanner"))
        file_menu.addAction(scan_action)
        stop_action = QAction("Stop scan", self); stop_action.setShortcut("Esc")
        stop_action.triggered.connect(self.stop_scan); file_menu.addAction(stop_action)
        palette_action = QAction("Command palette…", self)
        palette_action.setShortcut("Ctrl+K")
        palette_action.triggered.connect(self.open_command_palette)
        file_menu.addAction(palette_action)
        view_menu = self.menuBar().addMenu("View")
        self.back_action = QAction("Back", self); self.back_action.setShortcut("Alt+Left")
        self.back_action.triggered.connect(self.go_back); view_menu.addAction(self.back_action)
        self.forward_action = QAction("Forward", self); self.forward_action.setShortcut("Alt+Right")
        self.forward_action.triggered.connect(self.go_forward); view_menu.addAction(self.forward_action)
        view_menu.addSeparator()
        for _label, _key, _fn in (("Overview","Ctrl+1",lambda: self._navigate(0)),
                ("File Scanner","Ctrl+2",lambda: self._navigate(1)),
                ("Findings","Ctrl+3",lambda: self._navigate(2)),
                ("Reports (export)","Ctrl+4",self.export_reports),
                ("Custom Rules","Ctrl+5",self._open_custom_rules),
                ("Settings","Ctrl+6",lambda: self._navigate(3)),
                ("Monitor && AI","Ctrl+8",lambda: self._navigate(5)),
                ("Security Suite","Ctrl+9",lambda: self._navigate(6)),
                ("Help && About","Ctrl+7",self.show_help)):
            _a = QAction(_label, self); _a.setShortcut(_key); _a.triggered.connect(_fn); view_menu.addAction(_a)
        self._sync_history_buttons()
        help_menu = self.menuBar().addMenu("Help")
        guide_action = QAction("User guide  (F1)", self)
        guide_action.setShortcut("F1")
        guide_action.triggered.connect(self.show_help)
        help_menu.addAction(guide_action)
        update_action = QAction("Check for updates…", self)
        update_action.triggered.connect(lambda: self.check_updates(manual=True))
        help_menu.addAction(update_action)
        ai_action = QAction("AI Assistant bubble", self)
        ai_action.setShortcut("Ctrl+J")
        ai_action.triggered.connect(self._toggle_ai_chat)
        view_menu.addAction(ai_action)
        tour_action = QAction("Welcome tour…", self)
        tour_action.triggered.connect(lambda: self.show_first_run_wizard(force=True))
        help_menu.addAction(tour_action)
        about_action = QAction("About ShellHunt", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)


    # --- Floating AI bubble (v6.0.1): cute corner logo + chat panel,
    # like website chat widgets. Visible on every page; reads backend
    # + frontend scan results directly.
    def _build_ai_bubble(self):
        self.ai_bubble = QPushButton("", self)
        self.ai_bubble.setIcon(QIcon(make_ai_mascot_pixmap(112)))
        self.ai_bubble.setIconSize(self.ai_bubble.size())
        self.ai_bubble.setObjectName("AiBubble")
        self.ai_bubble.setFixedSize(62, 62)
        from PySide6.QtCore import QSize
        self.ai_bubble.setIconSize(QSize(54, 54))
        self.ai_bubble.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ai_bubble.setToolTip(
            "AI Assistant — ask about your backend + frontend scan")
        self.ai_bubble.setStyleSheet(
            "QPushButton#AiBubble{border-radius:31px;font-size:24px;"
            "color:#fff;border:2px solid #2de2ff;"
            "background:qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            "stop:0 #ff365e,stop:0.55 #8b70ff,stop:1 #20c8ff);}"
            "QPushButton#AiBubble:hover{border-color:#ffffff;}")
        self.ai_bubble.clicked.connect(self._toggle_ai_chat)
        panel = QFrame(self); panel.setObjectName("Panel")
        panel.setFixedSize(380, 460)
        panel.setStyleSheet(
            "QFrame#Panel{border:2px solid #2de2ff;border-radius:16px;}")
        box = QVBoxLayout(panel); box.setContentsMargins(12, 10, 12, 10)
        head = QHBoxLayout()
        mascot = QLabel(); mascot.setPixmap(make_ai_mascot_pixmap(40))
        head.addWidget(mascot)
        title = QLabel("AI Assistant"); title.setStyleSheet(
            "font-size:16px;font-weight:800;")
        head.addWidget(title); head.addStretch()
        close = QPushButton("✕"); close.setFixedSize(30, 30)
        close.clicked.connect(lambda: self.ai_chat_panel.hide())
        head.addWidget(close); box.addLayout(head)
        self.ai_chat_context = QLabel("")
        self.ai_chat_context.setObjectName("Muted")
        self.ai_chat_context.setWordWrap(True); box.addWidget(self.ai_chat_context)
        self.ai_chat_log = QTextBrowser()
        self.ai_chat_log.setStyleSheet("font-size:14px;padding:8px;")
        self.ai_chat_log.setPlaceholderText(self._ai_howto())
        box.addWidget(self.ai_chat_log, 1)
        chips = QHBoxLayout(); chips.setSpacing(6)
        self.ai_chips = []
        for _ in range(3):
            chip = QPushButton("")
            chip.clicked.connect(
                lambda _=False, c=chip: self._ai_chat_ask(c.property("q")))
            self.ai_chips.append(chip); chips.addWidget(chip)
        box.addLayout(chips)
        self._refresh_ai_language()
        row = QHBoxLayout(); row.setSpacing(8)
        self.ai_chat_input = QLineEdit()
        self.ai_chat_input.setPlaceholderText("Ask about your scan…")
        self.ai_chat_input.addAction(
            QIcon(make_ai_mascot_pixmap(36)),
            QLineEdit.ActionPosition.LeadingPosition)
        self.ai_chat_input.returnPressed.connect(self._ai_chat_ask)
        row.addWidget(self.ai_chat_input, 1)
        ask = QPushButton("Ask"); ask.setObjectName("Primary")
        ask.setIcon(QIcon(make_ai_mascot_pixmap(36)))
        ask.setIconSize(QSize(22, 22))
        ask.clicked.connect(self._ai_chat_ask); row.addWidget(ask)
        box.addLayout(row)
        self.ai_chat_panel = panel; panel.hide()
        from PySide6.QtWidgets import QApplication as _QA
        _QA.instance().installEventFilter(self)
        self._position_ai_bubble(); self.ai_bubble.raise_()

    def _position_ai_bubble(self):
        if not hasattr(self, "ai_bubble"):
            return
        margin = 18
        status_h = self.statusBar().height() if self.statusBar() else 24
        x = self.width() - self.ai_bubble.width() - margin
        y = self.height() - status_h - self.ai_bubble.height() - margin
        self.ai_bubble.move(max(0, x), max(0, y))
        if hasattr(self, "ai_chat_panel"):
            pw = min(380, max(300, self.width() - 36))
            ph = min(460, max(320, self.height() - status_h - 110))
            self.ai_chat_panel.setFixedSize(pw, ph)
            self.ai_chat_panel.move(
                max(8, self.width() - pw - margin),
                max(8, y - ph - 10))
            self.ai_chat_panel.raise_(); self.ai_bubble.raise_()

    def _toggle_ai_chat(self):
        if self.ai_chat_panel.isVisible():
            self.ai_chat_panel.hide(); return
        from shellhunt.assistant import scan_context
        self.ai_chat_context.setText(scan_context(
            self._ai_backend_findings(),
            getattr(self, "_last_frontend_report", None),
            language=self.language))
        self.ai_bubble.setIcon(QIcon(make_ai_mascot_pixmap(112)))
        self._position_ai_bubble(); self.ai_chat_panel.show()
        self.ai_chat_panel.raise_(); self.ai_bubble.raise_()
        self.ai_chat_input.setFocus()

    def _ai_bubble_notify(self, message):
        if hasattr(self, "ai_bubble"):
            self.ai_bubble.setIcon(
                QIcon(make_ai_mascot_pixmap(112, notify=True)))
            self.ai_bubble.setToolTip(message)

    def _ai_howto(self):
        from shellhunt.assistant import STRINGS
        return STRINGS["ur" if self.language == "ur" else "en"]["howto"]

    def _refresh_ai_language(self):
        ur = getattr(self, "language", "en") == "ur"
        labels = ([("Pehle kya fix?", "Sab se pehle kya fix karoon?"),
                   ("Frontend samjhao", "Frontend scan samjhao"),
                   ("Backend?", "Backend mein kya masla hai?")]
                  if ur else
                  [("Fix first?", "What should I fix first?"),
                   ("Frontend", "Explain my frontend scan"),
                   ("Backend?", "What is wrong in the backend?")])
        for chip, (label, q) in zip(getattr(self, "ai_chips", []), labels):
            chip.setText(label); chip.setProperty("q", q)
        if hasattr(self, "ai_chat_log"):
            self.ai_chat_log.setPlaceholderText(self._ai_howto())
        if hasattr(self, "ai_key_howto"):
            from shellhunt.assistant import API_KEY_HOWTO
            self.ai_key_howto.setText(API_KEY_HOWTO["ur" if ur else "en"])
        if hasattr(self, "ai_label"):
            self.ai_label.setText(
                "AI Assistant — sab se pehle ye karo. Backend file scan "
                "aur frontend website scan dono direct parhta hai; API key "
                "ki zaroorat nahi, offline mukammal jawab deta hai."
                if ur else
                "AI Assistant — do this first. Reads your backend file "
                "scan AND frontend website scan directly; no API key "
                "needed, answers fully offline. Language follows Settings.")

    @staticmethod
    def _ai_cards_html(reply, anchor=None, highlight=False):
        import html as _h
        from shellhunt.assistant import STRINGS
        s = STRINGS[reply.get("language", "en")]
        colors = {"critical": "#ff365e", "high": "#ff365e",
                  "medium": "#ffa51f", "low": "#08d69b"}
        out = [(f"<a name='{anchor}'></a>" if anchor else ""),
               f"<div style='color:#9fb3c8'>{_h.escape(reply.get('context',''))}</div>",
               f"<p><b>{_h.escape(reply.get('heading','')).replace(chr(10),'<br>')}</b></p>"]
        for i, step in enumerate(reply.get("steps") or [], 1):
            out.append(f"<div><b>Step {i}:</b> {_h.escape(str(step))}</div>")
        if reply.get("source") == "ai":
            out.append(f"<p>{_h.escape(reply['text']).replace(chr(10),'<br>')}</p>")
        for _ci, c in enumerate(reply.get("cards", [])):
            col = colors.get(c["severity"], "#20c8ff")
            rows = ""
            for key, label in (("damage", s["damage"]),
                               ("defend", s["defend"]),
                               ("benefit", s["benefit"])):
                if c.get(key):
                    rows += (f"<div><b style='color:{col}'>{label}:</b> "
                             f"{_h.escape(str(c[key]))}</div>")
            if c.get("attacks"):
                rows += (f"<div><b style='color:{col}'>{s['attacks']}:</b> "
                         f"{_h.escape(', '.join(map(str, c['attacks'])))}</div>")
            out.append(
                f"<table width='100%' cellspacing='0' cellpadding='10' "
                f"style='margin:8px 0'><tr><td bgcolor='#16233d' "
                f"style='border:{3 if (highlight and _ci == 0) else 1}px solid {col}'>"
                f"<b style='color:{col}'>● {c['severity'].upper()}</b> "
                f"<b>{_h.escape(str(c['title']))}</b>{rows}"
                f"</td></tr></table>")
        return "".join(out)

    def _ai_chat_ask(self, preset=None):
        import html as _h
        question = (preset or self.ai_chat_input.text().strip()
                    or "What should I fix first?")
        self.ai_chat_input.clear()
        self._ai_answer_seq = getattr(self, "_ai_answer_seq", 0) + 1
        anchor = f"ai-answer-{self._ai_answer_seq}"
        self.ai_chat_log.append(f"<b>You:</b> {_h.escape(question)}")
        try:
            reply = self._ask_ai(question)
            self.ai_chat_log.append(
                "<b>AI:</b>" + self._ai_cards_html(
                    reply, anchor=anchor, highlight=True))
            # Chip/typed ask jumps straight to its result card.
            self.ai_chat_log.scrollToAnchor(anchor)
        except Exception as exc:
            self.ai_chat_log.append(
                f"<b>AI:</b> Assistant failed: {_h.escape(str(exc))}")

    def eventFilter(self, watched, event):  # noqa: N802 - Qt API name
        # Click on empty area (outside panel + bubble) closes AI chat.
        try:
            from PySide6.QtCore import QEvent as _QE
            if (event.type() == _QE.Type.MouseButtonPress
                    and hasattr(self, "ai_chat_panel")
                    and self.ai_chat_panel.isVisible()):
                pos = event.globalPosition().toPoint()
                inside = (self.ai_chat_panel.rect().contains(
                    self.ai_chat_panel.mapFromGlobal(pos))
                    or self.ai_bubble.rect().contains(
                        self.ai_bubble.mapFromGlobal(pos)))
                if not inside:
                    self.ai_chat_panel.hide()
        except Exception:
            pass
        return super().eventFilter(watched, event)

    def resizeEvent(self, event):  # noqa: N802 - Qt API name
        super().resizeEvent(event)
        self._position_ai_bubble()
        if hasattr(self, "center_version"):
            self.center_version.setVisible(event.size().width() >= 900)
        # Responsive chrome for any screen/DPI: sidebar, logo, nav density
        # and decorative blocks adapt so nothing overlaps or clips, from
        # 1024x600 (and 125%/150% DPI logical sizes) to large monitors.
        width, height = event.size().width(), event.size().height()
        self.sidebar.setFixedWidth(176 if width < 1100 else 196 if width < 1500 else 220)
        margin = 8 if width < 1100 else 10 if width < 1500 else 12
        self.content_layout.setContentsMargins(margin, 8, margin, 6)
        if hasattr(self, "history_hint"):
            self.history_hint.setVisible(width >= 1250)
        if hasattr(self, "dashboard_status"):
            self.dashboard_status.setVisible(width >= 1150)
        short = height < 720
        very_short = height < 580
        self.brand_mark.set_size(48 if very_short else 64 if short else 96)
        self.brand_sub.setVisible(not very_short)
        self.wave_footer.setVisible(not short)
        self.version_label.setVisible(not short)
        self.system_card.setVisible(not very_short)
        self.system_detail.setVisible(height >= 850)
        nav_height = 32 if very_short else 36 if short else 40
        for button in (self.dashboard_nav, self.scan_nav, self.results_nav,
                       self.frontend_nav, self.monitor_nav, self.reports_nav, self.custom_rules_nav,
                       self.settings_nav, self.help_nav):
            button.setMinimumHeight(nav_height)

    def _make_window_icon(self):
        icon = QIcon()
        for size in (16, 32, 64, 128, 256):
            icon.addPixmap(make_brand_pixmap(size))
        return icon

    def _open_custom_rules(self):
        self._navigate(1)
        self.choose_rules()

    _PAGE_NAMES = ("Overview", "File Scanner", "Findings", "Settings", "Frontend Scan", "Monitor & AI", "Security Suite")
    def _sync_history_buttons(self):
        can_back = self._nav_pos > 0
        can_fwd = self._nav_pos < len(self._nav_history) - 1
        if hasattr(self, "back_button"):
            self.back_button.setEnabled(can_back); self.forward_button.setEnabled(can_fwd)
            self.history_label.setText(self._PAGE_NAMES[self.pages.currentIndex()])
        if hasattr(self, "back_action"):
            self.back_action.setEnabled(can_back); self.forward_action.setEnabled(can_fwd)
    def go_back(self):
        if self._nav_pos > 0:
            self._nav_pos -= 1; self._navigate(self._nav_history[self._nav_pos], record=False)
    def go_forward(self):
        if self._nav_pos < len(self._nav_history) - 1:
            self._nav_pos += 1; self._navigate(self._nav_history[self._nav_pos], record=False)
    def _navigate(self, index: int, record: bool = True):
        if record and index != self._nav_history[self._nav_pos]:
            del self._nav_history[self._nav_pos + 1:]
            self._nav_history.append(index); self._nav_pos += 1
        self.pages.setCurrentIndex(index)
        self._sync_history_buttons()
        for nav_index, button in enumerate(
                (self.dashboard_nav, self.scan_nav, self.results_nav, self.settings_nav, self.frontend_nav, self.monitor_nav, self.suite_nav)):
            button.setChecked(nav_index == index)
        # Clean instant switch (animations OFF and ON alike): fading a
        # stacked scroll page caused ghost text overlap. Force a full
        # repaint so no pixel of the previous page survives.
        current = self.pages.currentWidget()
        if current is not None:
            current.update()
        self.pages.update()



    # --- v6.1 Security Suite: ScamShield, Log Analyzer,
    # Backup+Canary, Network Doctor (SecretLeak runs in File Scanner,
    # SiteGuard lives on the Monitor page). ---
    def _monitor_siteguard(self):
        if getattr(self, "_siteguard_running", False):
            return
        url = self.siteguard_input.text().strip()
        if not url:
            self.monitor_status.setText("SiteGuard: enter your website URL first.")
            return
        self._siteguard_running = True
        self.monitor_status.setText("SiteGuard checking uptime + SSL + domain…")
        def work():
            from shellhunt.suite import siteguard_alert_text, siteguard_check
            result = siteguard_check(url)
            return (f"{result['host']} — {result['level'].upper()}\n"
                    + siteguard_alert_text(result))
        def done(text):
            self._siteguard_running = False
            head, _, body = text.partition("\n")
            if body:
                self.monitor_report.setPlainText(body)
                self.monitor_status.setText(f"SiteGuard: {head}")
            else:
                self.monitor_status.setText(f"SiteGuard {text}")
        self._run_background(work, done)

    def _suite_panel(self, title, hint):
        panel = QFrame(); panel.setObjectName("Panel")
        box = QVBoxLayout(panel); box.setContentsMargins(14, 10, 14, 10)
        box.setSpacing(8)
        head = QLabel(title); head.setStyleSheet(
            "font-size:16px;font-weight:800;color:#f4f7fc;")
        box.addWidget(head)
        sub = QLabel(hint); sub.setObjectName("Muted"); sub.setWordWrap(True)
        box.addWidget(sub)
        return panel, box

    def _build_suite(self) -> QWidget:
        page = QWidget(); layout = QVBoxLayout(page)
        layout.setContentsMargins(2, 2, 2, 2); layout.setSpacing(8)
        title_row = QHBoxLayout()
        mascot = QLabel(); mascot.setPixmap(make_ai_mascot_pixmap(44))
        title_row.addWidget(mascot)
        title_row.addWidget(GradientLabel("Security Suite", 24))
        title_row.addStretch(); layout.addLayout(title_row)
        sub = QLabel("All-in-one suite: ScamShield message/link check, "
                     "SecretLeak (inside File Scanner), SiteGuard watch "
                     "(Monitor page), Log Analyzer, Backup + ransomware "
                     "canary, real-time watch, persistence audit, agency dashboard, "
                     "Network Doctor. Free-first, Urdu/English "
                     "follows Settings language.")
        sub.setObjectName("Muted"); sub.setWordWrap(True); layout.addWidget(sub)
        tabs = QTabWidget(); self.suite_tabs = tabs
        tabs.setStyleSheet(
            "QTabBar::tab{background:#101c31;color:#9aabc2;padding:8px 14px;"
            "border:1px solid #24405f;border-radius:8px;margin-right:4px;}"
            "QTabBar::tab:selected{background:#087fca;color:#fff;}")
        # ScamShield tab
        ur = getattr(self, "language", "en") == "ur"
        scam_panel, scam_box = self._suite_panel(
            "🛡️ ScamShield — scam hai ya real?" if ur else
            "🛡️ ScamShield — scam or real?",
            ("WhatsApp/SMS message ya link paste karo. Wajah ke saath "
             "verdict — OTP/PIN kabhi share mat karo.") if ur else
            ("Paste any WhatsApp/SMS message or link. Verdict with "
             "reasons and what to do — never share OTP/PIN."))
        self.scam_input = QPlainTextEdit()
        self.scam_input.setPlaceholderText(
            "Message ya link yahan paste karo…" if ur else
            "Paste the message or link here… e.g. Easypaisa account "
            "blocked, send OTP http://…")
        self.scam_input.setMinimumHeight(90)
        scam_box.addWidget(self.scam_input)
        scam_btn = QPushButton("🔍 Check — scam hai ya real?" if ur else "🔍 Check — scam or real?")
        scam_btn.setObjectName("Primary")
        scam_btn.clicked.connect(self._suite_scam)
        scam_box.addWidget(scam_btn)
        self.scam_result = QTextBrowser(); self.scam_result.setMinimumHeight(170)
        self.scam_result.setStyleSheet("font-size:14px;padding:10px;")
        scam_box.addWidget(self.scam_result, 1)
        tabs.addTab(scam_panel, "🛡️ ScamShield")
        # Log Analyzer tab
        log_panel, log_box = self._suite_panel(
            "📜 Log Analyzer",
            "Open a Windows/Linux/web log file — brute force, probes and "
            "key events in plain language.")
        log_row = QHBoxLayout(); log_row.setSpacing(8)
        self.log_path = QLineEdit(); self.log_path.setPlaceholderText("Log file path…")
        log_row.addWidget(self.log_path, 1)
        browse = QPushButton("Browse…"); browse.clicked.connect(self._suite_log_browse)
        log_row.addWidget(browse)
        run = QPushButton("Analyze"); run.setObjectName("Primary")
        run.clicked.connect(self._suite_log); log_row.addWidget(run)
        log_box.addLayout(log_row)
        self.log_result = QTextBrowser(); self.log_result.setMinimumHeight(220)
        self.log_result.setStyleSheet("font-size:14px;padding:10px;")
        log_box.addWidget(self.log_result, 1)
        tabs.addTab(log_panel, "📜 Log Analyzer")
        # Backup + Canary tab
        bk_panel, bk_box = self._suite_panel(
            "💾 Backup + Ransomware Canary",
            "Verified ZIP backup (SHA-256 manifest) and canary files that "
            "alert if ransomware tampers with your folder.")
        bk_row = QHBoxLayout(); bk_row.setSpacing(8)
        self.backup_folder = QLineEdit()
        self.backup_folder.setPlaceholderText("Folder to protect / back up…")
        bk_row.addWidget(self.backup_folder, 1)
        bb = QPushButton("Browse…"); bb.clicked.connect(self._suite_backup_browse)
        bk_row.addWidget(bb); bk_box.addLayout(bk_row)
        btn_row = QGridLayout(); btn_row.setSpacing(8)
        for i, (label, fn) in enumerate((
                ("🐤 Plant canary files", self._suite_canary_plant),
                ("🔍 Check canaries", self._suite_canary_check),
                ("💾 Create verified backup", self._suite_backup_create),
                ("✅ Verify backup ZIP", self._suite_backup_verify))):
            btn = QPushButton(label); btn.clicked.connect(fn)
            btn_row.addWidget(btn, i // 2, i % 2)
        bk_box.addLayout(btn_row)
        self.backup_result = QTextBrowser(); self.backup_result.setMinimumHeight(180)
        self.backup_result.setStyleSheet("font-size:14px;padding:10px;")
        bk_box.addWidget(self.backup_result, 1)
        tabs.addTab(bk_panel, "💾 Backup + Canary")
        # WordPress Vulnerabilities tab (v6.2.0, curated offline DB)
        wp_panel, wp_box = self._suite_panel(
            "🧩 WordPress Vulnerabilities — known-vulnerable versions",
            ("WordPress folder select karo — core/plugin/theme versions "
             "curated offline CVE database se match hongay. Koi network "
             "ya commercial API use nahi hota.") if ur else
            ("Select a WordPress folder — core, plugin and theme versions "
             "are matched against a curated offline CVE database. No "
             "network and no commercial API is used."))
        wp_row = QHBoxLayout(); wp_row.setSpacing(8)
        self.wp_vuln_folder = QLineEdit()
        self.wp_vuln_folder.setPlaceholderText(
            "WordPress site folder…" if not ur else "WordPress site folder…")
        wp_row.addWidget(self.wp_vuln_folder, 1)
        wp_browse = QPushButton("Browse…")
        wp_browse.clicked.connect(self._suite_wp_vulns_browse)
        wp_row.addWidget(wp_browse)
        wp_run = QPushButton("🧩 Check versions"); wp_run.setObjectName("Primary")
        wp_run.clicked.connect(self._suite_wp_vulns); wp_row.addWidget(wp_run)
        wp_box.addLayout(wp_row)
        self.wp_vuln_result = QTextBrowser()
        self.wp_vuln_result.setMinimumHeight(240)
        self.wp_vuln_result.setStyleSheet("font-size:14px;padding:10px;")
        wp_box.addWidget(self.wp_vuln_result, 1)
        tabs.addTab(wp_panel, "🧩 WP Vulns")

        # Real-time Watch tab (v6.3.1)
        watch_panel, watch_box = self._suite_panel(
            "👁️ Real-time Watch — on-write alerts",
            "Select a website folder and watch it for 60 seconds: every "
            "created or changed script file is scanned immediately and "
            "alerted here, instead of waiting for the next scan.")
        watch_row = QHBoxLayout(); watch_row.setSpacing(8)
        self.watch_folder = QLineEdit()
        self.watch_folder.setPlaceholderText("Website folder to watch…")
        watch_row.addWidget(self.watch_folder, 1)
        wb = QPushButton("Browse…")
        wb.clicked.connect(lambda: self._suite_browse_into(self.watch_folder))
        watch_row.addWidget(wb)
        watch_btn = QPushButton("👁️ Watch 60 seconds")
        watch_btn.setObjectName("Primary")
        watch_btn.clicked.connect(self._suite_watch); watch_row.addWidget(watch_btn)
        watch_box.addLayout(watch_row)
        self.watch_result = QTextBrowser(); self.watch_result.setMinimumHeight(220)
        self.watch_result.setStyleSheet("font-size:14px;padding:10px;")
        watch_box.addWidget(self.watch_result, 1)
        tabs.addTab(watch_panel, "👁️ Real-time Watch")
        # Persistence Audit tab (v6.3.1)
        pers_panel, pers_box = self._suite_panel(
            "🪤 Persistence Audit — backdoors that survive a restart",
            "Read-only check of cron, systemd, startup files and web-root "
            ".htaccess handlers. Optional: select the website folder too.")
        pers_row = QHBoxLayout(); pers_row.setSpacing(8)
        self.pers_folder = QLineEdit()
        self.pers_folder.setPlaceholderText("Website folder (optional)…")
        pers_row.addWidget(self.pers_folder, 1)
        pb = QPushButton("Browse…")
        pb.clicked.connect(lambda: self._suite_browse_into(self.pers_folder))
        pers_row.addWidget(pb)
        pers_btn = QPushButton("🪤 Run persistence audit")
        pers_btn.setObjectName("Primary")
        pers_btn.clicked.connect(self._suite_persistence); pers_row.addWidget(pers_btn)
        pers_box.addLayout(pers_row)
        self.pers_result = QTextBrowser(); self.pers_result.setMinimumHeight(220)
        self.pers_result.setStyleSheet("font-size:14px;padding:10px;")
        pers_box.addWidget(self.pers_result, 1)
        tabs.addTab(pers_panel, "🪤 Persistence")
        # Agency Dashboard tab (v6.3.1)
        agency_panel, agency_box = self._suite_panel(
            "🏢 Agency Dashboard — many sites, one board",
            "One client website per line (name | https://site). Every site "
            "gets a SiteGuard uptime/SSL/domain check, worst first.")
        self.agency_input = QPlainTextEdit()
        self.agency_input.setPlaceholderText(
            "Client Shop | https://example.com\nBlog | https://example.org")
        self.agency_input.setMinimumHeight(90)
        agency_box.addWidget(self.agency_input)
        agency_btn = QPushButton("🏢 Check all sites")
        agency_btn.setObjectName("Primary")
        agency_btn.clicked.connect(self._suite_agency)
        agency_box.addWidget(agency_btn)
        self.agency_result = QTextBrowser(); self.agency_result.setMinimumHeight(200)
        self.agency_result.setStyleSheet("font-size:14px;padding:10px;")
        agency_box.addWidget(self.agency_result, 1)
        tabs.addTab(agency_panel, "🏢 Agency")
        # Network Doctor tab
        net_panel, net_box = self._suite_panel(
            "🩺 Network Doctor",
            "LAN devices, risky open ports on this PC, and DNS health — "
            "Wi-Fi slow / kaun connected hai, sab yahan.")
        net_btn = QPushButton("🩺 Run Network Doctor")
        net_btn.setObjectName("Primary"); net_btn.clicked.connect(self._suite_network)
        net_box.addWidget(net_btn)
        self.network_result = QTextBrowser(); self.network_result.setMinimumHeight(240)
        self.network_result.setStyleSheet("font-size:14px;padding:10px;")
        net_box.addWidget(self.network_result, 1)
        tabs.addTab(net_panel, "🩺 Network Doctor")
        layout.addWidget(tabs, 1)
        return page

    def _suite_scam(self):
        from shellhunt.suite import scam_check
        result = scam_check(self.scam_input.toPlainText(), self.language)
        if result["verdict"] == "empty":
            self.scam_result.setPlainText(
                "Pehle message ya link paste karo, phir Check dabao."
                if self.language == "ur" else
                "Paste a message or link first, then press Check.")
            return
        lines = [result["headline"],
                 f"Score: {result['score']}/100"]
        lines += [f"• {r}" for r in result["reasons"]] or \
            ["• No scam signs matched."]
        lines += [f"→ {a}" for a in result["actions"]]
        self.scam_result.setPlainText("\n".join(lines))

    def _suite_log_browse(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select log file", "", "Log files (*.log *.txt);;All files (*)")
        if path:
            self.log_path.setText(path)

    def _suite_log(self):
        path = self.log_path.text().strip()
        if not path:
            self.log_result.setPlainText("Pehle log file select karo." if self.language == "ur" else "Select a log file first.")
            return
        try:
            from shellhunt.suite import analyze_log, log_report_text
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            self.log_result.setPlainText(
                log_report_text(analyze_log(text), self.language))
        except Exception as exc:
            self.log_result.setPlainText(f"Log read failed: {exc}")

    def _suite_backup_browse(self):
        path = QFileDialog.getExistingDirectory(self, "Select folder")
        if path:
            self.backup_folder.setText(path)

    def _suite_folder(self):
        folder = self.backup_folder.text().strip() or str(
            getattr(self, "scan_root", "") or "")
        if not folder:
            self.backup_result.setPlainText("Pehle folder select karo." if self.language == "ur" else "Select a folder first.")
        return folder

    def _suite_canary_plant(self):
        folder = self._suite_folder()
        if not folder:
            return
        try:
            from shellhunt.suite import plant_canaries
            planted = plant_canaries(folder)
            self.backup_result.setPlainText(
                f"🐤 Canary files planted: {len(planted)}\n"
                "Agar ransomware in files ko change kare, Check canaries "
                "foran alert dega.")
        except Exception as exc:
            self.backup_result.setPlainText(f"Canary plant failed: {exc}")

    def _suite_canary_check(self):
        folder = self._suite_folder()
        if not folder:
            return
        try:
            from shellhunt.suite import check_canaries
            self.backup_result.setPlainText(check_canaries(folder)["message"])
        except Exception as exc:
            self.backup_result.setPlainText(f"Canary check failed: {exc}")

    def _suite_backup_create(self):
        folder = self._suite_folder()
        if not folder:
            return
        dest, _ = QFileDialog.getSaveFileName(
            self, "Save verified backup", "shellhunt-backup.zip",
            "ZIP files (*.zip)")
        if not dest:
            return
        try:
            from shellhunt.suite import create_backup, verify_backup
            made = create_backup(folder, dest)
            self.backup_result.setPlainText(
                f"💾 Backup created: {made['backup']}\n"
                f"Files: {made['files']}  Size: {made['size_bytes']} bytes\n"
                + verify_backup(dest)["message"])
        except Exception as exc:
            self.backup_result.setPlainText(f"Backup failed: {exc}")

    def _suite_backup_verify(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select backup ZIP", "", "ZIP files (*.zip)")
        if not path:
            return
        try:
            from shellhunt.suite import verify_backup
            self.backup_result.setPlainText(verify_backup(path)["message"])
        except Exception as exc:
            self.backup_result.setPlainText(f"Verify failed: {exc}")

    def _suite_wp_vulns_browse(self):
        path = QFileDialog.getExistingDirectory(
            self, "Select WordPress site folder")
        if path:
            self.wp_vuln_folder.setText(path)

    def _suite_wp_vulns(self):
        folder = self.wp_vuln_folder.text().strip() or str(
            getattr(self, "scan_root", "") or "")
        if not folder:
            self.wp_vuln_result.setPlainText(
                "Pehle WordPress folder select karo."
                if self.language == "ur" else
                "Select a WordPress folder first.")
            return
        self.wp_vuln_result.setPlainText("Checking versions…")
        language = self.language
        def work():
            from shellhunt.wp_vulns import (format_wp_vuln_text,
                                            scan_wordpress_vulns)
            return format_wp_vuln_text(scan_wordpress_vulns(folder), language)
        def done(text):
            self.wp_vuln_result.setPlainText(text)
        self._run_background(work, done)


    def _suite_browse_into(self, field):
        path = QFileDialog.getExistingDirectory(self, "Select folder")
        if path:
            field.setText(path)

    def _suite_watch(self):
        folder = self.watch_folder.text().strip()
        if not folder:
            self.watch_result.setPlainText("Select a folder to watch first.")
            return
        self.watch_result.setPlainText(
            "Watching for 60 seconds — changed script files will be "
            "scanned and alerted immediately…")
        language = self.language
        def work():
            from shellhunt.watch import format_watch_text, watch_realtime
            events = watch_realtime(folder, seconds=60, interval=1.0)
            return format_watch_text(events, language)
        self._run_background(work, self.watch_result.setPlainText)

    def _suite_persistence(self):
        folder = self.pers_folder.text().strip() or None
        self.pers_result.setPlainText("Auditing persistence locations…")
        language = self.language
        def work():
            from shellhunt.persistence import (audit_persistence,
                                               format_persistence_text)
            return format_persistence_text(
                audit_persistence(web_root=folder), language)
        self._run_background(work, self.pers_result.setPlainText)

    def _suite_agency(self):
        sites = []
        for line in self.agency_input.toPlainText().splitlines():
            line = line.strip()
            if not line:
                continue
            if "|" in line:
                name, url = [part.strip() for part in line.split("|", 1)]
            else:
                name, url = line, line
            sites.append({"name": name, "url": url})
        if not sites:
            self.agency_result.setPlainText(
                "Add one client site per line first.")
            return
        self.agency_result.setPlainText(f"Checking {len(sites)} site(s)…")
        language = self.language
        def work():
            from shellhunt.agency import agency_report, format_agency_text
            return format_agency_text(agency_report(sites), language)
        self._run_background(work, self.agency_result.setPlainText)

    def _suite_network(self):
        self.network_result.setPlainText("Network Doctor checking…")
        language = self.language
        def work():
            from shellhunt.suite import network_doctor, network_report_text
            return network_report_text(network_doctor(), language)
        self._run_background(work, self.network_result.setPlainText)

    def _build_monitor(self) -> QWidget:
        """v6.0 Monitor & AI: integrity, schedule, cloud, assistant, IR kit."""
        page = QWidget(); layout = QVBoxLayout(page)
        layout.setContentsMargins(2, 2, 2, 2); layout.setSpacing(8)
        _mtitle = QHBoxLayout()
        _mmascot = QLabel(); _mmascot.setPixmap(make_ai_mascot_pixmap(44))
        _mtitle.addWidget(_mmascot)
        _mtitle.addWidget(GradientLabel("Monitor & AI Assistant", 24))
        _mtitle.addStretch(); layout.addLayout(_mtitle)
        sub = QLabel("Integrity monitor with multi-channel alerts (Telegram / email / "
                     "webhook), scheduled scans, free 24/7 cloud monitor, WordPress "
                     "deep + database scan, fix-with-backup, Incident Response Kit — "
                     "and your scan-aware AI assistant. Free-first: no subscription "
                     "needed to start.")
        sub.setObjectName("Muted"); sub.setWordWrap(True); layout.addWidget(sub)
        panel = QFrame(); panel.setObjectName("Panel")
        box = QVBoxLayout(panel); box.setContentsMargins(14, 10, 14, 10)
        row = QGridLayout(); row.setSpacing(8)
        for i, (label, fn) in enumerate((("📌 Create integrity baseline", self._monitor_baseline),
                          ("🔍 Check integrity now", self._monitor_check),
                          ("🌐 WordPress deep scan", self._monitor_wp_deep),
                          ("🧩 WordPress vuln check", self._monitor_wp_vulns),
                          ("🧰 Incident Response Kit", self._monitor_ir))):
            btn = QPushButton(label); btn.clicked.connect(fn)
            row.addWidget(btn, i // 2, i % 2)
        box.addLayout(row)
        row2 = QHBoxLayout(); row2.setSpacing(8)
        self.schedule_toggle = QCheckBox("Scheduled scan daily (alerts on change)")
        self.schedule_toggle.setChecked(bool(self.settings.get("schedule_enabled")))
        self.schedule_toggle.toggled.connect(self._monitor_schedule)
        row2.addWidget(self.schedule_toggle)
        cloud_btn = QPushButton("☁️ Register cloud monitor (24/7, free tier)")
        cloud_btn.clicked.connect(self._monitor_cloud); row2.addWidget(cloud_btn)
        box.addLayout(row2)
        sg_row = QHBoxLayout(); sg_row.setSpacing(8)
        self.siteguard_input = QLineEdit()
        self.siteguard_input.setPlaceholderText("SiteGuard: your website URL — uptime + SSL + domain expiry watch")
        self.siteguard_input.returnPressed.connect(self._monitor_siteguard)
        sg_row.addWidget(self.siteguard_input, 1)
        sg_btn = QPushButton("🛰️ SiteGuard check"); sg_btn.setObjectName("Primary")
        sg_btn.clicked.connect(self._monitor_siteguard); sg_row.addWidget(sg_btn)
        box.addLayout(sg_row)
        self.monitor_status = QLabel("Scheduled scan ON — alerts on change." if self.settings.get("schedule_enabled") else "Select a folder in File Scanner, then create a baseline.")
        self.monitor_status.setObjectName("Muted"); self.monitor_status.setWordWrap(True)
        box.addWidget(self.monitor_status)
        layout.addWidget(panel)
        ai_panel = QFrame(); ai_panel.setObjectName("Panel")
        ai_box = QVBoxLayout(ai_panel); ai_box.setContentsMargins(14, 10, 14, 10)
        self.ai_label = QLabel("")
        self.ai_label.setWordWrap(True); ai_box.addWidget(self.ai_label)
        self._refresh_ai_language()
        ask_row = QHBoxLayout(); ask_row.setSpacing(8)
        self.ai_input = QLineEdit()
        self.ai_input.setPlaceholderText("Ask about your scan… e.g. what should I fix first?")
        self.ai_input.addAction(
            QIcon(make_ai_mascot_pixmap(36)),
            QLineEdit.ActionPosition.LeadingPosition)
        self.ai_input.returnPressed.connect(self._monitor_ask)
        ask_row.addWidget(self.ai_input, 1)
        ask_btn = QPushButton("Ask"); ask_btn.setObjectName("Primary")
        ask_btn.setIcon(QIcon(make_ai_mascot_pixmap(36)))
        from PySide6.QtCore import QSize as _QS
        ask_btn.setIconSize(_QS(24, 24))
        ask_btn.clicked.connect(self._monitor_ask); ask_row.addWidget(ask_btn)
        ai_box.addLayout(ask_row)
        layout.addWidget(ai_panel)
        self.monitor_report = QTextBrowser(); self.monitor_report.setMinimumHeight(260)
        self.monitor_report.setStyleSheet("font-size:14px; line-height:1.5; padding:10px;")
        self.monitor_report.setPlaceholderText("Monitor results and AI answers appear here.")
        layout.addWidget(self.monitor_report, 1)
        return page

    def _monitor_root(self):
        root = getattr(self, "scan_root", None)
        if not root:
            self.monitor_status.setText("Select a folder in File Scanner first.")
        return root

    def _baseline_path(self):
        from pathlib import Path as _P
        return _P.home() / ".shellhunt" / "integrity-baseline.json"

    def _monitor_baseline(self):
        root = self._monitor_root()
        if not root: return
        try:
            from shellhunt.integrity import create_integrity_baseline, save_baseline
            base = create_integrity_baseline(root)
            path = self._baseline_path(); path.parent.mkdir(parents=True, exist_ok=True)
            save_baseline(base, path)
            self.monitor_status.setText(f"Baseline saved: {base['count']} files. Future checks alert on any change.")
        except Exception as exc:
            self.monitor_status.setText(f"Baseline failed: {exc}")

    def _monitor_check(self):
        root = self._monitor_root()
        if not root: return
        try:
            from shellhunt.integrity import check_integrity, format_alert, load_baseline, send_alerts
            diff = check_integrity(root, load_baseline(self._baseline_path()))
            if diff["clean"]:
                self.monitor_report.setPlainText("✅ Integrity clean — no added, changed or deleted files.")
            else:
                alert = format_alert(str(root), diff)
                results = send_alerts(alert, {})
                self.monitor_report.setPlainText(alert + f"\n\nAlerts: {results}")
        except Exception as exc:
            self.monitor_status.setText(f"Check failed (create a baseline first): {exc}")

    def _monitor_wp_deep(self):
        root = self._monitor_root()
        if not root: return
        try:
            from shellhunt.wordpress_deep import scan_wordpress_deep
            deep = scan_wordpress_deep(root)
            lines = [f"WordPress deep scan: {deep['status']}",
                     f"Plugins: {len(deep['plugins'])}  Themes: {len(deep['themes'])}"]
            lines += [f"• {p['name']} {p['version'] or ''}" for p in deep["plugins"]]
            for f in deep["findings"]:
                lines.append(f"[{f['severity'].upper()}] {f['title']} — {f['path']}\n"
                             f"🔥 Damage: {f['damage']}\n🛡️ Defend: {f['defend']}\n✅ Benefit: {f['benefit']}")
            self.monitor_report.setPlainText("\n".join(lines))
        except Exception as exc:
            self.monitor_status.setText(f"WordPress deep scan failed: {exc}")

    def _monitor_wp_vulns(self):
        root = self._monitor_root()
        if not root: return
        self.monitor_status.setText(
            "WordPress vuln check running (offline curated DB)…")
        language = self.language
        def work():
            from shellhunt.wp_vulns import (format_wp_vuln_text,
                                            scan_wordpress_vulns)
            result = scan_wordpress_vulns(root)
            return format_wp_vuln_text(result, language)
        def done(text):
            self.monitor_report.setPlainText(text)
            self.monitor_status.setText("WordPress vuln check complete.")
        self._run_background(work, done)

    def _monitor_ir(self):
        try:
            from shellhunt.incident import build_ir_checklist, checklist_markdown
            findings = [{"severity": "high" if r.score >= 60 else "medium" if r.score >= 30 else "low",
                         "title": r.path, "defend": "Quarantine or clean this file, then re-scan."}
                        for r in self.results if r.score > 0 and not r.allowlisted]
            self.monitor_report.setPlainText(
                checklist_markdown(build_ir_checklist(findings, str(getattr(self, "scan_root", "your site")))))
        except Exception as exc:
            self.monitor_status.setText(f"IR kit failed: {exc}")

    def _monitor_schedule(self, enabled):
        self.settings["schedule_enabled"] = bool(enabled); self._save_settings()
        self.monitor_status.setText(
            "Scheduled daily scan ON — integrity + scan run daily, alerts on change."
            if enabled else "Scheduled scan OFF.")

    def _monitor_cloud(self):
        url, ok = QInputDialog.getText(self, "Cloud monitor",
            "Site URL to watch 24/7 (free tier: periodic checks, may sleep/wake, "
            "alert cap — no subscription needed to start):")
        if not ok or not url.strip(): return
        try:
            from shellhunt.scheduler import register_cloud_monitor
            result = register_cloud_monitor(url.strip(), "")
            self.monitor_report.setPlainText(
                f"Cloud monitor: {result['status']}\n{result.get('free_tier_note','')}"
                + (f"\n{result.get('fallback','')}" if result["status"] != "registered" else ""))
        except Exception as exc:
            self.monitor_status.setText(f"Cloud registration failed: {exc}")

    def _ai_backend_findings(self):
        out = []
        for r in self.results:
            if r.score <= 0 or r.allowlisted:
                continue
            sev = "high" if r.score >= 60 else "medium" if r.score >= 30 else "low"
            out.append({
                "severity": sev, "title": r.path, "source": "backend",
                "damage": "A hidden web shell/backdoor here can give an "
                          "attacker remote control of your website.",
                "attacks": ["remote code execution", "data theft",
                            "defacement", "spam/SEO injection"],
                "defend": "Quarantine or clean this file with backup, "
                          "rotate passwords/keys, then re-scan.",
                "benefit": "Removes the attacker's foothold and proves "
                           "the site is clean."})
        return out

    def _ask_ai(self, question):
        from shellhunt.assistant import answer
        return answer(question, self._ai_backend_findings(),
                      api_key=self.settings.get("ai_api_key", ""),
                      frontend_report=getattr(self, "_last_frontend_report", None),
                      language=self.language, backend_scanned=bool(getattr(self, 'last_scan_at', None) or self.results))

    def _monitor_ask(self):
        question = self.ai_input.text().strip() or "What should I fix first?"
        try:
            reply = self._ask_ai(question)
            self.monitor_report.setHtml(
                "<b>AI Assistant</b>" + self._ai_cards_html(reply))
        except Exception as exc:
            self.monitor_status.setText(f"Assistant failed: {exc}")

    def _build_frontend(self) -> QWidget:
        """v5.6/v5.7 Frontend / URL scan page (neon dashboard style)."""
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(8)
        layout.addWidget(GradientLabel("Frontend / URL Security Scan", 24))
        sub = QLabel("Enter a website URL. ShellHunt-Pro fetches the page without "
                     "executing JavaScript and checks security headers, TLS, cookies, "
                     "redirects, mixed content, hidden spam/SEO injection, defacement, "
                     "external scripts/iframes — then deep-scans inline and external "
                     "JavaScript for miners, card skimmers, obfuscation and exfiltration.")
        sub.setObjectName("Muted"); sub.setWordWrap(True)
        layout.addWidget(sub)
        panel = QFrame(); panel.setObjectName("Panel")
        box = QVBoxLayout(panel); box.setContentsMargins(14, 10, 14, 10)
        row = QHBoxLayout(); row.setSpacing(9)
        self.frontend_url = QLineEdit()
        self.frontend_url.setPlaceholderText("https://your-website.example")
        self.frontend_url.returnPressed.connect(self.start_frontend_scan)
        row.addWidget(self.frontend_url, 1)
        self.frontend_scan_button = QPushButton("▶   Scan URL")
        self.frontend_scan_button.setObjectName("Primary")
        self.frontend_scan_button.clicked.connect(self.start_frontend_scan)
        row.addWidget(self.frontend_scan_button)
        box.addLayout(row)
        self.frontend_status = QLabel("Ready — backend file scan + frontend URL scan = full coverage.")
        self.frontend_status.setObjectName("Muted")
        box.addWidget(self.frontend_status)
        layout.addWidget(panel)
        self.frontend_report = QTextBrowser()
        self.frontend_report.setPlaceholderText("Frontend scan report will appear here — every finding with severity, evidence, damage, possible attacks, how to defend and the benefit of fixing it.")
        self.frontend_report.setMinimumHeight(160)
        layout.addWidget(self.frontend_report, 1)
        return page

    def start_frontend_scan(self):
        url = self.frontend_url.text().strip()
        if not url:
            self.frontend_status.setText("Enter a website URL first.")
            return
        if (getattr(self, "_frontend_thread", None) is not None
                and self._frontend_thread.isRunning()):
            return
        self.frontend_scan_button.setEnabled(False)
        self.frontend_status.setText(f"Scanning {url} … (fetching page + scripts, no JS execution)")
        self._frontend_thread = QThread()
        self._frontend_worker = FrontendWorker(url)
        self._frontend_worker.moveToThread(self._frontend_thread)
        self._frontend_thread.started.connect(self._frontend_worker.run)
        self._frontend_worker.finished.connect(self._frontend_done)
        self._frontend_worker.failed.connect(self._frontend_failed)
        self._frontend_worker.finished.connect(self._frontend_thread.quit)
        self._frontend_worker.failed.connect(self._frontend_thread.quit)
        self._frontend_worker.finished.connect(self._frontend_worker.deleteLater)
        self._frontend_worker.failed.connect(self._frontend_worker.deleteLater)
        self._frontend_thread.finished.connect(self._frontend_thread.deleteLater)
        self._frontend_thread.finished.connect(
            lambda thread=self._frontend_thread:
            self._frontend_thread_finished(thread))
        self._frontend_thread.start()

    def _frontend_thread_finished(self, thread):
        # Clear references only after the QThread has fully finished;
        # dropping the last reference while it is still running makes
        # Qt abort the whole process (same class as the v5.7.3
        # update-thread crash).
        if getattr(self, "_frontend_thread", None) is thread:
            self._frontend_thread = None
            self._frontend_worker = None

    def _frontend_done(self, report):
        from datetime import datetime
        from shellhunt.report_html import format_frontend_html
        self.frontend_scan_button.setEnabled(True)
        s = report["summary"]
        self.frontend_status.setText(
            f"Done: HTTP {report['status']} — Critical {s['critical']} · High {s['high']} · "
            f"Medium {s['medium']} · Low {s['low']} · Info {s['info']}")
        # Professional card report: every finding shows damage, possible
        # attacks, how to defend and benefit as clear sections.
        self.frontend_report.setHtml(format_frontend_html(report))
        self._last_frontend_report = report
        # Sidebar/status fix (v5.7.5): a completed frontend scan must
        # update the shared scan status. Before, only backend file
        # scans set last_scan_at, so the sidebar kept saying
        # "No scan yet" after a frontend scan.
        self.last_scan_at = datetime.now()
        stamp = f"Today, {self.last_scan_at:%I:%M %p}"
        total_findings = sum(s.values())
        self.dashboard_status.setText(
            f"●  LOCAL  |  READ-ONLY  |  Last scan: {stamp}")
        self.system_title.setText(
            "⚠  Review frontend findings" if (s["critical"] or s["high"])
            else "◈  Last scan complete")
        self.system_detail.setText(
            f"Last scan: {stamp}\n{total_findings} frontend finding(s)")
        # Overview must reflect the frontend scan too (v5.7.7): real
        # cards/donut/activity instead of "No scan yet" placeholders.
        self._log_activity(
            "🌐", f"Frontend scan — {report['final_url']} "
                  f"({total_findings} findings)")
        if report.get("domain"):
            d = report["domain"]
            self._log_activity(
                "📅", f"Domain expires {d.get('expires')} "
                      f"({d.get('days_left')} days)")
        if report.get("tls"):
            t = report["tls"]
            self._log_activity(
                "🔒", f"SSL expires {t.get('expires')} "
                      f"({t.get('days_left')} days)")
        self.populate_table()
        self.refresh_summary()
        # refresh_summary writes backend wording; restore frontend detail.
        self.system_title.setText(
            "⚠  Review frontend findings" if (s["critical"] or s["high"])
            else "◈  Last scan complete")
        self.system_detail.setText(
            f"Last scan: {stamp}\n{total_findings} frontend finding(s)")
        self._ai_bubble_notify(
            f"Frontend scan done ({total_findings} findings). " +
            ("Tap karo — sab se pehle ye karo, main batata hoon."
             if self.language == "ur" else
             "Tap me — I will tell you what to do first."))

    def _frontend_failed(self, message):
        self.frontend_scan_button.setEnabled(True)
        self.frontend_status.setText(f"Frontend scan failed: {message}")

    def _build_settings(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(16)
        layout.addLayout(self._heading("Workspace Settings", "Personalize the ShellHunt desktop experience."))
        panel = QFrame()
        panel.setObjectName("Panel")
        box = QVBoxLayout(panel)
        box.addWidget(QLabel("Interface preferences"))
        self.motion_button = QPushButton("✓   Smooth page animations: ON")
        self.motion_button.setCheckable(True)
        self.motion_button.setChecked(True)
        self.motion_button.clicked.connect(self._toggle_motion)
        box.addWidget(self.motion_button)
        box.addWidget(QLabel(tr(self.language,"language")))
        self.language_selector = QComboBox(); self.language_selector.addItem("English","en"); self.language_selector.addItem("اردو (Urdu)","ur")
        self.language_selector.currentIndexChanged.connect(self._change_language); box.addWidget(self.language_selector)
        box.addWidget(QLabel("Theme"))
        self.theme_selector = QComboBox()
        self.theme_selector.addItem("🌙 Dark (neon)", "dark")
        self.theme_selector.addItem("☀️ Light", "light")
        self.theme_selector.setCurrentIndex(1 if self.theme == "light" else 0)
        self.theme_selector.currentIndexChanged.connect(
            lambda i: self._apply_theme(self.theme_selector.itemData(i)))
        box.addWidget(self.theme_selector)
        box.addWidget(QLabel("Accent color"))
        self.accent_selector = QComboBox()
        self.accent_selector.addItem("Electric Cyan", "#20c8ff")
        self.accent_selector.addItem("Neon Violet", "#8b70ff")
        self.accent_selector.addItem("Ocean Blue", "#258bff")
        self.accent_selector.addItem("Emerald", "#08d69b")
        self.accent_selector.addItem("Alert Red", "#ff365e")
        for _i in range(self.accent_selector.count()):
            if self.accent_selector.itemData(_i) == self.accent_color:
                self.accent_selector.setCurrentIndex(_i)
        self.accent_selector.currentIndexChanged.connect(self._change_accent)
        box.addWidget(self.accent_selector)
        self.sig_button=QPushButton("🛡️   Update signatures && rules now"); self.sig_button.clicked.connect(self._update_signatures); box.addWidget(self.sig_button)
        self.rules_status_label = QLabel("Signatures / rules: checking…")
        self.rules_status_label.setObjectName("Muted"); self.rules_status_label.setWordWrap(True)
        box.addWidget(self.rules_status_label)
        self.rules_auto_box = QCheckBox("Auto-update signatures & rules daily (SHA-256 verified)")
        self.rules_auto_box.setChecked(bool(self.settings.get("rules_auto_update", True)))
        self.rules_auto_box.toggled.connect(self._toggle_rules_auto)
        box.addWidget(self.rules_auto_box)
        self._refresh_rules_status()
        self.quarantine_button=QPushButton("🧰   Quarantine High-risk files (backup first)"); self.quarantine_button.clicked.connect(self._quarantine_high); box.addWidget(self.quarantine_button)
        self.update_check_box = QCheckBox("Check for updates automatically on startup")
        self.update_check_box.setChecked(bool(self.settings.get("check_updates", True)))
        self.update_check_box.toggled.connect(self._toggle_update_check)
        box.addWidget(self.update_check_box)
        self.update_button = QPushButton("⬆️   Check for updates now")
        self.update_button.clicked.connect(lambda: self.check_updates(manual=True))
        box.addWidget(self.update_button)
        self.tour_button = QPushButton("👋   Run welcome tour again")
        self.tour_button.clicked.connect(lambda: self.show_first_run_wizard(force=True))
        box.addWidget(self.tour_button)
        box.addWidget(QLabel("Tip: drag & drop a folder anywhere in the window to scan it. Ctrl+K opens the command palette. Right-click any finding for quarantine / allowlist / copy path / open folder."))
        box.addWidget(QLabel("Scheduled scans: CLI --schedule MINUTES • Folder watch: --watch SECONDS • Telegram alerts: --telegram-alert (env token)"))
        box.addWidget(QLabel("AI Assistant"))
        from shellhunt.assistant import API_KEY_HOWTO, mask_api_key
        self.ai_key_howto = QLabel(API_KEY_HOWTO[
            "ur" if self.language == "ur" else "en"])
        self.ai_key_howto.setObjectName("Muted")
        self.ai_key_howto.setWordWrap(True)
        box.addWidget(self.ai_key_howto)
        self.ai_key_input = QLineEdit()
        self.ai_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.ai_key_input.setPlaceholderText(
            "Paste free API key here (optional)")
        box.addWidget(self.ai_key_input)
        key_row = QHBoxLayout(); key_row.setSpacing(8)
        self.ai_key_save = QPushButton("Save key")
        self.ai_key_save.clicked.connect(self._save_ai_key)
        self.ai_key_test = QPushButton("Test key")
        self.ai_key_test.clicked.connect(self._test_ai_key)
        self.ai_key_remove = QPushButton("Remove key")
        self.ai_key_remove.clicked.connect(self._remove_ai_key)
        self.ai_key_get = QPushButton("Get free key (openrouter.ai)")
        self.ai_key_get.clicked.connect(lambda: QDesktopServices.openUrl(
            QUrl("https://openrouter.ai/keys")))
        for _b in (self.ai_key_save, self.ai_key_test,
                   self.ai_key_remove, self.ai_key_get):
            key_row.addWidget(_b)
        box.addLayout(key_row)
        saved = mask_api_key(self.settings.get("ai_api_key", ""))
        self.ai_key_status = QLabel(
            f"Saved key: {saved} (only on this computer)" if saved else
            "No key saved — built-in AI answers fully offline.")
        self.ai_key_status.setObjectName("Muted")
        self.ai_key_status.setWordWrap(True)
        box.addWidget(self.ai_key_status)
        box.addWidget(QLabel("Privacy & scanning"))
        privacy = QLabel("● Local processing only\n● Read-only file inspection\n● Scanned content is never executed\n● Scanner does not upload files to a cloud service")
        privacy.setObjectName("Muted")
        box.addWidget(privacy)
        layout.addWidget(panel)
        layout.addStretch()
        return _scrollable(page)

    def _save_ai_key(self):
        from shellhunt.assistant import mask_api_key
        key = self.ai_key_input.text().strip()
        if not key:
            self.ai_key_status.setText(
                "Nothing pasted — no key saved, built-in AI still works.")
            return
        self.settings["ai_api_key"] = key
        self._save_settings(); self.ai_key_input.clear()
        self.ai_key_status.setText(
            f"Saved key: {mask_api_key(key)} (only on this computer). "
            "Press Test key to check it.")

    def _remove_ai_key(self):
        self.settings["ai_api_key"] = ""
        self._save_settings(); self.ai_key_input.clear()
        self.ai_key_status.setText(
            "Key removed — built-in AI answers fully offline.")

    def _test_ai_key(self):
        from shellhunt.assistant import test_api_key
        key = (self.ai_key_input.text().strip()
               or self.settings.get("ai_api_key", ""))
        self.ai_key_test.setEnabled(False)
        self.ai_key_status.setText("Testing key…")
        worker = _AiKeyTestWorker(key)
        thread = QThread(self)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.done.connect(self._ai_key_test_done)
        worker.done.connect(thread.quit)
        thread.finished.connect(thread.deleteLater)
        self._ai_key_thread, self._ai_key_worker = thread, worker
        thread.start()

    def _ai_key_test_done(self, result):
        self.ai_key_test.setEnabled(True)
        self.ai_key_status.setText(result.get("message", ""))

    def _pulse_control(self, widget):
        if not self.motion_enabled:
            return
        effect = widget.graphicsEffect()
        if effect is None:
            effect = QGraphicsOpacityEffect(widget)
            widget.setGraphicsEffect(effect)
        animation = QPropertyAnimation(effect, b"opacity", self)
        animation.setDuration(180)
        animation.setStartValue(0.62)
        animation.setEndValue(1.0)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        animation.start()
        self._control_animations = getattr(self, "_control_animations", [])
        self._control_animations.append(animation)

    def _change_language(self, index):
        try:
            self.language = self.language_selector.itemData(index) or "en"
            self.settings["language"] = self.language
            self._save_settings()
            self.dashboard_nav.setText("▦   "+tr(self.language,"overview"))
            self.scan_nav.setText("⌕   "+tr(self.language,"scanner"))
            self.results_nav.setText("▤   "+tr(self.language,"findings"))
            self.reports_nav.setText("▥   "+tr(self.language,"reports"))
            self.custom_rules_nav.setText("⬡   "+tr(self.language,"custom_rules"))
            self.settings_nav.setText("⚙   "+tr(self.language,"settings"))
            self.help_nav.setText("ⓘ   "+tr(self.language,"help"))
            self.monitor_nav.setText("🛡️🤖   "+tr(self.language,"monitor"))
            self._refresh_ai_language()
            self.ready_label.setText("●  "+tr(self.language,"ready"))
            self.report_export_button.setText(tr(self.language,"export"))
        except Exception as exc:
            QMessageBox.warning(self, tr(self.language,"error"), f"{exc}\n{tr(self.language,'try_again')}")
    def _run_background(self, func, on_done):
        thread = QThread(self)
        worker = _FuncWorker(func)
        worker.moveToThread(thread)
        # Never connect a closure directly: it would run in the worker
        # thread and widget access there crashes the app (SiteGuard
        # v6.2.0). The receiver lives on the GUI thread, so Qt queues
        # deliver() back here.
        receiver = _CallbackReceiver(on_done, self)
        thread.started.connect(worker.run)
        worker.finished.connect(receiver.deliver)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(receiver.deleteLater)
        thread.finished.connect(thread.deleteLater)
        if not hasattr(self, "_bg_threads"):
            self._bg_threads = []
        entry = (thread, worker, receiver)
        self._bg_threads.append(entry)
        def _forget(entry=entry):
            if entry in self._bg_threads:
                self._bg_threads.remove(entry)
        thread.finished.connect(_forget)
        thread.start()
    def _refresh_rules_status(self):
        try:
            from shellhunt.rules_feed import local_versions, status_text
            self.rules_status_label.setText(status_text(
                {"status": "current", "versions": local_versions()}))
        except Exception:
            self.rules_status_label.setText("Signatures / rules: bundled database in use.")
    def _toggle_rules_auto(self, checked):
        self.settings["rules_auto_update"] = bool(checked)
        self._save_settings()
    def _update_signatures(self):
        # Manual check: versioned feed, SHA-256 verified before applying.
        self.sig_button.setEnabled(False); self.sig_button.setText("Checking rules feed…")
        def work():
            from shellhunt.rules_feed import check_and_update, status_text
            return status_text(check_and_update(force=True))
        self._run_background(work, self._rules_update_done)
    def _rules_update_done(self, text):
        self.sig_button.setEnabled(True)
        self.sig_button.setText("🛡️   Update signatures && rules now")
        self.rules_status_label.setText(text)
        QMessageBox.information(self, "Signatures & rules", text)
    def auto_check_rules_feed(self):
        # Background daily check (interval enforced inside rules_feed);
        # silent unless an update was actually applied.
        if not self.settings.get("rules_auto_update", True):
            return
        def work():
            from shellhunt.rules_feed import check_and_update, status_text
            result = check_and_update(force=False)
            return status_text(result) if result["status"] == "updated" else ""
        def done(text):
            if text:
                self.rules_status_label.setText(text)
                self.statusBar().showMessage(text, 6000)
        self._run_background(work, done)
    def _quarantine_high(self):
        try:
            if not self.results or self.scan_root is None:
                QMessageBox.information(self,tr(self.language,"no_results"),tr(self.language,"run_first")); return
            from shellhunt.quarantine import quarantine_high
            qdir=Path.home()/".shellhunt"/"quarantine"
            done=quarantine_high(self.results,self.scan_root,qdir)
            QMessageBox.information(self,"Quarantine",f"{len(done)} file(s) quarantined with backup manifest:\n{qdir}")
        except Exception as exc:
            QMessageBox.warning(self,tr(self.language,"error"),f"{exc}\n{tr(self.language,'try_again')}")
    def _toggle_motion(self, checked):
        self.motion_enabled = checked
        self.settings["motion"] = bool(checked)
        self._save_settings()
        self.motion_button.setText("✓   Smooth page animations: ON" if checked else "○   Smooth page animations: OFF")
        self._pulse_control(self.motion_button)

    def _change_accent(self, index):
        self._apply_accent(self.accent_selector.itemData(index))
        self._pulse_control(self.accent_selector)
        self.statusBar().showMessage(f"Accent theme changed to {self.accent_selector.currentText()}", 2500)

    def _apply_accent(self, color, persist=True):
        self.accent_color = color or "#20c8ff"
        for button in (getattr(self, "scan_button", None),
                       getattr(self, "quick_scan_button", None)):
            if button is not None:
                button.setStyleSheet(
                    f"QPushButton#Primary {{ background:{self.accent_color};"
                    f" color:#fff; border:1px solid {self.accent_color}; }}")
        if persist:
            self.settings["accent"] = self.accent_color
            self._save_settings()

    def _apply_theme(self, theme, persist=True):
        self.theme = "light" if theme == "light" else "dark"
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(LIGHT_STYLE if self.theme == "light" else DARK_STYLE)
        GradientLabel.set_theme_colors(self.theme == "light")
        for label in self.findChildren(GradientLabel):
            label.update()
        if persist:
            self.settings["theme"] = self.theme
            self._save_settings()
            self.show_toast("Theme changed",
                            f"{'Light' if self.theme == 'light' else 'Dark'} theme applied.")

    def _save_settings(self):
        try:
            prefs.save_settings(self.settings)
        except OSError:
            pass

    def _toggle_update_check(self, checked):
        self.settings["check_updates"] = bool(checked)
        self._save_settings()

    def show_toast(self, title, message, accent=None):
        # Expired toasts deleteLater() themselves; never touch a stored
        # wrapper whose C++ object is gone (v5.7.7 Toast-deleted fix).
        self._toasts = [t for t in self._toasts
                        if _qt_alive(t) and t.isVisible()]
        toast = Toast(self, title, message, accent or self.accent_color)
        self._toasts.append(toast)
        toast.destroyed.connect(
            lambda _obj=None, t=toast: self._forget_toast(t))
        offset = sum(t.height() + 10 for t in self._toasts[:-1]
                     if _qt_alive(t) and t.isVisible())
        toast.show_toast(stack_offset=offset)
        return toast

    def _forget_toast(self, toast):
        self._toasts = [t for t in self._toasts if t is not toast]

    # --- drag & drop -------------------------------------------------
    def dragEnterEvent(self, event):  # noqa: N802 - Qt API name
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):  # noqa: N802 - Qt API name
        paths = [url.toLocalFile() for url in event.mimeData().urls()]
        if self._accept_dropped_paths(paths):
            event.acceptProposedAction()

    def _accept_dropped_paths(self, paths) -> bool:
        target = prefs.dropped_scan_target(paths)
        if target is None:
            self.show_toast("Nothing to scan",
                            "Drop a folder (or a file inside one) to scan it.",
                            "#ffa51f")
            return False
        self.set_scan_folder(target)
        self.show_toast("Folder ready", f"{target} — press Start Scan.")
        return True

    def set_scan_folder(self, folder):
        self.scan_root = Path(folder)
        self.selected_path.setText(str(self.scan_root))
        self.quick_path.setText(str(self.scan_root))
        prefs.add_recent_folder(self.settings, str(self.scan_root))
        self._save_settings()
        self._log_activity("📁", f"Folder selected: {self.scan_root.name}")

    # --- recent folders / scans --------------------------------------
    def _show_recent_menu(self):
        menu = QMenu(self)
        folders = self.settings.get("recent_folders", [])
        scans = self.settings.get("recent_scans", [])
        if not folders and not scans:
            menu.addAction("No recent folders yet").setEnabled(False)
        for folder in folders:
            action = menu.addAction(f"📁  {folder}")
            action.triggered.connect(
                lambda _c=False, f=folder: self.set_scan_folder(Path(f)))
        if scans:
            menu.addSeparator()
            menu.addAction("Recent scans — click to rescan").setEnabled(False)
            for scan in scans:
                label = (f"ϟ  {scan.get('folder', '')}  •  "
                         f"{scan.get('files', 0):,} files, "
                         f"{scan.get('flagged', 0):,} flagged, "
                         f"{scan.get('high', 0):,} High")
                action = menu.addAction(label)
                action.triggered.connect(
                    lambda _c=False, f=scan.get("folder", ""):
                    self._rescan_folder(f))
        menu.exec(self.recent_button.mapToGlobal(
            self.recent_button.rect().bottomLeft()))

    def _rescan_folder(self, folder):
        if folder and Path(folder).is_dir():
            self.set_scan_folder(Path(folder))
            self.start_scan(origin="overview")
        else:
            self.show_toast("Folder not found", str(folder), "#ffa51f")

    # --- command palette ---------------------------------------------
    def _commands(self):
        return [
            {"title": "Start scan", "hint": "Ctrl+Enter",
             "run": lambda: self.start_scan("overview")},
            {"title": "Stop scan", "hint": "Esc", "run": self.stop_scan},
            {"title": "Browse folder…", "hint": "Ctrl+O",
             "run": lambda: self.choose_folder(stay_on_overview=True)},
            {"title": "Go to Overview", "hint": "Ctrl+1",
             "run": lambda: self._navigate(0)},
            {"title": "Go to File Scanner", "hint": "Ctrl+2",
             "run": lambda: self._navigate(1)},
            {"title": "Go to Findings", "hint": "Ctrl+3",
             "run": lambda: self._navigate(2)},
            {"title": "Go to Settings", "hint": "Ctrl+6",
             "run": lambda: self._navigate(3)},
            {"title": "Export reports (JSON/TXT/HTML/PDF)", "hint": "Ctrl+E",
             "run": self.export_reports},
            {"title": "Remediation Guide", "hint": "cleanup playbook",
             "run": self.show_remediation_guide},
            {"title": "Allowlist manager", "hint": "known-good files",
             "run": self.manage_allowlist},
            {"title": "WordPress checksum check", "hint": "wordpress.org",
             "run": self.run_wordpress_check},
            {"title": "Save integrity baseline", "hint": "SHA-256",
             "run": self.save_baseline},
            {"title": "Compare with baseline", "hint": "integrity",
             "run": self.compare_with_baseline},
            {"title": "Quarantine High-risk files", "hint": "backup first",
             "run": self._quarantine_high},
            {"title": "Update signature database", "hint": "verified",
             "run": self._update_signatures},
            {"title": "Check for updates", "hint": f"current v{APP_VERSION}",
             "run": lambda: self.check_updates(manual=True)},
            {"title": "Toggle dark / light theme", "hint": "appearance",
             "run": lambda: self._apply_theme(
                 "light" if self.theme == "dark" else "dark")},
            {"title": "Welcome tour", "hint": "first-run guide",
             "run": lambda: self.show_first_run_wizard(force=True)},
            {"title": "Ask AI Assistant (bubble)", "hint": "Ctrl+J",
             "run": self._toggle_ai_chat},
            {"title": "Go to Frontend Scan", "hint": "URL scan",
             "run": lambda: self._navigate(4)},
            {"title": "Go to Monitor & AI", "hint": "Ctrl+8",
             "run": lambda: self._navigate(5)},
            {"title": "Security Suite — ScamShield / Log / Backup / Network",
             "hint": "Ctrl+9", "run": lambda: self._navigate(6)},
            {"title": "Help & shortcuts", "hint": "F1", "run": self.show_help},
            {"title": "About ShellHunt", "hint": f"v{APP_VERSION}",
             "run": self.show_about},
        ]

    def open_command_palette(self):
        palette = CommandPalette(self, self._commands())
        if palette.exec() and palette.chosen:
            palette.chosen["run"]()

    # --- auto-update check -------------------------------------------
    def check_updates(self, manual=False):
        if self._update_thread is not None and self._update_thread.isRunning():
            return
        self._update_manual = manual
        self._update_thread = QThread()
        worker = UpdateWorker()
        worker.moveToThread(self._update_thread)
        self._update_thread.started.connect(worker.run)
        worker.finished.connect(self._update_checked)
        worker.finished.connect(self._update_thread.quit)
        worker.finished.connect(worker.deleteLater)
        self._update_thread.finished.connect(self._update_thread.deleteLater)
        self._update_thread.finished.connect(
            lambda thread=self._update_thread:
            self._update_thread_finished(thread))
        self._update_worker = worker
        self._update_thread.start()

    def _update_thread_finished(self, thread):
        # Clear references only after the QThread has fully finished.
        # Dropping the last reference while it is still running makes Qt
        # abort the whole process (app vanished ~4-5s after opening).
        if getattr(self, "_update_thread", None) is thread:
            self._update_thread = None
            self._update_worker = None

    def _update_checked(self, result):
        # Do NOT clear self._update_thread here: the worker has emitted
        # finished but its QThread may still be running (see above).
        if result.get("update_available"):
            latest = result["latest"]
            self.show_toast("Update available",
                            f"ShellHunt-Pro v{latest} is out — "
                            f"you have v{APP_VERSION}.", "#19e39a")
            self._offer_in_app_update(result)
        elif getattr(self, "_update_manual", False):
            if result.get("status") == "ok":
                QMessageBox.information(
                    self, "Check for updates",
                    f"You are on the latest version (v{APP_VERSION}).")
            else:
                QMessageBox.warning(
                    self, "Check for updates",
                    "Could not reach GitHub (offline-safe). "
                    "Please try again when you are online.")

    def _offer_in_app_update(self, result):
        """Professional update dialog: Update Now / Later (v5.7.6)."""
        latest = result["latest"]
        kind = updater.install_kind()
        asset = (result.get("portable") if kind == "portable"
                 else result.get("installer") if kind == "installed"
                 else None)
        highlights = result.get("highlights") or []
        lines = [f"ShellHunt-Pro v{latest} is available "
                 f"(you have v{APP_VERSION})."]
        if highlights:
            lines.append("")
            lines += [f"• {h}" for h in highlights]
        lines.append("")
        if kind == "installed" and asset:
            lines.append("Update Now downloads the new version inside "
                         "the app and upgrades this install in place — "
                         "no uninstall, no manual download. Your "
                         "settings and recent folders are kept.")
        elif kind == "portable" and asset:
            lines.append("This is the portable copy: Update Now "
                         "downloads the new portable zip and opens its "
                         "folder — unzip it over this folder to update. "
                         "Settings are kept.")
        else:
            lines.append("This is a source install (Linux/Kali/macOS): "
                         "update with `git pull` in the ShellHunt-Pro "
                         "folder, then restart the app — the Windows "
                         "installer is not used here. Your settings in "
                         "~/.shellhunt are kept.")
        dialog = QDialog(self)
        dialog.setWindowTitle("Update available")
        _fit_to_screen(dialog, 620, 520)
        layout = QVBoxLayout(dialog)
        body = QTextBrowser()
        body.setPlainText("\n".join(lines))
        layout.addWidget(body, 1)
        row = QHBoxLayout()
        row.addStretch()
        later_btn = QPushButton("Later")
        later_btn.clicked.connect(dialog.reject)
        row.addWidget(later_btn)
        update_btn = QPushButton(
            "⬆️ Update Now" if asset else "Open download page")
        update_btn.setObjectName("Primary")
        update_btn.setDefault(True)
        update_btn.clicked.connect(dialog.accept)
        row.addWidget(update_btn)
        layout.addLayout(row)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if asset and kind in ("installed", "portable"):
            self._start_update_download(asset, kind, latest)
        elif result.get("url"):
            QDesktopServices.openUrl(QUrl(result["url"]))

    def _start_update_download(self, asset, kind, latest):
        if getattr(self, "_dl_thread", None) is not None and \
                self._dl_thread.isRunning():
            return
        dest = (Path.home() / "Downloads" if kind == "portable"
                else updater.update_download_dir())
        self._dl_kind = kind
        self._dl_latest = latest
        dialog = QProgressDialog(
            f"Downloading ShellHunt-Pro v{latest}…", "Cancel", 0, 100, self)
        dialog.setWindowTitle("Updating ShellHunt-Pro")
        dialog.setAutoClose(False)
        dialog.setAutoReset(False)
        dialog.setMinimumDuration(0)
        self._dl_dialog = dialog
        worker = UpdateDownloadWorker(asset, dest)
        thread = QThread()
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.progress.connect(self._update_download_progress)
        worker.finished.connect(self._update_download_done)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(
            lambda t=thread: self._dl_thread_finished(t))
        dialog.canceled.connect(worker.cancel_event.set)
        self._dl_worker = worker
        self._dl_thread = thread
        dialog.show()
        thread.start()

    def _dl_thread_finished(self, thread):
        # Clear references only after the QThread fully finished (the
        # v5.7.3 lesson: dropping a running QThread aborts the app).
        if getattr(self, "_dl_thread", None) is thread:
            self._dl_thread = None
            self._dl_worker = None

    def _update_download_progress(self, done, total):
        dialog = getattr(self, "_dl_dialog", None)
        if dialog is None:
            return
        if total > 0:
            dialog.setValue(min(100, int(done * 100 / total)))
            dialog.setLabelText(
                f"Downloading ShellHunt-Pro v{self._dl_latest}… "
                f"{done / 1048576:.1f} / {total / 1048576:.1f} MB")
        else:
            dialog.setRange(0, 0)  # busy indicator, size unknown

    def _update_download_done(self, result):
        dialog = getattr(self, "_dl_dialog", None)
        if dialog is not None:
            dialog.close()
            self._dl_dialog = None
        if result.get("cancelled"):
            self.show_toast("Update cancelled",
                            "Nothing was changed.", "#ffb020")
            return
        if not result.get("ok"):
            QMessageBox.warning(
                self, "Update failed",
                f"{result.get('error', 'Download failed.')}\n\n"
                "Your current version is untouched. Please try again, "
                "or download from the GitHub Releases page.")
            return
        path = Path(result["path"])
        if self._dl_kind == "portable":
            QMessageBox.information(
                self, "Update downloaded",
                f"ShellHunt-Pro v{self._dl_latest} portable zip is in "
                f"your Downloads folder:\n{path.name}\n\nClose "
                "ShellHunt, unzip it over this portable folder, and "
                "open ShellHunt.exe again. Settings are kept.")
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent)))
            return
        answer = QMessageBox.question(
            self, "Ready to update",
            f"ShellHunt-Pro v{self._dl_latest} is downloaded and "
            "verified.\n\nThe installer will now upgrade this install "
            "in place (no uninstall needed) and ShellHunt will close. "
            "Your settings and shortcuts are kept.\n\nUpdate now?")
        if answer != QMessageBox.StandardButton.Yes:
            self.show_toast("Update ready",
                            "Installer kept — run Check for updates "
                            "when you are ready.", "#19e39a")
            return
        import subprocess
        try:
            subprocess.Popen([str(path)], close_fds=True)
        except Exception as exc:
            QMessageBox.warning(
                self, "Update failed",
                f"Could not start the installer: {exc}\n\n"
                f"It is saved at:\n{path}")
            return
        # Close cleanly so the installer can replace files in place
        # (it also has CloseApplications=yes as a safety net).
        QApplication.quit()

    # --- first-run wizard --------------------------------------------
    def show_first_run_wizard(self, force=False):
        if self.settings.get("first_run_done") and not force:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Welcome to ShellHunt-Pro")
        _fit_to_screen(dialog, 560, 430)
        layout = QVBoxLayout(dialog)
        pages = [
            ("👋 Welcome to ShellHunt-Pro",
             "Defensive, read-only web-shell scanner. It never executes, "
             "edits or uploads your files — scanning is 100% local."),
            ("📁 Pick a folder",
             "Browse for a website/project folder, drag & drop it anywhere "
             "in the window, or right-click a folder in Windows Explorer "
             "and choose “Scan with ShellHunt”. Recent folders stay one "
             "click away in the Recent menu."),
            ("⌘ Work fast",
             "Ctrl+K command palette • Ctrl+Enter scan • Alt+Left/Right "
             "back/forward • Ctrl+1–7 pages • Esc stop • F1 help. "
             "Right-click any finding to quarantine, allowlist, copy its "
             "path or open its folder."),
            ("🛡️ Stay protected",
             "Review High findings first, open the Remediation Guide, "
             "export a PDF report, and let ShellHunt check for updates "
             "automatically (Settings)."),
        ]
        stack = QStackedLayout()
        for title, body in pages:
            page = QWidget()
            page_box = QVBoxLayout(page)
            head = QLabel(title)
            head.setStyleSheet("font-size:19px;font-weight:800;")
            text = QLabel(body)
            text.setWordWrap(True)
            page_box.addWidget(head)
            page_box.addWidget(text)
            page_box.addStretch()
            stack.addWidget(page)
        layout.addLayout(stack)
        nav = QHBoxLayout()
        back = QPushButton("← Back")
        skip = QPushButton("Skip tour")
        nxt = QPushButton("Next →")
        nxt.setObjectName("Primary")
        nav.addWidget(back)
        nav.addWidget(skip)
        nav.addStretch()
        nav.addWidget(nxt)
        layout.addLayout(nav)

        def sync():
            index = stack.currentIndex()
            back.setEnabled(index > 0)
            nxt.setText("Finish ✓" if index == len(pages) - 1 else "Next →")
        back.clicked.connect(
            lambda: (stack.setCurrentIndex(stack.currentIndex() - 1), sync()))
        skip.clicked.connect(dialog.reject)
        def advance():
            if stack.currentIndex() == len(pages) - 1:
                dialog.accept()
            else:
                stack.setCurrentIndex(stack.currentIndex() + 1)
                sync()
        nxt.clicked.connect(advance)
        sync()
        dialog.exec()
        self.settings["first_run_done"] = True
        self._save_settings()

    def _heading(self, title: str, subtitle: str) -> QVBoxLayout:
        layout = QVBoxLayout()
        title_label = QLabel(title)
        title_label.setObjectName("PageTitle")
        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("Muted")
        layout.addWidget(title_label)
        layout.addWidget(subtitle_label)
        return layout

    def _build_quick_scan(self) -> QFrame:
        """Compact scan controls on Overview, sharing scanner state/logic."""
        panel = QFrame()
        panel.setObjectName("Panel")
        box = QVBoxLayout(panel)
        box.setContentsMargins(14, 7, 14, 7)
        box.setSpacing(4)
        row = QHBoxLayout()
        row.setSpacing(9)
        title = GradientLabel("⌕   Quick Scan", 12)
        row.addWidget(title)
        self.quick_path = QLabel("No folder selected — choose a folder to scan")
        self.quick_path.setObjectName("Muted")
        self.quick_path.setToolTip("Selected scan folder (same selection as File Scanner)")
        self.quick_path.setMinimumWidth(0)
        self.quick_path.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        row.addWidget(self.quick_path, 1)
        self.quick_rules_label = QLabel("Rules: Default")
        self.quick_rules_label.setObjectName("Eyebrow")
        row.addWidget(self.quick_rules_label)
        box.addLayout(row)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.quick_rules_button = QPushButton("Custom rules")
        self.quick_rules_button.setToolTip("Optional: load a JSON file containing your own detection rules.")
        self.quick_rules_button.clicked.connect(self.choose_rules)
        row.addWidget(self.quick_rules_button)
        self.quick_choose_button = QPushButton("📁  Browse folder")
        self.quick_choose_button.clicked.connect(lambda: self.choose_folder(stay_on_overview=True))
        row.addWidget(self.quick_choose_button)
        self.quick_scan_button = QPushButton("▶   Start Scan")
        self.quick_scan_button.setObjectName("Primary")
        self.quick_scan_button.clicked.connect(lambda: self.start_scan(origin="overview"))
        row.addWidget(self.quick_scan_button)
        self.quick_stop_button = QPushButton("■   Stop")
        self.quick_stop_button.setObjectName("StopButton")
        self.quick_stop_button.setEnabled(False)
        self.quick_stop_button.clicked.connect(self.stop_scan)
        row.addWidget(self.quick_stop_button)
        self.quick_frontend_button = QPushButton("🌐  Frontend / URL Scan")
        self.quick_frontend_button.setToolTip("Scan a live website URL: headers, TLS, cookies, redirects, hidden spam and deep JavaScript analysis")
        self.quick_frontend_button.clicked.connect(lambda: self._navigate(4))
        row.addWidget(self.quick_frontend_button)
        for button in (self.quick_rules_button, self.quick_choose_button,
                       self.quick_scan_button, self.quick_stop_button, self.quick_frontend_button):
            button.setMinimumHeight(34)
            button.setMinimumWidth(0)
            button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        box.addLayout(row)
        progress_row = QHBoxLayout()
        progress_row.setSpacing(10)
        self.quick_progress = ShineProgressBar()
        self.quick_progress.setRange(0, 100)
        self.quick_progress.setValue(0)
        self.quick_progress.setTextVisible(False)
        self.quick_progress.setFixedHeight(8)
        progress_row.addWidget(self.quick_progress, 1)
        self.quick_status = QLabel("Ready to scan")
        self.quick_status.setObjectName("Muted")
        self.quick_status.setMaximumWidth(300)
        self.quick_status.setWordWrap(False)
        progress_row.addWidget(self.quick_status)
        box.addLayout(progress_row)
        return panel

    def _build_scan_report(self) -> QFrame:
        """Full scan-report result panel: verdict, stats grid, top findings."""
        panel = QFrame()
        panel.setObjectName("Panel")
        box = QVBoxLayout(panel)
        box.setContentsMargins(14, 8, 14, 8)
        box.setSpacing(5)
        header = QHBoxLayout()
        title = GradientLabel("▤   Scan Report", 13)
        header.addWidget(title)
        header.addStretch()
        actions = QGridLayout()
        actions.setSpacing(6)
        self.report_guide_button = QPushButton("🛡️ Remediation Guide")
        self.report_guide_button.setToolTip(
            "How to clean up and prevent website malware, matched to this scan")
        self.report_guide_button.clicked.connect(self.show_remediation_guide)
        self.report_guide_button.setObjectName("CompactButton")
        self.report_guide_button.setMinimumWidth(0)
        self.report_guide_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.baseline_save_button = QPushButton("💾 Baseline")
        self.baseline_save_button.setToolTip(
            "Save a SHA-256 integrity baseline of this scan to detect "
            "new/modified/deleted files later")
        self.baseline_save_button.clicked.connect(self.save_baseline)
        self.baseline_save_button.setObjectName("CompactButton")
        self.baseline_save_button.setMinimumWidth(0)
        self.baseline_save_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.baseline_compare_button = QPushButton("🔍 Integrity")
        self.baseline_compare_button.setToolTip(
            "Compare this scan with a saved baseline: new, modified and "
            "deleted file alerts")
        self.baseline_compare_button.clicked.connect(self.compare_with_baseline)
        self.baseline_compare_button.setObjectName("CompactButton")
        self.baseline_compare_button.setMinimumWidth(0)
        self.baseline_compare_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.allowlist_button = QPushButton("✅ Allowlist")
        self.allowlist_button.setToolTip(
            "View, add and remove allowlist entries (known-good paths / "
            "SHA-256 hashes excluded from indicator counts)")
        self.allowlist_button.clicked.connect(self.manage_allowlist)
        self.allowlist_button.setObjectName("CompactButton")
        self.allowlist_button.setMinimumWidth(0)
        self.allowlist_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.wordpress_button = QPushButton("🌐 WordPress")
        self.wordpress_button.setToolTip(
            "Compare WordPress core files with official wordpress.org "
            "checksums (offline-safe)")
        self.wordpress_button.clicked.connect(self.run_wordpress_check)
        self.wordpress_button.setObjectName("CompactButton")
        self.wordpress_button.setMinimumWidth(0)
        self.wordpress_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.report_export_button = QPushButton("Export Reports")
        self.report_export_button.clicked.connect(self.export_reports)
        self.report_export_button.setObjectName("CompactButton")
        self.report_export_button.setMinimumWidth(0)
        self.report_export_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        for _i, _btn in enumerate((self.report_guide_button, self.baseline_save_button,
                self.baseline_compare_button, self.allowlist_button,
                self.wordpress_button, self.report_export_button)):
            actions.addWidget(_btn, _i // 3, _i % 3)
        self.report_findings_button = QPushButton("View Findings  →")
        self.report_findings_button.setObjectName("LinkButton")
        self.report_findings_button.clicked.connect(lambda: self._navigate(2))
        header.addWidget(self.report_findings_button)
        box.addLayout(header)
        box.addLayout(actions)
        self.report_verdict = QLabel("Run a scan to generate the full report")
        self.report_verdict.setObjectName("Verdict")
        self.report_verdict.setWordWrap(True)
        self.report_verdict.setMinimumWidth(0)
        self.report_verdict.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.report_verdict.setStyleSheet(
            "color:#a9c3e2; background:#0d1d36; border:1px solid #24466e;")
        box.addWidget(self.report_verdict)
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(2)
        self.report_stats = {}
        stat_defs = [
            ("scanned", "FILES SCANNED"), ("clean", "CLEAN FILES"),
            ("flagged", "FLAGGED FILES"), ("indicators", "TOTAL INDICATORS"),
            ("highest", "HIGHEST SCORE"), ("average", "AVG FLAGGED SCORE"),
            ("duration", "SCAN DURATION"), ("rules", "RULES USED"),
        ]
        for index, (key, caption) in enumerate(stat_defs):
            cell = QVBoxLayout()
            cell.setSpacing(0)
            value = QLabel("—")
            value.setObjectName("StatValue")
            label = QLabel(caption)
            label.setObjectName("StatLabel")
            cell.addWidget(value)
            cell.addWidget(label)
            grid.addLayout(cell, index // 4, index % 4)
            self.report_stats[key] = value
        box.addLayout(grid)
        self.report_meta = QLabel("No scan yet — results, top findings and export will appear here.")
        self.report_meta.setObjectName("Muted")
        self.report_meta.setWordWrap(True)
        box.addWidget(self.report_meta)
        self.report_table = QTableWidget(0, 4)
        self.report_table.setObjectName("ReportTable")
        self.report_table.setHorizontalHeaderLabels(
            ["Top findings — click to inspect", "Risk", "Score", "Top indicators"])
        self.report_table.verticalHeader().setVisible(False)
        self.report_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.report_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.report_table.setFixedHeight(104)
        header_view = self.report_table.horizontalHeader()
        header_view.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header_view.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header_view.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        header_view.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.report_table.setColumnWidth(1, 72)
        self.report_table.setColumnWidth(2, 52)
        self.report_table.setColumnWidth(3, 118)
        self.report_table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.report_table.cellClicked.connect(self._open_report_finding)
        self.report_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.report_table.customContextMenuRequested.connect(
            lambda pos: self._finding_context_menu(self.report_table, pos))
        self.report_table.setMouseTracking(True)
        self.report_table.cellEntered.connect(self._highlight_report_row)
        self._report_hover_row = -1
        box.addWidget(self.report_table)
        return panel

    def _highlight_report_row(self, row: int, _column: int):
        if row == self._report_hover_row:
            return
        self._report_hover_row = row
        for r in range(self.report_table.rowCount()):
            for c in range(self.report_table.columnCount()):
                item = self.report_table.item(r, c)
                if item is not None:
                    item.setBackground(QColor("#16345c") if r == row else QColor("#081426"))

    @staticmethod
    def _risk_pill(risk: str) -> QLabel:
        colors = {"Critical": "#ff365e", "High": "#ff5c39", "Medium": "#ffa51f", "Low": "#08d69b", "Info": "#20c8ff"}
        color = colors.get(risk, "#8ea2bd")
        pill = QLabel(risk)
        pill.setMinimumWidth(64)
        pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pill.setStyleSheet(
            f"color:{color};background:rgba(10,20,40,220);border:1px solid {color};"
            "border-radius:8px;padding:0px 8px;font-weight:800;font-size:10px;")
        return pill

    def show_remediation_guide(self):
        """Severity-aware cleanup & prevention playbook for this scan."""
        flagged = [r for r in self.results if r.score > 0]
        guide = build_remediation_guide(
            sum(r.risk == "High" for r in flagged),
            sum(r.risk == "Medium" for r in flagged),
            sum(r.risk == "Low" for r in flagged),
        )
        dialog = QDialog(self)
        dialog.setWindowTitle("Remediation & Prevention Guide")
        _fit_to_screen(dialog, 680, 560)
        layout = QVBoxLayout(dialog)
        title = QLabel(guide["title"])
        title.setStyleSheet("font-size:17px;font-weight:800;color:#eaf5ff;")
        title.setWordWrap(True)
        layout.addWidget(title)
        body = QTextBrowser()
        body.setPlainText(guide_to_text(guide))
        body.setStyleSheet(
            "background:#0d1d36;color:#d7e6f7;border:1px solid #24466e;"
            "border-radius:10px;padding:10px;font-size:13px;")
        layout.addWidget(body)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.exec()

    def _open_report_finding(self, row: int, _column: int):
        item = self.report_table.item(row, 0)
        if item is None:
            return
        path = item.data(Qt.ItemDataRole.UserRole) or item.text()
        self.filter_box.setCurrentText("All risk levels")
        self.search_box.clear()
        self.populate_table()
        for index, entry in enumerate(getattr(self, "visible_rows", [])):
            if entry["source"] == path:
                self.findings_table.selectRow(index)
                self.findings_table.scrollToItem(self.findings_table.item(index, 0))
                break
        self._navigate(2)

    def _build_dashboard(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(8)

        title_row = QHBoxLayout()
        title_block = QVBoxLayout()
        title_block.setSpacing(0)
        title_block.addWidget(GradientLabel("Security Overview", 24))
        subtitle = QLabel("Local, read-only threat analysis — scan and full report on one page.")
        subtitle.setObjectName("Muted")
        subtitle.setStyleSheet("font-size:12px;")
        subtitle.setWordWrap(True)
        subtitle.setMinimumWidth(0)
        subtitle.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        title_block.addWidget(subtitle)
        title_row.addLayout(title_block)
        title_row.addStretch()
        self.dashboard_status = QLabel("●  LOCAL  |  READ-ONLY  |  Last scan: —")
        self.dashboard_status.setObjectName("StatusPill")
        self.dashboard_status.setMinimumWidth(0)
        self.dashboard_status.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        title_row.addWidget(self.dashboard_status, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addLayout(title_row)
        layout.addWidget(self._build_quick_scan())
        self.empty_state = QFrame()
        self.empty_state.setObjectName("Panel")
        empty_row = QHBoxLayout(self.empty_state)
        empty_row.setContentsMargins(16, 6, 16, 6)
        self.empty_shield = BrandMark(size=54)
        empty_row.addWidget(self.empty_shield)
        empty_text = QVBoxLayout()
        empty_title = GradientLabel("Select a folder to start", 13)
        empty_text.addWidget(empty_title)
        empty_sub = QLabel("Choose your website folder above and press Start Scan — "
                           "results, risk charts and the full report appear here. "
                           "Scanning is local and read-only.")
        empty_sub.setObjectName("Muted")
        empty_sub.setWordWrap(True)
        empty_text.addWidget(empty_sub)
        empty_row.addLayout(empty_text, 1)
        layout.addWidget(self.empty_state)
        self._empty_effect = QGraphicsOpacityEffect(self.empty_shield)
        self.empty_shield.setGraphicsEffect(self._empty_effect)
        self._empty_pulse = QPropertyAnimation(self._empty_effect, b"opacity", self)
        self._empty_pulse.setDuration(1400)
        self._empty_pulse.setKeyValueAt(0.0, 0.55)
        self._empty_pulse.setKeyValueAt(0.5, 1.0)
        self._empty_pulse.setKeyValueAt(1.0, 0.55)
        self._empty_pulse.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._empty_pulse.setLoopCount(-1)
        self._empty_pulse.start()

        cards = QHBoxLayout()
        cards.setSpacing(8)
        self.card_scanned = MetricCard("Files Scanned", "📁", "#12bfff")
        self.card_flagged = MetricCard("Files with Indicators", "▤", "#875cff")
        self.card_high = MetricCard("High Risk", "⚠", "#ff365e")
        self.card_medium = MetricCard("Medium Risk", "⚠", "#ffa51f")
        self.card_low = MetricCard("Low Risk", "✓", "#08d69b")
        accents = ("#12bfff", "#875cff", "#ff365e", "#ffa51f", "#08d69b")
        for card, accent in zip((self.card_scanned, self.card_flagged, self.card_high, self.card_medium, self.card_low), accents):
            card.setStyleSheet("QFrame#MetricCard { border:1px solid " + accent + "; border-top:3px solid " + accent + "; background:#091831; }")
            cards.addWidget(card, 1)
        layout.addLayout(cards)

        charts = QHBoxLayout()
        charts.setSpacing(10)
        activity_panel = QFrame()
        activity_panel.setObjectName("Panel")
        activity_layout = QVBoxLayout(activity_panel)
        activity_layout.setContentsMargins(12, 8, 12, 8)
        activity_header = QHBoxLayout()
        activity_title = GradientLabel("ϟ   Scan Activity", 12)
        activity_header.addWidget(activity_title)
        activity_header.addStretch()
        self.activity_range = QLabel("CURRENT SCAN  •  FILE RISK SCORES")
        self.activity_range.setObjectName("Eyebrow")
        activity_header.addWidget(self.activity_range)
        activity_layout.addLayout(activity_header)
        self.risk_trend = RiskTrendChart()
        activity_layout.addWidget(self.risk_trend)
        charts.addWidget(activity_panel, 7)

        risk_panel = QFrame()
        risk_panel.setObjectName("Panel")
        risk_layout = QVBoxLayout(risk_panel)
        risk_layout.setContentsMargins(12, 8, 12, 8)
        risk_heading = GradientLabel("◈   Risk Distribution", 12)
        risk_layout.addWidget(risk_heading)
        risk_body = QHBoxLayout()
        self.risk_donut = RiskDonutChart()
        risk_body.addWidget(self.risk_donut, 3)
        legend = QVBoxLayout()
        self.risk_legend = {}
        for name, color in (("High", "#ff365e"), ("Medium", "#ffa51f"), ("Low", "#08d69b")):
            line = QHBoxLayout()
            dot = QLabel("●")
            dot.setStyleSheet(f"color:{color};font-size:16px;")
            text = QLabel(name + " Risk")
            count = QLabel("0  •  0%")
            count.setObjectName("Muted")
            text.setMinimumWidth(0)
            text.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
            count.setMinimumWidth(0)
            line.addWidget(dot)
            line.addWidget(text, 1)
            line.addWidget(count)
            legend.addLayout(line)
            self.risk_legend[name] = count
        legend.addStretch()
        risk_body.addLayout(legend, 4)
        risk_layout.addLayout(risk_body)
        charts.addWidget(risk_panel, 5)
        layout.addLayout(charts)

        bottom = QHBoxLayout()
        bottom.setSpacing(10)
        bottom.addWidget(self._build_scan_report(), 9)

        side_column = QVBoxLayout()
        side_column.setSpacing(10)
        recent_panel = QFrame()
        recent_panel.setObjectName("Panel")
        recent_layout = QVBoxLayout(recent_panel)
        recent_layout.setContentsMargins(12, 9, 12, 9)
        recent_header = QHBoxLayout()
        recent_title = GradientLabel("⚡   Recent Activity", 12)
        recent_header.addWidget(recent_title)
        recent_header.addStretch()
        view_all = QPushButton("View All  →")
        view_all.setObjectName("LinkButton")
        view_all.clicked.connect(lambda: self._navigate(2))
        recent_header.addWidget(view_all)
        recent_layout.addLayout(recent_header)
        self.recent_activity_labels = []
        for _ in range(4):
            line = QLabel("•  No scan activity yet")
            line.setObjectName("Muted")
            line.setWordWrap(True)
            line.setMinimumWidth(0)
            line.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
            recent_layout.addWidget(line)
            self.recent_activity_labels.append(line)
        side_column.addWidget(recent_panel, 1)

        updates_panel = QFrame()
        updates_panel.setObjectName("Panel")
        updates_layout = QVBoxLayout(updates_panel)
        updates_layout.setContentsMargins(12, 9, 12, 9)
        updates_layout.setSpacing(5)
        updates_header = QHBoxLayout()
        updates_title = GradientLabel("🚀   Latest Updates", 12)
        updates_header.addWidget(updates_title)
        updates_header.addStretch()
        changelog_button = QPushButton("Changelog  →")
        changelog_button.setObjectName("LinkButton")
        changelog_button.clicked.connect(self.show_changelog)
        updates_header.addWidget(changelog_button)
        updates_layout.addLayout(updates_header)
        pill_row = QHBoxLayout()
        version_pill = QLabel(f"v{APP_VERSION}")
        version_pill.setObjectName("VersionPill")
        pill_row.addWidget(version_pill)
        updates_text = QLabel("Ctrl+K command palette, drag & drop, recent scans, dark/light themes, code preview, right-click actions, toasts, welcome tour, auto-update check")
        updates_text.setWordWrap(True)
        updates_text.setMinimumWidth(0)
        updates_text.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        pill_row.addWidget(updates_text, 1)
        updates_layout.addLayout(pill_row)
        for item in (
            "✓  Scan directly from Overview; full report result below",
            "✓  Same GUI source ships in the Windows installer EXE",
        ):
            label = QLabel(item)
            label.setObjectName("Muted")
            label.setWordWrap(True)
            label.setMinimumWidth(0)
            label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
            updates_layout.addWidget(label)
        side_column.addWidget(updates_panel, 1)
        bottom.addLayout(side_column, 4)
        layout.addLayout(bottom)
        layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(page)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        return scroll

    def _build_scanner(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(16)
        layout.addLayout(self._heading("File Scanner", "Choose a directory and run a local static-analysis scan."))
        panel = QFrame()
        panel.setObjectName("Panel")
        panel_layout = QVBoxLayout(panel)
        self.selected_path = QLabel("No folder selected")
        self.selected_path.setWordWrap(True)
        self.selected_path.setObjectName("Muted")
        panel_layout.addWidget(QLabel("1. Select the folder that contains the files you are authorized to inspect."))
        panel_layout.addWidget(self.selected_path)
        controls = QHBoxLayout()
        self.choose_button = QPushButton("Browse folder")
        self.choose_button.clicked.connect(self.choose_folder)
        self.scan_button = QPushButton("Start scan")
        self.scan_button.setObjectName("Primary")
        self.scan_button.clicked.connect(self.start_scan)
        self.rules_button = QPushButton("Load custom rules")
        self.rules_button.setToolTip("Optional: load a JSON file containing your own detection rules.")
        self.rules_button.clicked.connect(self.choose_rules)
        self.stop_button = QPushButton("Stop scan")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_scan)
        controls.addWidget(self.choose_button)
        controls.addWidget(self.scan_button)
        controls.addWidget(self.stop_button)
        controls.addWidget(self.rules_button)
        controls.addStretch()
        panel_layout.addLayout(controls)
        self.progress = ShineProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        panel_layout.addWidget(self.progress)
        self.scan_status = QLabel("Ready to scan")
        self.scan_status.setObjectName("Muted")
        panel_layout.addWidget(self.scan_status)
        panel_layout.addWidget(QLabel("ShellHunt reads supported script files only. It does not run, edit, or delete them."))
        panel_layout.addWidget(QLabel("💡 Tip: drag & drop a folder anywhere in this window, press Ctrl+K for the command palette, or use Recent (top bar) to rescan a previous folder."))
        layout.addWidget(panel)
        info_row = QHBoxLayout()
        info_row.setSpacing(14)
        what = QFrame(); what.setObjectName("Panel")
        what_box = QVBoxLayout(what)
        what_box.addWidget(QLabel("🔎  What gets scanned"))
        what_label = QLabel(
            "PHP, ASP/ASPX, JSP, Node.js, Python, PowerShell, Ruby and Go "
            "script files — static analysis only. Files are never executed, "
            "edited or deleted, and nothing is uploaded.")
        what_label.setObjectName("Muted"); what_label.setWordWrap(True)
        what_box.addWidget(what_label)
        for line in ("🟥  High (60–100): review first — likely shell/backdoor",
                     "🟧  Medium (30–59): investigate the file and context",
                     "🟩  Low (1–29): lower-priority indicator",
                     "🛡️  Quarantine with backup from Findings right-click"):
            lbl = QLabel(line); lbl.setObjectName("Muted"); lbl.setWordWrap(True)
            what_box.addWidget(lbl)
        what_box.addStretch()
        info_row.addWidget(what, 1)
        recent = QFrame(); recent.setObjectName("Panel")
        recent_box = QVBoxLayout(recent)
        recent_box.addWidget(QLabel("🕘  Recent folders"))
        folders = [f for f in self.settings.get("recent_folders", []) if f][:4]
        if folders:
            for folder in folders:
                btn = QPushButton(f"📁  {folder}")
                btn.setToolTip("Select this folder for scanning")
                btn.clicked.connect(
                    lambda _c=False, f=folder: self.set_scan_folder(Path(f)))
                recent_box.addWidget(btn)
        else:
            none_label = QLabel(
                "No recent folders yet — browse once and your folders "
                "will appear here for one-click rescans.")
            none_label.setObjectName("Muted"); none_label.setWordWrap(True)
            recent_box.addWidget(none_label)
        recent_box.addStretch()
        info_row.addWidget(recent, 1)
        layout.addLayout(info_row)
        layout.addStretch()
        return page

    def _build_findings(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(14)
        header = QHBoxLayout()
        header.addLayout(self._heading("Scan Findings", "Backend file + frontend URL findings together — severity and detection evidence."))
        header.addStretch()
        self.filter_box = QComboBox()
        self.filter_box.addItems(["All risk levels", "Critical", "High", "Medium", "Low", "Info", "No indicators"])
        self.filter_box.currentTextChanged.connect(self.populate_table)
        self.filter_box.setToolTip("Show results by risk level.")
        header.addWidget(self.filter_box)
        export = QPushButton("Export reports")
        export.clicked.connect(self.export_reports)
        header.addWidget(export)
        layout.addLayout(header)
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search by file, website, finding, or evidence…")
        self.search_box.setClearButtonEnabled(True)
        self.search_box.textChanged.connect(self.populate_table)
        layout.addWidget(self.search_box)
        self.results_hint = QLabel("Tip: double-click a row to inspect the detection evidence and line number.")
        self.results_hint.setObjectName("Muted")
        layout.addWidget(self.results_hint)
        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(["Source", "Origin", "Risk", "Score", "Findings", "Identifier"])
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.setMouseTracking(True)
        self.findings_table.setWordWrap(True)
        self.findings_table.setToolTip("Double-click any result to view its detection details.")
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        header = self.findings_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.findings_table.setColumnWidth(5, 150)
        self.findings_table.setMinimumHeight(180)
        self.findings_table.setHorizontalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
        layout.addWidget(self.findings_table)
        self.findings_empty = QLabel(
            "🔍  No findings yet — run a File Scanner scan or a Frontend / URL scan, "
            "and every finding will appear here with its evidence and guidance.")
        self.findings_empty.setObjectName("Muted")
        self.findings_empty.setWordWrap(True)
        self.findings_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.findings_empty)
        self.findings_table.cellDoubleClicked.connect(self.show_finding_details)
        self.findings_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.findings_table.customContextMenuRequested.connect(
            lambda pos: self._finding_context_menu(self.findings_table, pos))
        return page

    def _log_activity(self, icon: str, text: str):
        self.activity_events.insert(0, (icon, text, datetime.now()))
        del self.activity_events[4:]
        self._render_activity()

    def _render_activity(self):
        for index, label in enumerate(self.recent_activity_labels):
            if index < len(self.activity_events):
                icon, text, when = self.activity_events[index]
                label.setText(f"{icon}  {text}    •    Today, {when:%I:%M %p}")
                label.setStyleSheet("color:#dce7f5;")
            else:
                label.setText("•  No scan activity yet" if not self.activity_events else "")
                label.setStyleSheet("color:#b8cbe4;")

    def show_changelog(self):
        QMessageBox.information(
            self, f"ShellHunt-Pro v{APP_VERSION}",
            "• v5.5: Ctrl+K palette, drag & drop, recents, themes, code\n"
            "  preview, right-click actions, toasts, tour, auto-update\n"
            "• v5.4.1: back/forward navigation + keyboard shortcuts\n"
            "• v5.1: decoded-layer SHA-256 evidence, header taint seeds,\n"
            "  legacy PHP sinks, visible allowlist manager, WordPress\n"
            "  core checksum comparison vs wordpress.org\n"
            "• v5.0: YARA-style rules + integrity baseline monitoring\n"
            "• v4.4: AST + taint analysis (source->sink paths)\n"
            "• v4.3: GUI refresh — count-up counters, High-risk glow pulse,\n"
            "  hover chart tooltips, risk pills, severity dots, empty state\n"
            "• v4.2: Remediation & Prevention Guide playbook\n"
            "• v4.1: deobfuscation engine (Base64/hex/ROT13/char-codes) + entropy analysis\n"
            "• v4: ASP/JSP/Node/Python/PowerShell rules + correlation scoring\n"
            "• Per-finding why/fix explanations and file verdicts\n"
            "• Double-extension, .htaccess and web.config tampering checks\n"
            "• CI --fail-on exit codes, SARIF 2.1.0 export, allowlist\n"
            "• Context signals no longer flag otherwise clean files\n"
            "• HTML reports include finding line numbers\n"
            "• Windows installer EXE bundles this identical GUI source\n\n"
            "Full history: CHANGELOG.md in the repository.")

    def choose_folder(self, stay_on_overview: bool = False):
        folder = QFileDialog.getExistingDirectory(self, "Select folder to scan")
        if folder:
            self.set_scan_folder(Path(folder))
            if not stay_on_overview:
                self._navigate(1)

    def choose_rules(self):
        file_name, _ = QFileDialog.getOpenFileName(
            self, "Select custom rules", "",
            "Rules (*.json *.yar *.yara);;JSON rules (*.json);;YARA rules (*.yar *.yara)")
        if file_name:
            try:
                path = Path(file_name)
                if path.suffix.lower() in (".yar", ".yara"):
                    rules = load_yara_rules(path)
                    self.yara_path = path
                    label = f"YARA: {path.name} ({len(rules)} rules)"
                else:
                    load_rules(path)
                    self.rules_path = path
                    label = f"Rules: {path.name}"
                self.quick_rules_label.setText(label)
                self._set_scan_status(f"Custom rules loaded: {path.name}")
                self._log_activity("⬡", "Custom rules loaded")
            except Exception as exc:
                QMessageBox.critical(self, "Invalid rules", str(exc))

    def save_baseline(self):
        if not self.results or self.scan_root is None:
            QMessageBox.information(self, "No scan results",
                                    "Run a scan before saving an integrity baseline.")
            return
        file_name, _ = QFileDialog.getSaveFileName(
            self, "Save integrity baseline", "shellhunt-baseline.json",
            "Baseline JSON (*.json)")
        if not file_name:
            return
        try:
            Path(file_name).write_text(
                json.dumps(create_baseline(self.results, self.scan_root), indent=2),
                encoding="utf-8")
            self._log_activity("💾", "Integrity baseline saved")
            QMessageBox.information(
                self, "Baseline saved",
                f"SHA-256 baseline for {len(self.results):,} files saved.\n"
                "Compare a future scan against it to spot new, modified "
                "or deleted files.")
        except OSError as exc:
            QMessageBox.critical(self, "Baseline failed", str(exc))

    def compare_with_baseline(self):
        if not self.results:
            QMessageBox.information(self, "No scan results",
                                    "Run a scan before comparing with a baseline.")
            return
        file_name, _ = QFileDialog.getOpenFileName(
            self, "Select integrity baseline", "", "Baseline JSON (*.json)")
        if not file_name:
            return
        try:
            baseline = json.loads(Path(file_name).read_text(encoding="utf-8"))
            if baseline.get("tool") != "ShellHunt" or not isinstance(
                    baseline.get("files"), dict):
                raise ValueError("Invalid ShellHunt baseline file")
            changes = compare_baseline(self.results, baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            QMessageBox.critical(self, "Integrity check failed", str(exc))
            return
        self.integrity_changes = changes
        self._log_activity(
            "🔍", f"Integrity: +{len(changes['added'])} new, "
                  f"~{len(changes['modified'])} modified, "
                  f"-{len(changes['removed'])} deleted")
        lines = ["File integrity comparison against baseline:", ""]
        for title, key, icon in (("New files", "added", "🆕"),
                                 ("Modified files", "modified", "✏️"),
                                 ("Deleted files", "removed", "🗑️")):
            lines.append(f"{icon} {title}: {len(changes[key]):,}")
            lines.extend(f"   • {path}" for path in changes[key][:50])
            if len(changes[key]) > 50:
                lines.append(f"   … and {len(changes[key]) - 50:,} more (see exported report)")
            lines.append("")
        if not any(changes.values()):
            lines.append("✓ No changes — every file matches the baseline.")
        else:
            lines.append("⚠ Investigate changes you did not deploy yourself; "
                         "new/modified scripts can indicate compromise.")
        self._show_scrollable_text("Integrity Monitoring", "\n".join(lines))

    def _reapply_allowlist(self):
        for result in self.results:
            result.allowlisted = False
            result.allowlist_entry = ""
        matched = apply_allowlist(self.results, self.allowlist)
        self.refresh_summary()
        self.populate_table()
        return matched

    def manage_allowlist(self):
        """Visible allowlist manager: view/add/remove/load/save entries."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Allowlist Manager")
        _fit_to_screen(dialog, 560, 460)
        layout = QVBoxLayout(dialog)
        intro = QLabel(
            "Known-good files excluded from indicator counts. Entries are "
            "scan-root-relative paths or sha256:<hex>. Evidence is kept "
            "in reports and marked ALLOWLISTED.")
        intro.setWordWrap(True)
        layout.addWidget(intro)
        listing = QListWidget()
        listing.addItems(self.allowlist.entries or ["(no entries yet)"])
        layout.addWidget(listing)

        def refresh():
            listing.clear()
            listing.addItems(self.allowlist.entries or ["(no entries yet)"])

        def add_entry():
            text, ok = QInputDialog.getText(
                dialog, "Add allowlist entry",
                "Relative path (e.g. wp-content/uploads/known.php) "
                "or sha256:<64 hex>:")
            if ok and text.strip():
                try:
                    self.allowlist = self.allowlist.with_entry(text)
                except ValueError as exc:
                    QMessageBox.warning(dialog, "Invalid entry", str(exc))
                    return
                refresh()
                self._reapply_allowlist()

        def add_selected_result():
            row = self.findings_table.currentRow()
            if row < 0 or row >= len(self.visible_results):
                QMessageBox.information(
                    dialog, "No file selected",
                    "Select a file in Findings first, then add it here.")
                return
            self.allowlist = self.allowlist.with_entry(
                self.visible_results[row].path)
            refresh()
            self._reapply_allowlist()

        def remove_entry():
            item = listing.currentItem()
            if item and not item.text().startswith("("):
                self.allowlist = self.allowlist.without_entry(item.text())
                refresh()
                self._reapply_allowlist()

        def load_file():
            name, _ = QFileDialog.getOpenFileName(
                dialog, "Load allowlist", "", "Allowlist (*.txt);;All (*)")
            if name:
                try:
                    self.allowlist = load_allowlist(Path(name))
                    self.allowlist_path = Path(name)
                except ValueError as exc:
                    QMessageBox.critical(dialog, "Allowlist failed", str(exc))
                    return
                refresh()
                self._reapply_allowlist()

        def save_file():
            name, _ = QFileDialog.getSaveFileName(
                dialog, "Save allowlist",
                str(self.allowlist_path or "shellhunt-allowlist.txt"),
                "Allowlist (*.txt)")
            if name:
                try:
                    save_allowlist(self.allowlist, Path(name))
                    self.allowlist_path = Path(name)
                except OSError as exc:
                    QMessageBox.critical(dialog, "Save failed", str(exc))

        row = QHBoxLayout()
        for label, handler in (("Add entry…", add_entry),
                               ("Add selected finding", add_selected_result),
                               ("Remove selected", remove_entry),
                               ("Load…", load_file), ("Save…", save_file)):
            button = QPushButton(label)
            button.clicked.connect(handler)
            row.addWidget(button)
        layout.addLayout(row)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.exec()
        self._log_activity(
            "✅", f"Allowlist: {len(self.allowlist.entries)} entries")

    def run_wordpress_check(self):
        if self.scan_root is None:
            QMessageBox.information(
                self, "No folder selected",
                "Select/scan a folder first, then run the WordPress check.")
            return
        self._set_scan_status("Checking WordPress core checksums…")
        check = check_wordpress(self.scan_root)
        self.wordpress_check = check
        if check["status"] == "not_wordpress":
            QMessageBox.information(
                self, "WordPress check",
                "This folder does not look like a WordPress install "
                "(wp-includes/version.php not found).")
        elif check["status"] == "unavailable":
            QMessageBox.warning(
                self, "WordPress check unavailable",
                f"Could not reach wordpress.org (offline-safe, scan "
                f"unaffected).\n\n{check.get('reason', '')}")
        else:
            flagged = apply_wordpress_check(self.results, check)
            self._reapply_allowlist()
            lines = [f"WordPress {check['version']} — "
                     f"{check['checked']:,} core files checked", "",
                     f"✏️ Modified core files: {len(check['modified'])}"]
            lines += [f"   • {p}" for p in check["modified"][:50]]
            lines += ["", f"🆕 Extra core scripts: "
                          f"{len(check['extra_scripts'])}"]
            lines += [f"   • {p}" for p in check["extra_scripts"][:50]]
            lines += ["", f"❓ Missing core files: {len(check['missing'])}"]
            if flagged:
                lines += ["", "⚠ Tampered/extra files are now flagged "
                              "in Findings (wordpress_tampering)."]
            self._log_activity(
                "🌐", f"WordPress v{check['version']}: "
                      f"{len(check['modified'])} modified, "
                      f"{len(check['extra_scripts'])} extra")
            QMessageBox.information(
                self, "WordPress Core Checksum Check", "\n".join(lines))
        self._set_scan_status("Ready to scan")


    def _set_scan_status(self, text: str):
        self.scan_status.setText(text)
        self.quick_status.setText(text)

    def _sync_scan_controls(self, scanning: bool):
        for button in (self.scan_button, self.quick_scan_button,
                       self.choose_button, self.quick_choose_button,
                       self.rules_button, self.quick_rules_button):
            button.setEnabled(not scanning)
        self.stop_button.setEnabled(scanning)
        self.quick_stop_button.setEnabled(scanning)

    def _set_progress(self, value: int, maximum: int):
        for bar in (self.progress, self.quick_progress):
            bar.setRange(0, maximum)
            bar.setValue(value)

    def start_scan(self, origin: str = "scanner"):
        if self.scan_root is None:
            self.choose_folder(stay_on_overview=origin == "overview")
        if self.scan_root is None:
            return
        if self.thread is not None and self.thread.isRunning():
            return
        self.scan_origin = origin
        self.scan_started_at = datetime.now()
        self._scan_started_mono = time.monotonic()
        self.scan_duration_s = None
        self._sync_scan_controls(scanning=True)
        self._set_progress(0, 100)
        self.cancel_event = Event()
        self._set_scan_status("Preparing scan…")
        self.ready_label.setText("●  Scanning…")
        self._log_activity("ϟ", "Scan started")
        self.statusBar().showMessage(f"Scanning {self.scan_root}")
        self.thread = QThread()
        self.worker = ScanWorker(self.scan_root, self.rules_path, self.cancel_event, self.yara_path)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.scan_finished)
        self.worker.failed.connect(self.scan_failed)
        self.worker.progress.connect(self.update_scan_progress)
        self.worker.stopped.connect(lambda: self._set_scan_status("Stopped by user • Partial results are shown below"))
        self.worker.finished.connect(self.thread.quit)
        self.worker.failed.connect(self.thread.quit)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.failed.connect(self.worker.deleteLater)
        self.thread.finished.connect(self._thread_cleanup)
        self.thread.finished.connect(self.thread.deleteLater)
        self.thread.start()

    def stop_scan(self):
        if self.cancel_event is not None:
            self.cancel_event.set()
            self.stop_button.setEnabled(False)
            self.quick_stop_button.setEnabled(False)
            self._set_scan_status("Stopping safely… finishing the current file")
            self.statusBar().showMessage("Stop requested; waiting for the current file operation to finish.")

    def update_scan_progress(self, done: int, total: int, current: str):
        if total > 0:
            self._set_progress(min(done, total), total)
            elapsed = (time.monotonic() - self._scan_started_mono
                       if self._scan_started_mono else 0.0)
            stats = prefs.progress_stats(done, total, elapsed)
            self._set_scan_status(
                f"Scanning {done:,} / {total:,} files "
                f"({stats['percent']:.0f}%) • {stats['speed']:,.0f} files/s • "
                f"{prefs.format_eta(stats['eta_s'])} • {current}")
        else:
            self._set_progress(1, 1)
            self._set_scan_status("No supported files found" if current == "Complete" else current)

    def _reset_scan_controls(self):
        self._sync_scan_controls(scanning=False)
        self._set_progress(100, 100)

    def scan_finished(self, results):
        self.results = results
        self.last_scan_at = datetime.now()
        if self._scan_started_mono is not None:
            self.scan_duration_s = max(0.0, time.monotonic() - self._scan_started_mono)
        self._reset_scan_controls()
        was_stopped = self.cancel_event is not None and self.cancel_event.is_set()
        self._set_scan_status(f"Stopped • {len(results)} partial results" if was_stopped else f"Completed • {len(results)} supported files inspected")
        self.ready_label.setText("●  Ready for Scan")
        flagged_count = sum(1 for r in results if r.score > 0)
        high_count = sum(1 for r in results if r.risk == "High" and r.score > 0)
        if self.scan_root is not None and not was_stopped:
            prefs.add_recent_scan(self.settings, str(self.scan_root),
                                  len(results), flagged_count, high_count)
            self._save_settings()
        if high_count:
            self.show_toast("⚠ High-risk findings",
                            f"{high_count:,} High-risk file(s) need immediate "
                            "review — open Findings or the Remediation Guide.",
                            "#ff365e")
        elif not was_stopped:
            self.show_toast("✓ Scan complete",
                            f"{len(results):,} files scanned, "
                            f"{flagged_count:,} with indicators.", "#19e39a")
        self._log_activity("✓", f"Scan {'stopped' if was_stopped else 'completed'} — {len(results):,} files, {flagged_count:,} with indicators")
        self.statusBar().showMessage("Partial results ready for review." if was_stopped else "Scan completed. Review findings before taking action.")
        apply_allowlist(self.results, self.allowlist)
        self.refresh_summary()
        self.populate_table()
        # Overview scans stay on Overview so the full Scan Report is visible;
        # File Scanner scans keep the previous jump to Findings.
        self._navigate(0 if self.scan_origin == "overview" else 2)

    def scan_failed(self, message: str):
        self.ready_label.setText("●  Ready for Scan")
        self._log_activity("⚠", "Scan failed")
        self._reset_scan_controls()
        self._set_scan_status("Scan failed")
        self.statusBar().showMessage("Scan failed")
        QMessageBox.critical(self, "Scan failed", message)

    def _thread_cleanup(self):
        self.thread = None
        self.worker = None
        self.cancel_event = None

    def _animate_chart_bar(self, bar, value):
        animation = QPropertyAnimation(bar, b"value", self)
        animation.setDuration(520)
        animation.setStartValue(bar.value())
        animation.setEndValue(value)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        animation.start()
        self.chart_animations.append(animation)

    def _refresh_scan_report(self, flagged, risk_counts):
        """Populate the Overview Scan Report from real results only."""
        total = len(self.results)
        if self.last_scan_at is None:
            self.report_verdict.setText("Run a scan to generate the full report")
            self.report_verdict.setStyleSheet(
                "color:#a9c3e2; background:#0d1d36; border:1px solid #24466e;")
            for value in self.report_stats.values():
                value.setText("—")
            self.report_meta.setText(
                "No scan yet — verdict, full statistics, top findings and export "
                "will appear here after your first scan.")
            self.report_table.setRowCount(0)
            return
        clean = total - len(flagged)
        indicators = sum(len(r.findings) for r in self.results)
        highest = max((r.score for r in self.results), default=0)
        average = (sum(r.score for r in flagged) / len(flagged)) if flagged else 0.0
        if risk_counts["High"]:
            verdict = (f"⚠  High-risk findings require immediate review — "
                       f"{risk_counts['High']:,} High, {len(flagged):,} flagged of {total:,} files")
            style = "color:#ffb3c2; background:#33101c; border:1px solid #8a2440;"
        elif flagged:
            verdict = (f"◈  Review recommended — {len(flagged):,} of {total:,} files flagged "
                       f"({risk_counts['Medium']:,} Medium, {risk_counts['Low']:,} Low)")
            style = "color:#ffd9a0; background:#2e2110; border:1px solid #8a6424;"
        else:
            verdict = f"✓  No indicators found in {total:,} scanned files — review still advised"
            style = "color:#8ff0cd; background:#07231f; border:1px solid #0d7a5c;"
        self.report_verdict.setText(verdict)
        self.report_verdict.setWordWrap(True)
        self.report_verdict.setMinimumWidth(0)
        self.report_verdict.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.report_verdict.setStyleSheet(style)
        duration = f"{self.scan_duration_s:.1f}s" if self.scan_duration_s is not None else "—"
        values = {
            "scanned": format_count(total),
            "clean": f"{clean:,} ({100 * clean / total:.0f}%)" if total else "0",
            "flagged": f"{len(flagged):,} ({100 * len(flagged) / total:.0f}%)" if total else "0",
            "indicators": format_count(indicators),
            "highest": f"{highest}/100",
            "average": f"{average:.1f}/100" if flagged else "—",
            "duration": duration,
            "rules": self.rules_path.name if self.rules_path else "Default",
        }
        for key, text in values.items():
            self.report_stats[key].setText(text)
        started = f"{self.scan_started_at:%I:%M:%S %p}" if self.scan_started_at else "—"
        self.report_meta.setText(
            f"Folder: {self.scan_root.name if self.scan_root else '—'}   •   Started {started}   •   "
            f"Finished {self.last_scan_at:%I:%M:%S %p}   •   "
            f"High {risk_counts['High']:,} / Medium {risk_counts['Medium']:,} / Low {risk_counts['Low']:,}")
        top = sorted(flagged, key=lambda r: r.score, reverse=True)[:5]
        self.report_table.setRowCount(len(top))
        risk_colors = {"High": "#ff5c7a", "Medium": "#ffa51f", "Low": "#08d69b"}
        for row, result in enumerate(top):
            categories = []
            for finding in result.findings:
                if finding.category not in categories:
                    categories.append(finding.category)
            cells = [result.path, result.risk, str(result.score),
                     ", ".join(categories[:3]) or "—"]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(result.path)
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, result.path)
                self.report_table.setItem(row, col, item)
            pill = self._risk_pill(result.risk)
            pill.setToolTip(result.path)
            self.report_table.setCellWidget(row, 1, pill)
            self.report_table.setRowHeight(row, 24)

    def refresh_summary(self):
        flagged = [r for r in self.results if r.score > 0]
        total = len(self.results)
        risk_counts = {name: sum(r.risk == name for r in flagged) for name in ("High", "Medium", "Low")}
        scores = [r.score for r in self.results]
        frontend = getattr(self, "_last_frontend_report", None)
        if not total and frontend:
            # Frontend-only scan: Overview shows its real numbers.
            fs = frontend["summary"]
            risk_counts = {"High": fs["critical"] + fs["high"],
                           "Medium": fs["medium"], "Low": fs["low"]}
            weights = {"Critical": 100, "High": 80, "Medium": 50,
                       "Low": 25, "Info": 10}
            fscores = [weights.get(f["severity"], 10)
                       for f in frontend["findings"]]
            self.card_scanned.set_caption("Frontend Findings")
            self.card_flagged.set_caption("URLs Scanned")
            self.card_scanned.set_value(
                sum(fs.values()), frontend["final_url"], fscores)
            self.card_flagged.set_value(
                1, f"HTTP {frontend['status']}", fscores)
            for card, name in ((self.card_high, "High"),
                               (self.card_medium, "Medium"),
                               (self.card_low, "Low")):
                card.set_value(risk_counts[name],
                               share_text(risk_counts[name],
                                          sum(fs.values()), "of findings"),
                               [weights.get(f["severity"], 10)
                                for f in frontend["findings"]
                                if f["severity"] == name or
                                (name == "High" and
                                 f["severity"] == "Critical")])
            self.risk_trend.set_values(
                fscores[:20],
                [f["title"] for f in frontend["findings"][:20]],
                axis="Finding")
            self.risk_donut.set_counts(risk_counts)
            risk_total = max(1, sum(risk_counts.values()))
            for name, count_label in self.risk_legend.items():
                count = risk_counts[name]
                count_label.setText(
                    f"{count:,}  •  {100 * count / risk_total:.1f}%")
            total_rows = unified_rows([], frontend)
            self.findings_badge.setText(format_count(len(total_rows)))
            self.findings_badge.setVisible(bool(total_rows))
            for name, dot in self.severity_dots.items():
                dot.setText(severity_dot_text(name, risk_counts[name]))
                dot.setVisible(True)
            self.card_high.set_alert(risk_counts["High"] > 0)
            if hasattr(self, "empty_state"):
                self.empty_state.hide()
            # Scan Report panel shows the frontend result, not a placeholder.
            domain = frontend.get("domain") or {}
            tls = frontend.get("tls") or {}
            self.report_verdict.setText(
                f"🌐 Frontend scan — {frontend['final_url']} · "
                f"HTTP {frontend['status']} · {sum(fs.values())} finding(s)")
            self.report_verdict.setStyleSheet(
                "color:#a9e6ff; background:#0a2438; border:1px solid #1d5a7a;")
            values = {
                "scanned": "1 URL", "clean": "—",
                "flagged": str(sum(fs.values())),
                "indicators": str(sum(fs.values())),
                "highest": ("Critical" if fs["critical"] else
                            "High" if fs["high"] else
                            "Medium" if fs["medium"] else "Low/Info"),
                "average": "—", "duration": "—", "rules": "Frontend",
            }
            for key, text in values.items():
                self.report_stats[key].setText(text)
            self.report_meta.setText(
                f"Domain expiry: {domain.get('expires', 'not available')} "
                f"({domain.get('days_left', '?')} days)   •   "
                f"SSL expiry: {tls.get('expires', 'not available')} "
                f"({tls.get('days_left', '?')} days)   •   "
                f"Critical {fs['critical']} / High {fs['high']} / "
                f"Medium {fs['medium']} / Low {fs['low']} / Info {fs['info']}")
            top = frontend["findings"][:4]
            self.report_table.setRowCount(len(top))
            for row, f in enumerate(top):
                sev = str(f.get("severity", "Info")).title()
                vals = [frontend["final_url"], sev,
                        str({"Critical":100,"High":80,"Medium":50,
                             "Low":25,"Info":10}.get(sev, 10)),
                        f.get("title", "")]
                for col, value in enumerate(vals):
                    item = QTableWidgetItem(value)
                    item.setToolTip(frontend["final_url"])
                    if col == 0:
                        item.setData(Qt.ItemDataRole.UserRole,
                                     frontend["final_url"])
                    self.report_table.setItem(row, col, item)
                self.report_table.setCellWidget(row, 1, self._risk_pill(sev))
                self.report_table.setRowHeight(row, 24)
            return
        self.card_scanned.set_caption("Files Scanned")
        self.card_flagged.set_caption("Files with Indicators")
        self.card_scanned.set_value(total, "Supported files inspected" if total else "No scan yet", scores)
        self.card_flagged.set_value(len(flagged), share_text(len(flagged), total), [r.score for r in flagged])
        for card, name in ((self.card_high, "High"), (self.card_medium, "Medium"), (self.card_low, "Low")):
            card.set_value(risk_counts[name], share_text(risk_counts[name], len(flagged), "of flagged files"),
                           [r.score for r in flagged if r.risk == name])
        self.risk_trend.set_values([r.score for r in flagged[:20]], [r.path for r in flagged[:20]], axis="File")
        self.risk_donut.set_counts(risk_counts)
        risk_total = max(1, sum(risk_counts.values()))
        for name, count_label in self.risk_legend.items():
            count = risk_counts[name]
            count_label.setText(f"{count:,}  •  {100 * count / risk_total:.1f}%")
        # Findings badge/dots: backend flagged + frontend findings,
        # matching the unified Findings table (v5.7.8).
        all_rows = unified_rows(self.results, frontend)
        dots = badge_counts(all_rows)
        badge_total = len(flagged) + len(
            (frontend or {}).get("findings", []))
        if badge_total:
            self.findings_badge.setText(format_count(badge_total))
            self.findings_badge.show()
        else:
            self.findings_badge.hide()
        for name, dot in self.severity_dots.items():
            dot.setText(severity_dot_text(name, dots[name]))
            dot.setVisible(self.last_scan_at is not None)
        self.card_high.set_alert(risk_counts["High"] > 0)
        if hasattr(self, "empty_state"):
            self.empty_state.setVisible(self.last_scan_at is None)
        # Honest status wording from real results — never an absolute safety claim.
        if self.last_scan_at is None:
            self.dashboard_status.setText("●  LOCAL  |  READ-ONLY  |  Last scan: —")
            self.system_title.setText("◈  No scan yet")
            self.system_detail.setText("Last scan: —\nRun a scan to see real results.")
        else:
            stamp = f"Today, {self.last_scan_at:%I:%M %p}"
            self.dashboard_status.setText(f"●  LOCAL  |  READ-ONLY  |  Last scan: {stamp}")
            if risk_counts["High"]:
                self.system_title.setText("⚠  Review High findings")
            elif flagged:
                self.system_title.setText("◈  Last scan complete")
            else:
                self.system_title.setText("✓  No indicators found")
            self.system_detail.setText(
                f"Last scan: {stamp}\n{total:,} files • {len(flagged):,} with indicators")
        self._refresh_scan_report(flagged, risk_counts)
        if self.last_scan_at is not None and hasattr(self, "ai_bubble"):
            self._ai_bubble_notify(
                "Scan done. Tap karo — sab se pehle ye karo."
                if self.language == "ur" else
                "Scan done. Tap me — I will tell you what to do first.")

    def populate_table(self):
        if not hasattr(self, "findings_table"):
            return
        selected = self.filter_box.currentText() if hasattr(self, "filter_box") else "All risk levels"
        query = self.search_box.text() if hasattr(self, "search_box") else ""
        rows = unified_rows(self.results,
                            getattr(self, "_last_frontend_report", None))
        visible = filter_rows(rows, selected, query)
        self.visible_rows = visible
        self.visible_results = [r["result"] for r in visible
                                if r["result"] is not None]
        self.results_hint.setText(
            f"Showing {len(visible)} of {len(rows)} findings "
            f"(backend files + frontend URL) • Double-click a row for "
            f"evidence, damage, attacks, defense and benefit.")
        if hasattr(self, "findings_empty"):
            self.findings_empty.setVisible(not visible)
            if rows and not visible:
                self.findings_empty.setText(
                    "🔍  No findings match this filter/search — clear the "
                    "search or choose All risk levels.")
            elif not rows:
                self.findings_empty.setText(
                    "🔍  No findings yet — run a File Scanner scan or a "
                    "Frontend / URL scan, and every finding will appear "
                    "here with its evidence and guidance.")
        self.findings_table.setRowCount(len(visible))
        for row, entry in enumerate(visible):
            values = [entry["source"], entry["origin"], entry["risk"],
                      str(entry["score"]), entry["findings"],
                      entry["identifier"]]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(entry["source"])
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, row)
                self.findings_table.setItem(row, col, item)
            pill = self._risk_pill(entry["risk"])
            pill.setToolTip(entry["source"])
            self.findings_table.setCellWidget(row, 2, pill)
            self.findings_table.setRowHeight(row, 38)
        self.findings_table.resizeRowsToContents()
        for row in range(len(visible)):
            if self.findings_table.rowHeight(row) < 38:
                self.findings_table.setRowHeight(row, 38)

    def _result_for_table_row(self, table, row):
        item = table.item(row, 0)
        if item is None:
            return None
        path = item.data(Qt.ItemDataRole.UserRole) or item.text()
        return next((r for r in self.results if r.path == path), None)

    def _finding_context_menu(self, table, pos):
        row = table.rowAt(pos.y())
        if row < 0:
            return None
        table.selectRow(row)
        entry = None
        if table is getattr(self, "findings_table", None):
            rows = getattr(self, "visible_rows", [])
            entry = rows[row] if row < len(rows) else None
        if entry is not None and entry["origin"] == "URL":
            menu = QMenu()
            details = menu.addAction("🔍  View details")
            copy_url = menu.addAction("📋  Copy URL")
            open_url = menu.addAction("🌐  Open website")
            chosen = menu.exec(table.viewport().mapToGlobal(pos))
            if chosen is details:
                self.show_finding_details(row, 0)
            elif chosen is copy_url:
                QGuiApplication.clipboard().setText(entry["source"])
                self.show_toast("URL copied", entry["source"])
            elif chosen is open_url:
                QDesktopServices.openUrl(QUrl(entry["source"]))
            return menu
        result = (entry["result"] if entry is not None
                  else self._result_for_table_row(table, row))
        if result is None:
            return None
        menu, actions = self._build_finding_menu()
        chosen = menu.exec(table.viewport().mapToGlobal(pos))
        if chosen is actions["details"]:
            self.show_finding_details_for(result)
        elif chosen is actions["quarantine"]:
            self._quarantine_one(result)
        elif chosen is actions["allowlist"]:
            self.allowlist = self.allowlist.with_entry(result.path)
            self._reapply_allowlist()
            self.show_toast("Allowlisted", result.path, "#19e39a")
        elif chosen is actions["copy"]:
            QGuiApplication.clipboard().setText(
                str((self.scan_root / result.path) if self.scan_root
                    else result.path))
            self.show_toast("Path copied", result.path)
        elif chosen is actions["open"] and self.scan_root is not None:
            QDesktopServices.openUrl(
                QUrl.fromLocalFile(str((self.scan_root / result.path).parent)))
        return menu

    @staticmethod
    def _build_finding_menu():
        menu = QMenu()
        actions = {
            "details": menu.addAction("🔍  View details + code preview"),
            "quarantine": menu.addAction("🧰  Quarantine this file (backup first)"),
            "allowlist": menu.addAction("✅  Add to allowlist"),
            "copy": menu.addAction("📋  Copy path"),
            "open": menu.addAction("📁  Open containing folder"),
        }
        return menu, actions

    def _quarantine_one(self, result):
        if self.scan_root is None:
            return
        answer = QMessageBox.question(
            self, "Quarantine file",
            f"Quarantine {result.path}?\n\nA verified backup copy is kept "
            "in ~/.shellhunt/quarantine with a restore manifest.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            from shellhunt.quarantine import quarantine_file
            quarantine_file(self.scan_root, result.path,
                            Path.home() / ".shellhunt" / "quarantine")
            self.show_toast("Quarantined", result.path, "#ffa51f")
            self._log_activity("🧰", f"Quarantined {result.path}")
        except Exception as exc:
            QMessageBox.warning(self, "Quarantine failed", str(exc))

    def show_finding_details(self, row: int, _column: int):
        rows = getattr(self, "visible_rows", [])
        entry = rows[row] if 0 <= row < len(rows) else None
        if entry is not None and entry["origin"] == "URL":
            report = getattr(self, "_last_frontend_report", None)
            if not report:
                return
            finding = report["findings"][entry["frontend_index"]]
            dialog = QDialog(self)
            dialog.setWindowTitle(f"Frontend finding — {entry['identifier']}")
            _fit_to_screen(dialog, 760, 620)
            layout = QVBoxLayout(dialog)
            body = QTextBrowser()
            from shellhunt.report_html import format_frontend_finding_html
            body.setHtml(format_frontend_finding_html(report, finding))
            layout.addWidget(body)
            buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
            buttons.rejected.connect(dialog.reject)
            buttons.accepted.connect(dialog.accept)
            layout.addWidget(buttons)
            dialog.exec()
            return
        path_item = self.findings_table.item(row, 0)
        if not path_item:
            return
        result = (entry["result"] if entry is not None else
                  next((r for r in self.results
                        if r.path == path_item.text()), None))
        if result is None:
            return
        details = [f"File: {result.path}", f"Risk: {result.risk}", f"Score: {result.score}/100", f"Verdict: {getattr(result, 'verdict', '')}", f"SHA-256: {result.sha256 or 'Unavailable'}", ""]
        for finding in result.findings:
            details.append(f"[{finding.category}] {finding.description}")
            if finding.line:
                details.append(f"Line: {finding.line}")
            if finding.evidence:
                details.append(f"Evidence: {finding.evidence}")
            for layer in getattr(finding, "decoded_layers", []) or []:
                details.append(
                    f"Decoded layer ({' -> '.join(layer['chain'])}) "
                    f"SHA-256: {layer['sha256']}")
                details.append(f"Decoded preview (capped): {layer['preview']}")
            if getattr(finding, "why", ""):
                details.append(f"Why it matters: {finding.why}")
            if getattr(finding, "fix", ""):
                details.append(f"How to fix: {finding.fix}")
            details.append("")
        if result.error:
            details.append(f"Note: {result.error}")
        if result.risk in ("High", "Medium"):
            details.append("")
            details.append(
                "🛡️ Next steps: open Overview → Remediation Guide for the "
                "full cleanup & prevention playbook (isolate, back up "
                "evidence, replace files, rotate all passwords, update, "
                "rescan until clean).")
        self._show_finding_dialog(result, details)

    def show_finding_details_for(self, result):
        row = next((i for i, e in enumerate(
                        getattr(self, "visible_rows", []))
                    if e["result"] is result), -1)
        if row >= 0:
            self.show_finding_details(row, 0)
        else:
            self._show_finding_dialog(
                result, [f"File: {result.path}", f"Risk: {result.risk}",
                         f"Score: {result.score}/100"])

    def _show_finding_dialog(self, result, details):
        dialog = QDialog(self)
        dialog.setWindowTitle(f"Finding — {result.path}")
        _fit_to_screen(dialog, 760, 620)
        layout = QVBoxLayout(dialog)
        body = QTextBrowser()
        from shellhunt.report_html import format_backend_finding_html
        body.setHtml(format_backend_finding_html(result))
        layout.addWidget(body, 3)
        first_line = next((f.line for f in result.findings if f.line), None)
        if self.scan_root is not None:
            preview = prefs.code_preview(self.scan_root / result.path,
                                         first_line)
            if preview["lines"]:
                layout.addWidget(QLabel(
                    f"Code preview (read-only) — highlighted line "
                    f"{first_line or 1}:"))
                editor = QPlainTextEdit()
                editor.setReadOnly(True)
                editor.setFont(QFont("Consolas", 10))
                editor.setPlainText("\n".join(
                    f"{number:>5}  {text}"
                    for number, text in preview["lines"]))
                selection = QTextEdit.ExtraSelection()
                selection.format.setBackground(QColor("#5a1626"))
                selection.format.setForeground(QColor("#ffd7df"))
                cursor = QTextCursor(editor.document())
                cursor.movePosition(QTextCursor.MoveOperation.Down,
                                    QTextCursor.MoveMode.MoveAnchor,
                                    preview["highlight"])
                cursor.select(QTextCursor.SelectionType.LineUnderCursor)
                selection.cursor = cursor
                editor.setExtraSelections([selection])
                editor.setTextCursor(cursor)
                layout.addWidget(editor, 2)
                dialog._preview_editor = editor
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.exec()

    def export_reports(self):
        frontend = getattr(self, "_last_frontend_report", None)
        if not self.results and not frontend:
            QMessageBox.information(self, "No scan results", "Run a file or frontend URL scan before exporting reports.")
            return
        prefix, _ = QFileDialog.getSaveFileName(self, "Export report (choose filename prefix)", "shellhunt-report", "Report prefix (*)")
        if not prefix:
            return
        try:
            report = build_report(self.scan_root, self.results, self.integrity_changes, self.wordpress_check, frontend=frontend)
            target = Path(prefix)
            write_json_report(report, target.with_suffix(".json"))
            write_text_report(report, target.with_suffix(".txt"))
            write_html_report(report, target.with_suffix(".html")); write_pdf_report(report, target.with_suffix(".pdf"))
            QMessageBox.information(self, tr(self.language,"exported"), f"Reports saved:\n{target.with_suffix('.json')}\n{target.with_suffix('.txt')}\n{target.with_suffix('.html')}\n{target.with_suffix('.pdf')}")
        except Exception as exc:
            QMessageBox.critical(self, tr(self.language,"export_failed"), f"{exc}\n{tr(self.language,'try_again')}")

    def _show_scrollable_text(self, title, text, width=660, height=640):
        """Long text in a screen-fitted dialog with its own scrollbar and
        an always-visible Close button (v5.7.7; QMessageBox overflowed)."""
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        _fit_to_screen(dialog, width, height)
        layout = QVBoxLayout(dialog)
        head = QHBoxLayout()
        mark = BrandMark(size=44)
        head.addWidget(mark)
        heading = GradientLabel(title.replace("ShellHunt — ", ""), 17)
        head.addWidget(heading, 1)
        layout.addLayout(head)
        body = QTextBrowser()
        body.setPlainText(text)
        body.setOpenExternalLinks(True)
        layout.addWidget(body, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.exec()
        return dialog

    def show_help(self):
        guide = """BEFORE YOU START
Use ShellHunt only on folders you own or are authorized to inspect. Start with the included lab_webroot folder to learn the interface.

1. SELECT A FOLDER
Open File Scanner, choose Browse folder, and select a website root, project folder, or safe test directory.

2. OPTIONAL CUSTOM RULES
Choose Load custom rules and select a JSON rules file. This is optional; built-in rules load automatically. Invalid rules are rejected with an error message.

3. RUN THE SCAN
Press Start scan. The scan runs in the background and reports file progress. Stop scan requests a safe stop between file operations; partial results can still be reviewed.

4. REVIEW FINDINGS
Open Findings. Use the risk dropdown and search box to narrow results. Double-click a row to inspect categories, line numbers, evidence snippets, and the SHA-256 fingerprint.

5. EXPORT REPORTS
Choose Export reports to save JSON, TXT, and HTML reports. Store reports securely because paths and evidence snippets may contain sensitive information.

KEYBOARD SHORTCUTS
Ctrl+K command palette • Ctrl+O browse folder • Ctrl+Enter start scan • Esc stop • Ctrl+E export • Alt+Left/Right back/forward • Ctrl+1-7 pages • F1 help. Drag & drop a folder anywhere to scan it; right-click a finding for quarantine / allowlist / copy path / open folder.

RISK GUIDE
High (60–100): review first. Medium (30–59): investigate. Low (1–29): lower-priority indicator. Zero: no configured indicator detected. Scores are heuristic triage priorities, not malware probabilities. No finding does not prove a file is safe.

SAFETY
ShellHunt reads supported files only. It does not execute, edit, delete, or quarantine scanned files. See USER_GUIDE.md in the repository for the full guide."""
        self._show_scrollable_text("ShellHunt — Quick User Guide", guide)

    def show_about(self):
        QMessageBox.about(self, "About ShellHunt", f"{APP_NAME} v{APP_VERSION}\n\nDefensive static-analysis desktop interface.\nScanned files are not executed or modified.")


def _friendly_excepthook(exc_type, exc, tb):
    # Log first (so a silent vanish leaves evidence), then tell the user.
    try:
        import traceback
        prefs.write_crash_log(
            "Unhandled error:\n" + "".join(
                traceback.format_exception(exc_type, exc, tb)))
    except Exception:
        pass
    try:
        QMessageBox.critical(
            None, "ShellHunt — Something went wrong",
            f"{exc}\n\nDetails were saved to "
            f"{prefs.LOG_FILE}. The app will stay open.")
    except Exception:
        pass
def main(argv=None):
    sys.excepthook = _friendly_excepthook
    args = list(sys.argv[1:] if argv is None else argv)
    # Crisp, predictable layout at 100%/125%/150% Windows scaling.
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication([sys.argv[0]])
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_STYLE)
    app.setFont(QFont("Segoe UI", 10))
    window = ShellHuntWindow()
    # Explorer context menu / file association pass a folder or file path;
    # the installer update shortcut passes --check-updates.
    target = prefs.dropped_scan_target(
        [a for a in args if not a.startswith("-")])
    if target is not None:
        window.set_scan_folder(target)
        if "--scan" in args:
            QTimer.singleShot(400, lambda: window.start_scan("overview"))
    if "--check-updates" in args:
        QTimer.singleShot(400, lambda: window.check_updates(manual=True))
    elif window.settings.get("check_updates", True):
        QTimer.singleShot(2500, lambda: window.check_updates(manual=False))
    QTimer.singleShot(4000, window.auto_check_rules_feed)
    if not window.settings.get("first_run_done"):
        QTimer.singleShot(600, window.show_first_run_wizard)
    window.setWindowOpacity(0.0)
    window.show()
    fade = QPropertyAnimation(window, b"windowOpacity", window)
    fade.setDuration(520)
    fade.setStartValue(0.0)
    fade.setEndValue(1.0)
    fade.setEasingCurve(QEasingCurve.Type.OutCubic)
    fade.start()
    window._fade_animation = fade
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
