"""Typography, spacing, border, and semantic status tokens for CyroWall UI."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication


class ThemeMode(Enum):
    SYSTEM = "system"
    LIGHT = "light"
    DARK = "dark"


@dataclass(frozen=True)
class DesignTokens:
    space_xs: int = 6
    space_sm: int = 10
    space_md: int = 14
    space_lg: int = 20
    space_xl: int = 24
    radius_sm: int = 6
    radius_md: int = 10
    font_caption_px: int = 12
    font_body_px: int = 13
    font_section_px: int = 15
    font_title_px: int = 18
    font_heading_px: int = 21


DESIGN_TOKENS = DesignTokens()


@dataclass(frozen=True)
class ThemePalette:
    window_bg: str
    surface_bg: str
    rail_bg: str
    border: str
    text_primary: str
    text_secondary: str
    accent: str
    accent_bg: str
    focus_ring: str
    healthy_fg: str
    healthy_bg: str
    healthy_border: str
    degraded_fg: str
    degraded_bg: str
    degraded_border: str
    warning_fg: str
    warning_bg: str
    warning_border: str
    danger_fg: str
    danger_bg: str
    danger_border: str
    neutral_fg: str
    neutral_bg: str
    neutral_border: str


LIGHT_PALETTE = ThemePalette(
    window_bg="#F3F5F9",
    surface_bg="#FFFFFF",
    rail_bg="#EAEFF6",
    border="#CBD5E1",
    text_primary="#0F172A",
    text_secondary="#475569",
    accent="#1B5EC9",
    accent_bg="#E6F0FF",
    focus_ring="#1B5EC9",
    healthy_fg="#0F5132",
    healthy_bg="#E8F7EE",
    healthy_border="#7AC59B",
    degraded_fg="#7A4400",
    degraded_bg="#FFF5DF",
    degraded_border="#E5B55C",
    warning_fg="#7A4400",
    warning_bg="#FFF5DF",
    warning_border="#E5B55C",
    danger_fg="#8F1D1D",
    danger_bg="#FDECEC",
    danger_border="#E38D8D",
    neutral_fg="#1E293B",
    neutral_bg="#EDF2F7",
    neutral_border="#CBD5E1",
)

DARK_PALETTE = ThemePalette(
    window_bg="#0F141C",
    surface_bg="#171E29",
    rail_bg="#121822",
    border="#2A3547",
    text_primary="#F1F5F9",
    text_secondary="#9FB0C7",
    accent="#6EA8FE",
    accent_bg="#1B2E4B",
    focus_ring="#7BB4FF",
    healthy_fg="#86EFAC",
    healthy_bg="#122C20",
    healthy_border="#2B6A4B",
    degraded_fg="#FCD34D",
    degraded_bg="#30240E",
    degraded_border="#8A6320",
    warning_fg="#FCD34D",
    warning_bg="#30240E",
    warning_border="#8A6320",
    danger_fg="#FCA5A5",
    danger_bg="#38171C",
    danger_border="#943B43",
    neutral_fg="#D8E2F0",
    neutral_bg="#202938",
    neutral_border="#3A475D",
)


def _is_system_dark() -> bool:
    app = QGuiApplication.instance()
    if app is None:
        return False
    hints = app.styleHints()
    if hints is not None and hasattr(hints, "colorScheme"):
        return hints.colorScheme() == Qt.ColorScheme.Dark
    return False


def resolve_palette(mode: ThemeMode) -> ThemePalette:
    if mode is ThemeMode.DARK:
        return DARK_PALETTE
    if mode is ThemeMode.LIGHT:
        return LIGHT_PALETTE
    return DARK_PALETTE if _is_system_dark() else LIGHT_PALETTE


def build_stylesheet(palette: ThemePalette) -> str:
    t = DESIGN_TOKENS
    return f"""
QWidget {{
    color: {palette.text_primary};
    font-size: {t.font_body_px}px;
}}
QMainWindow, QDialog, QWidget#CentralRoot, QWidget#ScrollContent {{
    background-color: {palette.window_bg};
    color: {palette.text_primary};
    font-size: {t.font_body_px}px;
}}
QLabel {{
    color: {palette.text_primary};
    background-color: transparent;
}}
QToolTip {{
    background-color: {palette.surface_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    padding: 6px 10px;
    font-size: {t.font_caption_px}px;
}}
QFrame#TopHeaderBar {{
    background-color: {palette.surface_bg};
    border-bottom: 1px solid {palette.border};
}}
QLabel#AppTitleLabel {{
    color: {palette.text_primary};
    font-size: {t.font_title_px}px;
    font-weight: 700;
}}
QLabel#AppSubtitleLabel {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px}px;
}}
QFrame#NavRailFrame {{
    background-color: {palette.rail_bg};
    border-right: 1px solid {palette.border};
}}
QFrame#NavDivider, QFrame#SectionDivider {{
    background-color: {palette.border};
    max-height: 1px;
    min-height: 1px;
    border: none;
}}
QLabel#NavSectionHeading {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px - 1}px;
    font-weight: 700;
    padding: 2px 6px;
}}
QListWidget#NavList {{
    background-color: transparent;
    border: none;
    outline: none;
}}
QListWidget#NavList::item {{
    color: {palette.text_primary};
    padding: 11px 12px;
    margin: 2px 0px;
    border-radius: {t.radius_sm}px;
    border: 1px solid transparent;
    font-size: {t.font_body_px + 1}px;
}}
QListWidget#NavList::item:hover {{
    background-color: {palette.surface_bg};
    border: 1px solid {palette.border};
}}
QListWidget#NavList::item:selected {{
    background-color: {palette.accent_bg};
    color: {palette.accent};
    font-weight: 700;
    border: 1px solid {palette.accent};
}}
QListWidget#NavList:focus {{
    border: 2px solid {palette.focus_ring};
    border-radius: {t.radius_sm}px;
}}
QFrame#SurfaceCard, QFrame#StateCard, QFrame#KpiCard, QFrame#ModeOptionCard, QFrame#CliCommandCard {{
    background-color: {palette.surface_bg};
    border: 1px solid {palette.border};
    border-radius: {t.radius_md}px;
}}
QFrame#KpiCard[clickable="true"]:hover {{
    border: 1px solid {palette.accent};
}}
QFrame#ModeOptionCard {{
    background-color: {palette.window_bg};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
}}
QFrame#ModeOptionCard[selected="true"] {{
    background-color: {palette.accent_bg};
    border: 1px solid {palette.accent};
}}
QFrame#CliCommandCard {{
    background-color: {palette.neutral_bg};
    border: 1px solid {palette.neutral_border};
    border-radius: {t.radius_sm}px;
}}
QFrame#StateCard[severity="healthy"], QFrame#KpiCard[severity="healthy"] {{
    background-color: {palette.healthy_bg};
    border: 1px solid {palette.healthy_border};
}}
QFrame#StateCard[severity="degraded"], QFrame#StateCard[severity="warning"],
QFrame#KpiCard[severity="degraded"], QFrame#KpiCard[severity="warning"] {{
    background-color: {palette.warning_bg};
    border: 1px solid {palette.warning_border};
}}
QFrame#StateCard[severity="danger"], QFrame#KpiCard[severity="danger"] {{
    background-color: {palette.danger_bg};
    border: 1px solid {palette.danger_border};
}}
QFrame#StateCard[severity="neutral"], QFrame#KpiCard[severity="neutral"] {{
    background-color: {palette.neutral_bg};
    border: 1px solid {palette.neutral_border};
}}
QFrame#DemoBanner {{
    background-color: {palette.warning_bg};
    border: 1px solid {palette.warning_border};
    border-radius: {t.radius_sm}px;
}}
QFrame#QuickGuideCard {{
    background-color: {palette.accent_bg};
    border: 1px solid {palette.accent};
    border-radius: {t.radius_md}px;
}}
QLabel#KpiTitleLabel {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px - 1}px;
    font-weight: 700;
}}
QLabel#KpiValueLabel {{
    color: {palette.text_primary};
    font-size: {t.font_title_px}px;
    font-weight: 700;
}}
QLabel#KpiActionHint {{
    color: {palette.accent};
    font-size: {t.font_caption_px}px;
    font-weight: 600;
}}
QLabel#FieldKeyLabel {{
    color: {palette.text_secondary};
    font-size: {t.font_body_px}px;
    font-weight: 600;
}}
QLabel#FieldValueLabel {{
    color: {palette.text_primary};
    font-size: {t.font_body_px}px;
}}
QLabel#CodeTextLabel {{
    color: {palette.text_primary};
    font-family: monospace;
    font-size: {t.font_body_px}px;
    font-weight: 600;
}}
QTableView, QTableView#RecentEventsTable, QTableView#AlertsTable,
QTableView#EventsTable, QTableView#RecoveryTargetsTable, QTableView#SnapshotNoticesTable {{
    background-color: {palette.surface_bg};
    alternate-background-color: {palette.window_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    gridline-color: {palette.border};
    selection-background-color: {palette.accent_bg};
    selection-color: {palette.accent};
    outline: none;
}}
QTableView::item {{
    padding: 6px 10px;
    border: none;
}}
QTableView::item:selected {{
    background-color: {palette.accent_bg};
    color: {palette.accent};
}}
QTableView:focus, QTableView#RecentEventsTable:focus, QTableView#AlertsTable:focus,
QTableView#EventsTable:focus, QTableView#RecoveryTargetsTable:focus, QTableView#SnapshotNoticesTable:focus {{
    border: 2px solid {palette.focus_ring};
}}
QHeaderView {{
    background-color: {palette.rail_bg};
    border: none;
}}
QHeaderView::section {{
    background-color: {palette.rail_bg};
    color: {palette.text_secondary};
    border: none;
    border-bottom: 1px solid {palette.border};
    border-right: 1px solid {palette.border};
    padding: 8px 10px;
    font-size: {t.font_caption_px}px;
    font-weight: 700;
    min-height: 22px;
}}
QHeaderView::section:last {{
    border-right: none;
}}
QLineEdit, QPlainTextEdit, QPlainTextEdit#PlainNoteInput {{
    background-color: {palette.window_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    padding: 7px 10px;
    selection-background-color: {palette.accent_bg};
    selection-color: {palette.accent};
}}
QLineEdit:focus, QPlainTextEdit:focus, QPlainTextEdit#PlainNoteInput:focus {{
    border: 2px solid {palette.focus_ring};
}}
QCheckBox, QRadioButton {{
    color: {palette.text_primary};
    background-color: transparent;
    spacing: 8px;
    font-size: {t.font_body_px}px;
    padding: 2px 0px;
}}
QRadioButton#ModeRadio {{
    font-size: {t.font_body_px + 1}px;
    font-weight: 700;
}}
QCheckBox:disabled, QRadioButton:disabled {{
    color: {palette.text_secondary};
}}
QCheckBox:focus, QRadioButton:focus {{
    border: 1px solid {palette.focus_ring};
    border-radius: {t.radius_sm}px;
}}
QSplitter::handle {{
    background-color: transparent;
    width: 8px;
    height: 8px;
}}
QSplitter::handle:hover {{
    background-color: {palette.border};
    border-radius: 3px;
}}
QFrame#NotificationBanner {{
    border-radius: {t.radius_md}px;
    border: 1px solid {palette.neutral_border};
    background-color: {palette.neutral_bg};
}}
QFrame#NotificationBanner[severity="healthy"] {{
    background-color: {palette.healthy_bg};
    border: 1px solid {palette.healthy_border};
}}
QFrame#NotificationBanner[severity="degraded"], QFrame#NotificationBanner[severity="warning"] {{
    background-color: {palette.warning_bg};
    border: 1px solid {palette.warning_border};
}}
QFrame#NotificationBanner[severity="danger"] {{
    background-color: {palette.danger_bg};
    border: 1px solid {palette.danger_border};
}}
QLabel#PageHeading {{
    color: {palette.text_primary};
    font-size: {t.font_heading_px}px;
    font-weight: 700;
}}
QLabel#SectionTitle {{
    color: {palette.text_primary};
    font-size: {t.font_section_px}px;
    font-weight: 700;
}}
QLabel#MutedCaption {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px}px;
}}
QLabel#StatusBadge, QPushButton#StatusBadgeButton {{
    border-radius: {t.radius_sm}px;
    padding: 5px 11px;
    font-size: {t.font_caption_px}px;
    font-weight: 700;
    border: 1px solid {palette.neutral_border};
    background-color: {palette.neutral_bg};
    color: {palette.neutral_fg};
}}
QLabel#StatusBadge[severity="healthy"], QPushButton#StatusBadgeButton[severity="healthy"] {{
    background-color: {palette.healthy_bg};
    border: 1px solid {palette.healthy_border};
    color: {palette.healthy_fg};
}}
QLabel#StatusBadge[severity="degraded"], QLabel#StatusBadge[severity="warning"],
QPushButton#StatusBadgeButton[severity="degraded"], QPushButton#StatusBadgeButton[severity="warning"] {{
    background-color: {palette.warning_bg};
    border: 1px solid {palette.warning_border};
    color: {palette.warning_fg};
}}
QLabel#StatusBadge[severity="danger"], QPushButton#StatusBadgeButton[severity="danger"] {{
    background-color: {palette.danger_bg};
    border: 1px solid {palette.danger_border};
    color: {palette.danger_fg};
}}
QPushButton {{
    background-color: {palette.surface_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    padding: 7px 14px;
    font-weight: 600;
    min-height: 20px;
}}
QPushButton#PrimaryButton {{
    background-color: {palette.accent_bg};
    color: {palette.accent};
    border: 1px solid {palette.accent};
    font-weight: 700;
}}
QPushButton#PrimaryButton:hover {{
    border: 2px solid {palette.focus_ring};
    padding: 6px 13px;
}}
QPushButton#DangerButton {{
    background-color: {palette.danger_bg};
    color: {palette.danger_fg};
    border: 1px solid {palette.danger_border};
    font-weight: 700;
}}
QPushButton:disabled {{
    background-color: {palette.neutral_bg};
    color: {palette.text_secondary};
    border-color: {palette.border};
}}
QPushButton:hover {{
    border-color: {palette.accent};
}}
QPushButton:focus, QComboBox:focus {{
    border: 2px solid {palette.focus_ring};
    outline: none;
}}
QComboBox {{
    background-color: {palette.window_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    padding: 6px 12px;
    min-height: 20px;
}}
QComboBox QAbstractItemView {{
    background-color: {palette.surface_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    selection-background-color: {palette.accent_bg};
    selection-color: {palette.accent};
    padding: 4px;
    outline: none;
}}
QScrollArea {{
    border: none;
    background-color: transparent;
}}
QScrollArea > QWidget > QWidget {{
    background-color: transparent;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: {palette.border};
    border-radius: 4px;
    min-height: 28px;
}}
QScrollBar::handle:vertical:hover {{
    background: {palette.text_secondary};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: transparent;
    height: 0px;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: {palette.border};
    border-radius: 4px;
    min-width: 28px;
}}
QScrollBar::handle:horizontal:hover {{
    background: {palette.text_secondary};
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    background: transparent;
    width: 0px;
}}
QStatusBar {{
    background-color: {palette.surface_bg};
    color: {palette.text_secondary};
    border-top: 1px solid {palette.border};
    font-size: {t.font_caption_px}px;
    padding: 2px 10px;
}}
"""


def apply_theme(app: QApplication, mode: ThemeMode) -> ThemePalette:
    """Applies Light, Dark, or System palette stylesheet to QApplication."""
    palette = resolve_palette(mode)
    app.setStyleSheet(build_stylesheet(palette))
    return palette
