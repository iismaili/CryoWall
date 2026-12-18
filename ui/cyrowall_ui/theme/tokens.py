"""Minimal typography, spacing, border, and semantic status tokens for CyroWall UI."""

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
    space_xs: int = 4
    space_sm: int = 8
    space_md: int = 12
    space_lg: int = 16
    space_xl: int = 20
    radius_sm: int = 4
    radius_md: int = 6
    font_caption_px: int = 11
    font_body_px: int = 13
    font_section_px: int = 14
    font_title_px: int = 16
    font_heading_px: int = 18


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
    window_bg="#F6F7F9",
    surface_bg="#FFFFFF",
    rail_bg="#EEF1F5",
    border="#CBD2DB",
    text_primary="#141922",
    text_secondary="#4A5568",
    accent="#1B5EC9",
    accent_bg="#E6F0FF",
    focus_ring="#1B5EC9",
    healthy_fg="#115E38",
    healthy_bg="#E7F7EE",
    healthy_border="#7AC59B",
    degraded_fg="#7C4A03",
    degraded_bg="#FFF5E0",
    degraded_border="#E5B55C",
    warning_fg="#7C4A03",
    warning_bg="#FFF5E0",
    warning_border="#E5B55C",
    danger_fg="#8F1D1D",
    danger_bg="#FDECEC",
    danger_border="#E38D8D",
    neutral_fg="#2D3748",
    neutral_bg="#EDF2F7",
    neutral_border="#CBD5E0",
)

DARK_PALETTE = ThemePalette(
    window_bg="#141820",
    surface_bg="#1C222D",
    rail_bg="#171C26",
    border="#313A4B",
    text_primary="#F1F5F9",
    text_secondary="#A8B3C5",
    accent="#6EA8FE",
    accent_bg="#1E2F4A",
    focus_ring="#7BB4FF",
    healthy_fg="#86EFAC",
    healthy_bg="#132E22",
    healthy_border="#2F6F4E",
    degraded_fg="#FCD34D",
    degraded_bg="#332610",
    degraded_border="#8A6320",
    warning_fg="#FCD34D",
    warning_bg="#332610",
    warning_border="#8A6320",
    danger_fg="#FCA5A5",
    danger_bg="#3A181C",
    danger_border="#943B43",
    neutral_fg="#D6DFEC",
    neutral_bg="#232B38",
    neutral_border="#3E495E",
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
QMainWindow, QWidget#CentralRoot {{
    background-color: {palette.window_bg};
    color: {palette.text_primary};
    font-size: {t.font_body_px}px;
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
QFrame#NavRailFrame {{
    background-color: {palette.rail_bg};
    border-right: 1px solid {palette.border};
}}
QLabel#NavSectionHeading {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px}px;
    font-weight: 600;
}}
QListWidget#NavList {{
    background-color: transparent;
    border: none;
    outline: none;
}}
QListWidget#NavList::item {{
    color: {palette.text_primary};
    padding: 9px 10px;
    margin: 2px 0px;
    border-radius: {t.radius_sm}px;
    border: 1px solid transparent;
}}
QListWidget#NavList::item:hover {{
    background-color: {palette.surface_bg};
    border: 1px solid {palette.border};
}}
QListWidget#NavList::item:selected {{
    background-color: {palette.accent_bg};
    color: {palette.accent};
    font-weight: 600;
    border: 1px solid {palette.accent};
}}
QListWidget#NavList:focus {{
    border: 2px solid {palette.focus_ring};
    border-radius: {t.radius_sm}px;
}}
QFrame#SurfaceCard, QFrame#StateCard, QFrame#KpiCard {{
    background-color: {palette.surface_bg};
    border: 1px solid {palette.border};
    border-radius: {t.radius_md}px;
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
QFrame#DemoBanner {{
    background-color: {palette.warning_bg};
    border: 2px solid {palette.warning_border};
    border-radius: {t.radius_sm}px;
}}
QLabel#KpiTitleLabel {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px}px;
    font-weight: 700;
}}
QLabel#KpiValueLabel {{
    color: {palette.text_primary};
    font-size: {t.font_title_px}px;
    font-weight: 700;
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
}}
QTableView:focus, QTableView#RecentEventsTable:focus, QTableView#AlertsTable:focus,
QTableView#EventsTable:focus, QTableView#RecoveryTargetsTable:focus, QTableView#SnapshotNoticesTable:focus {{
    border: 2px solid {palette.focus_ring};
}}
QLineEdit, QPlainTextEdit, QPlainTextEdit#PlainNoteInput {{
    background-color: {palette.surface_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    padding: 5px 8px;
}}
QLineEdit:focus, QPlainTextEdit:focus, QPlainTextEdit#PlainNoteInput:focus {{
    border: 2px solid {palette.focus_ring};
}}
QCheckBox {{
    color: {palette.text_primary};
    spacing: 6px;
}}
QCheckBox:focus {{
    border: 1px solid {palette.focus_ring};
    border-radius: {t.radius_sm}px;
}}
QSplitter::handle {{
    background-color: {palette.border};
    width: 2px;
}}
QHeaderView::section {{
    background-color: {palette.rail_bg};
    color: {palette.text_secondary};
    border: none;
    border-bottom: 1px solid {palette.border};
    padding: 6px 8px;
    font-size: {t.font_caption_px}px;
    font-weight: 600;
}}
QFrame#NotificationBanner {{
    border-radius: {t.radius_sm}px;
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
    font-weight: 600;
}}
QLabel#MutedCaption {{
    color: {palette.text_secondary};
    font-size: {t.font_caption_px}px;
}}
QLabel#StatusBadge, QPushButton#StatusBadgeButton {{
    border-radius: {t.radius_sm}px;
    padding: 4px 10px;
    font-size: {t.font_caption_px + 1}px;
    font-weight: 600;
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
    padding: 5px 12px;
    font-weight: 500;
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
    background-color: {palette.surface_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.border};
    border-radius: {t.radius_sm}px;
    padding: 4px 10px;
}}
QScrollArea {{
    border: none;
    background-color: transparent;
}}
QStatusBar {{
    background-color: {palette.surface_bg};
    color: {palette.text_secondary};
    border-top: 1px solid {palette.border};
    font-size: {t.font_caption_px}px;
}}
"""


def apply_theme(app: QApplication, mode: ThemeMode) -> ThemePalette:
    """Applies Light, Dark, or System palette stylesheet to QApplication."""
    palette = resolve_palette(mode)
    app.setStyleSheet(build_stylesheet(palette))
    return palette
