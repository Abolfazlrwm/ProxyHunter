"""Application palette and style sheet (light and dark)."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication

ACCENT = "#2f6fed"
COLORS = {
    "light": {
        "window": "#f5f6f8",
        "surface": "#ffffff",
        "text": "#1d2230",
        "muted": "#5f6878",
        "border": "#dde1e8",
        "nav": "#eef0f4",
        "ok": "#1a7f37",
        "warn": "#9a6700",
        "bad": "#c62828",
    },
    "dark": {
        "window": "#1b1e24",
        "surface": "#242830",
        "text": "#e6e8ec",
        "muted": "#9aa3b2",
        "border": "#353b46",
        "nav": "#20242b",
        "ok": "#3fb950",
        "warn": "#d29922",
        "bad": "#f85149",
    },
}


def resolve_theme(preference: str) -> str:
    if preference in ("light", "dark"):
        return preference
    hints = QGuiApplication.styleHints()
    scheme = hints.colorScheme() if hasattr(hints, "colorScheme") else Qt.ColorScheme.Unknown
    return "dark" if scheme == Qt.ColorScheme.Dark else "light"


def status_color(status: str, theme: str) -> str:
    palette = COLORS[theme]
    if status == "verified":
        return palette["ok"]
    if status in ("reachable", "pending"):
        return palette["warn"]
    if status in ("offline", "invalid", "expired"):
        return palette["bad"]
    return palette["muted"]


def apply_theme(app: QApplication, preference: str) -> str:
    """Apply the theme and return the resolved name (``light`` or ``dark``)."""
    name = resolve_theme(preference)
    c = COLORS[name]
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(c["window"]))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.Base, QColor(c["surface"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(c["nav"]))
    palette.setColor(QPalette.ColorRole.Text, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.Button, QColor(c["surface"]))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(c["surface"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(c["muted"]))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(ACCENT))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    palette.setColor(QPalette.ColorRole.Link, QColor(ACCENT))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText, QPalette.ColorRole.WindowText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["muted"]))
    app.setPalette(palette)
    app.setStyleSheet(
        f"""
        QWidget {{ font-size: 10pt; }}
        #NavList {{ background: {c["nav"]}; border: none; border-right: 1px solid {c["border"]};
                    padding-top: 8px; outline: 0; }}
        #NavList::item {{ padding: 9px 14px; margin: 2px 8px; border-radius: 7px; color: {c["text"]}; }}
        #NavList::item:selected {{ background: {ACCENT}; color: white; }}
        #NavList::item:hover:!selected {{ background: {c["border"]}; }}
        #Brand {{ font-size: 13pt; font-weight: 600; padding: 16px 18px 6px 18px; background: {c["nav"]}; }}
        #BrandSub {{ color: {c["muted"]}; padding: 0 18px 10px 18px; background: {c["nav"]}; }}
        #PageTitle {{ font-size: 16pt; font-weight: 600; }}
        #PageSubtitle {{ color: {c["muted"]}; }}
        #Card {{ background: {c["surface"]}; border: 1px solid {c["border"]}; border-radius: 8px; }}
        #CardTitle {{ color: {c["muted"]}; font-size: 9pt; }}
        #CardValue {{ font-size: 20pt; font-weight: 600; }}
        #CardHint {{ color: {c["muted"]}; font-size: 8.5pt; }}
        #Muted {{ color: {c["muted"]}; }}
        #Notice {{ background: {c["surface"]}; border: 1px solid {c["border"]};
                   border-left: 4px solid {c["warn"]}; border-radius: 6px; padding: 8px 10px; }}
        #Danger {{ background: {c["surface"]}; border: 1px solid {c["border"]};
                   border-left: 4px solid {c["bad"]}; border-radius: 6px; padding: 8px 10px; }}
        #Success {{ background: {c["surface"]}; border: 1px solid {c["border"]};
                    border-left: 4px solid {c["ok"]}; border-radius: 6px; padding: 8px 10px; }}
        #EmptyState {{ color: {c["muted"]}; font-size: 11pt; padding: 30px; }}
        QPushButton {{ padding: 6px 14px; border-radius: 6px; border: 1px solid {c["border"]};
                       background: {c["surface"]}; }}
        QPushButton:hover {{ border-color: {ACCENT}; }}
        QPushButton:disabled {{ color: {c["muted"]}; }}
        QPushButton#Primary {{ background: {ACCENT}; color: white; border: 1px solid {ACCENT}; }}
        QPushButton#Primary:disabled {{ background: {c["border"]}; border-color: {c["border"]};
                                        color: {c["muted"]}; }}
        QTableView, QTableWidget, QListWidget, QPlainTextEdit, QTextBrowser {{
            border: 1px solid {c["border"]}; border-radius: 6px; background: {c["surface"]}; }}
        QHeaderView::section {{ background: {c["nav"]}; border: none;
                                border-bottom: 1px solid {c["border"]}; padding: 6px; font-weight: 600; }}
        QGroupBox {{ border: 1px solid {c["border"]}; border-radius: 8px; margin-top: 14px;
                     padding: 12px 10px 10px 10px; background: {c["surface"]}; }}
        QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; font-weight: 600; }}
        QProgressBar {{ border: 1px solid {c["border"]}; border-radius: 5px; text-align: center;
                        background: {c["surface"]}; min-height: 16px; }}
        QProgressBar::chunk {{ background: {ACCENT}; border-radius: 4px; }}
        QStatusBar {{ border-top: 1px solid {c["border"]}; }}
        #Hero {{ border-radius: 12px; border: none;
                 background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #2f6fed, stop:0.55 #6d4fe0,
                                             stop:1 #0ea5c6); }}
        #HeroTitle {{ color: white; font-size: 17pt; font-weight: 700; background: transparent; }}
        #HeroSub {{ color: rgba(255, 255, 255, 0.86); background: transparent; }}
        QPushButton#HeroButton {{ background: rgba(255, 255, 255, 0.16); color: white;
                                  border: 1px solid rgba(255, 255, 255, 0.35); border-radius: 7px;
                                  padding: 7px 14px; font-weight: 600; }}
        QPushButton#HeroButton:hover {{ background: rgba(255, 255, 255, 0.28); }}
        QPushButton#HeroButton:disabled {{ color: rgba(255, 255, 255, 0.5);
                                           background: rgba(255, 255, 255, 0.08); }}
        #SectionTitle {{ font-weight: 600; font-size: 10.5pt; }}
        #StepBadge {{ background: {ACCENT}; color: white; border-radius: 14px; font-weight: 700; }}
        #Toast {{ background: {c["surface"]}; border: 1px solid {c["border"]}; border-radius: 10px; }}
        QMenuBar {{ background: {c["window"]}; border-bottom: 1px solid {c["border"]}; }}
        QMenuBar::item {{ padding: 5px 10px; background: transparent; }}
        QMenuBar::item:selected {{ background: {c["border"]}; border-radius: 4px; }}
        QMenu {{ background: {c["surface"]}; border: 1px solid {c["border"]}; padding: 4px; }}
        QMenu::item {{ padding: 6px 26px 6px 14px; border-radius: 4px; }}
        QMenu::item:selected {{ background: {ACCENT}; color: white; }}
        QMenu::separator {{ height: 1px; background: {c["border"]}; margin: 4px 8px; }}
        QCheckBox::indicator, QTableView::indicator {{ width: 15px; height: 15px; border-radius: 3px;
                                border: 1px solid {c["muted"]}; background: {c["surface"]}; }}
        QCheckBox::indicator:checked, QTableView::indicator:checked {{
                                background: {ACCENT}; border: 3px solid {c["surface"]};
                                outline: 1px solid {ACCENT}; }}
        QCheckBox::indicator:disabled {{ border-color: {c["border"]}; }}
        """
    )
    return name
