"""Unified HTML operator workspace wrapper serving the clean AAYVIR web interface."""

from pathlib import Path


def get_portal_html() -> str:
    html = Path(__file__).resolve().with_name("report.html").read_text(encoding="utf-8")
    return html.replace('data-default-view="report"', 'data-default-view="demo"', 1)
