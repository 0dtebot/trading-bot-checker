"""Trading Bot Checker: offline static safety scan for your own Python trading bot.

    from trading_bot_checker import scan_path
    result = scan_path("path/to/your/bot")
"""
from .core import __version__, collect_files, scan_files, render_markdown, render_terminal, main

__all__ = ["__version__", "scan_path", "scan_files", "collect_files", "render_markdown", "render_terminal", "main"]


def scan_path(path):
    """Scan a folder of Python bot code and return the result dict (nothing is run or sent anywhere)."""
    files, skipped = collect_files(path)
    return scan_files(files, skipped)
