from __future__ import annotations

import logging
import sys
from typing import Any

try:
    from colorama import Fore, Style, init as colorama_init
except Exception:  # pragma: no cover - optional dependency
    class Dummy:
        RED = GREEN = BLUE = CYAN = YELLOW = MAGENTA = RESET = ""

        def __getattr__(self, name: str) -> str:
            return ""

    Fore = Style = Dummy()  # type: ignore

    def colorama_init(*args: Any, **kwargs: Any) -> None:  # type: ignore
        return None


class ColorFormatter(logging.Formatter):
    COLORS = {
        logging.DEBUG: Fore.CYAN,
        logging.INFO: Fore.GREEN,
        logging.WARNING: Fore.YELLOW,
        logging.ERROR: Fore.RED,
        logging.CRITICAL: Fore.MAGENTA,
    }

    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelno, "")
        reset = Style.RESET_ALL if color else ""
        message = super().format(record)
        return f"{color}{message}{reset}"


def setup_logging(level: str) -> logging.Logger:
    colorama_init(autoreset=True)
    logger = logging.getLogger("hostroxy")
    logger.setLevel(level.upper())
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = ColorFormatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger
