"""
SOARPlaybook utility functions.

Author: Edward Marez
License: MIT
"""

import re
import json
import hashlib
import logging
import datetime
from typing import Any, Dict, Optional


def setup_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Configure and return a logger with consistent formatting."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "[%(asctime)s] %(levelname)-8s %(name)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger


def now_iso() -> str:
    """Return current UTC timestamp in ISO 8601 format."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_display() -> str:
    """Return current UTC timestamp in human-readable format."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def generate_execution_id() -> str:
    """Generate a unique execution ID based on timestamp and random bytes."""
    import os
    raw = f"{datetime.datetime.now(datetime.timezone.utc).isoformat()}{os.urandom(8).hex()}"
    return "exec-" + hashlib.md5(raw.encode()).hexdigest()[:12]


def generate_incident_id() -> str:
    """Generate a human-readable incident ID (unique within a single second)."""
    import os
    now = datetime.datetime.now(datetime.timezone.utc)
    suffix = os.urandom(2).hex()
    return f"INC-{now.strftime('%Y%m%d')}-{now.strftime('%H%M%S')}-{suffix}"


def generate_ticket_id() -> str:
    """Generate a realistic ITSM ticket ID."""
    import random
    return f"SOAR-{random.randint(10000, 99999)}"


def sanitize_variable_name(name: str) -> str:
    """Ensure a variable name contains only safe characters."""
    return re.sub(r"[^a-zA-Z0-9_]", "_", name)


def deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override dict into base dict."""
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def truncate(text: str, max_len: int = 80, suffix: str = "...") -> str:
    """Truncate a string to max_len characters."""
    if len(text) <= max_len:
        return text
    return text[: max_len - len(suffix)] + suffix


def format_duration(seconds: float) -> str:
    """Format elapsed seconds as a human-readable duration string."""
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.2f}s"
    minutes = int(seconds // 60)
    secs = seconds % 60
    return f"{minutes}m {secs:.0f}s"


def safe_json_dumps(obj: Any, indent: int = 2) -> str:
    """JSON-serialize an object, converting non-serializable types gracefully."""

    def default(o: Any) -> Any:
        if isinstance(o, datetime.datetime):
            return o.isoformat()
        if hasattr(o, "__dict__"):
            return o.__dict__
        return str(o)

    return json.dumps(obj, indent=indent, default=default)


def parse_key_value_pairs(pairs: list) -> Dict[str, str]:
    """Parse a list of 'key=value' strings into a dictionary."""
    result: Dict[str, str] = {}
    for pair in pairs:
        if "=" in pair:
            key, _, value = pair.partition("=")
            result[key.strip()] = value.strip()
        else:
            result[pair.strip()] = ""
    return result


def colorize(text: str, color: str) -> str:
    """Apply ANSI color codes to text (safe — falls back to plain text)."""
    try:
        from colorama import Fore, Style
        colors = {
            "red": Fore.RED,
            "green": Fore.GREEN,
            "yellow": Fore.YELLOW,
            "blue": Fore.BLUE,
            "magenta": Fore.MAGENTA,
            "cyan": Fore.CYAN,
            "white": Fore.WHITE,
            "bold": Style.BRIGHT,
            "reset": Style.RESET_ALL,
        }
        code = colors.get(color.lower(), "")
        return f"{code}{text}{Style.RESET_ALL}"
    except ImportError:
        return text


SEVERITY_COLORS = {
    "critical": "red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "informational": "blue",
    "info": "blue",
}


def severity_badge(severity: str) -> str:
    """Return a colored severity badge string."""
    color = SEVERITY_COLORS.get(severity.lower(), "white")
    return colorize(f"[{severity.upper()}]", color)


def print_banner() -> None:
    """Print the SOARPlaybook ASCII banner."""
    banner = r"""
  ____  ___    _    ____  ____  _        ____  ____   ___   ___  _  __
 / ___||_ _|  / \  |  _ \|  _ \| |      |  _ \|  _ \ / _ \ / _ \| |/ /
 \___ \ | |  / _ \ | |_) | |_) | |      | |_) | |_) | | | | | | | ' / 
  ___) || | / ___ \|  _ <|  __/| |___   |  __/|  _ <| |_| | |_| | . \ 
 |____/|___/_/   \_\_| \_\_|   |_____|  |_|   |_| \_\\___/ \___/|_|\_\
                                                                        
  Security Orchestration, Automation and Response Playbook Engine v1.0.0
  Author: Edward Marez | License: MIT
"""
    print(colorize(banner, "cyan"))
