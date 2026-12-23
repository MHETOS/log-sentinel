"""Log Sentinel — parse auth/web/firewall logs and flag attack patterns.

Standard library only. See README.md for usage.
"""

from .detector import Finding, detect
from .parser import Event, parse_file, parse_line, parse_lines

__version__ = "1.0.0"
__all__ = ["Event", "Finding", "detect", "parse_file", "parse_line", "parse_lines", "__version__"]
