"""Port Scanner - A lightweight CLI tool for scanning ports."""

from .scanner import PortScanner, PortStatus, ScanResult
from .config import DEFAULT_TIMEOUT, DEFAULT_THREADS
from .utils import parse_port_range, validate_port, get_common_ports

__version__ = "0.1.0"
__all__ = [
    "PortScanner",
    "PortStatus",
    "ScanResult",
    "parse_port_range",
    "validate_port",
    "get_common_ports",
    "DEFAULT_TIMEOUT",
    "DEFAULT_THREADS",
]
