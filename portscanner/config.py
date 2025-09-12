"""Configuration settings for portscanner."""

import logging
from dataclasses import dataclass
from typing import Optional

# Default scanning configuration
DEFAULT_TIMEOUT = 1.0  # seconds
DEFAULT_THREADS = 100
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443,
    465, 587, 993, 995, 3306, 3389, 5432, 6379,
    8080, 8443, 27017
]

# Port status constants
PORT_OPEN = "open"
PORT_CLOSED = "closed"
PORT_FILTERED = "filtered"


@dataclass
class ScanConfig:
    """Configuration for a port scan operation."""
    host: str
    ports: list[int]
    timeout: float = DEFAULT_TIMEOUT
    threads: int = DEFAULT_THREADS
    output_file: Optional[str] = None
    output_format: str = "text"  # 'text' or 'json'


def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure and return logger for portscanner."""
    logger = logging.getLogger("portscanner")
    
    if logger.handlers:
        return logger
    
    level = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(level)
    
    handler = logging.StreamHandler()
    handler.setLevel(level)
    
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    return logger
