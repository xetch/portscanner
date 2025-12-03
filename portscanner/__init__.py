"""PortScanner - A lightweight CLI tool for scanning open ports.

This package provides functionality to scan single ports or port ranges
on local or remote hosts, with color-coded output and export capabilities.

Example usage:
    from portscanner.scanner import PortScanner
    
    scanner = PortScanner('localhost')
    results = scanner.scan_ports(80, 443)
    
    for result in results:
        print(f"Port {result['port']}: {result['status']}")

CLI usage:
    portscanner localhost -p 80
    portscanner 192.168.1.1 -r 1-1024
    portscanner example.com -r 80-443 -o results.json
"""

__version__ = "0.1.0"
__author__ = "PortScanner Contributors"
__description__ = "A lightweight CLI tool that scans and reports open ports"

from portscanner.scanner import PortScanner
from portscanner.exporter import Exporter

__all__ = ["PortScanner", "Exporter"]
