"""Port scanning functionality."""

import socket
import concurrent.futures
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from enum import Enum

from .config import ScanConfig, DEFAULT_TIMEOUT, DEFAULT_MAX_THREADS


class PortStatus(Enum):
    """Enumeration of possible port states."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    ERROR = "error"


@dataclass
class PortResult:
    """Result of scanning a single port."""
    port: int
    status: PortStatus
    service: Optional[str] = None
    error_message: Optional[str] = None


class PortScanner:
    """Scanner for checking port status on hosts."""

    # Common port to service mapping
    COMMON_PORTS = {
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        143: "imap",
        443: "https",
        993: "imaps",
        995: "pop3s",
        3306: "mysql",
        5432: "postgresql",
        6379: "redis",
        8080: "http-alt",
        27017: "mongodb",
    }

    def __init__(self, config: Optional[ScanConfig] = None):
        """Initialize scanner with configuration."""
        self.config = config or ScanConfig()

    def scan_port(self, host: str, port: int) -> PortResult:
        """Scan a single port on the specified host."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config.timeout)
            
            result = sock.connect_ex((host, port))
            sock.close()

            if result == 0:
                service = self.COMMON_PORTS.get(port)
                return PortResult(port=port, status=PortStatus.OPEN, service=service)
            elif result == 111:  # Connection refused
                return PortResult(port=port, status=PortStatus.CLOSED)
            else:
                return PortResult(port=port, status=PortStatus.CLOSED)

        except socket.timeout:
            return PortResult(port=port, status=PortStatus.FILTERED)
        except PermissionError:
            return PortResult(
                port=port, 
                status=PortStatus.ERROR,
                error_message="Permission denied - try running with elevated privileges"
            )
        except OSError as e:
            if e.errno == 101:  # Network unreachable
                return PortResult(
                    port=port,
                    status=PortStatus.ERROR,
                    error_message="Network unreachable"
                )
            elif e.errno == 113:  # No route to host
                return PortResult(
                    port=port,
                    status=PortStatus.ERROR,
                    error_message="No route to host"
                )
            return PortResult(
                port=port, 
                status=PortStatus.FILTERED,
                error_message=str(e)
            )
        except socket.gaierror as e:
            return PortResult(
                port=port,
                status=PortStatus.ERROR,
                error_message=f"DNS resolution failed: {e}"
            )
        except Exception as e:
            return PortResult(
                port=port, 
                status=PortStatus.ERROR,
                error_message=str(e)
            )

    def scan_ports(self, host: str, ports: List[int]) -> List[PortResult]:
        """Scan multiple ports on the specified host."""
        results = []
        
        # Validate host first
        try:
            socket.gethostbyname(host)
        except socket.gaierror as e:
            # Return error for all ports if host is invalid
            return [
                PortResult(
                    port=port,
                    status=PortStatus.ERROR,
                    error_message=f"Cannot resolve host '{host}': {e}"
                )
                for port in ports
            ]
        
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config.max_threads
        ) as executor:
            future_to_port = {
                executor.submit(self.scan_port, host, port): port
                for port in ports
            }

            for future in concurrent.futures.as_completed(future_to_port):
                try:
                    result = future.result(timeout=self.config.timeout + 5)
                    results.append(result)
                except concurrent.futures.TimeoutError:
                    port = future_to_port[future]
                    results.append(PortResult(
                        port=port,
                        status=PortStatus.FILTERED,
                        error_message="Scan timed out"
                    ))
                except Exception as e:
                    port = future_to_port[future]
                    results.append(PortResult(
                        port=port,
                        status=PortStatus.ERROR,
                        error_message=str(e)
                    ))

        # Sort results by port number
        results.sort(key=lambda r: r.port)
        return results

    def scan_range(self, host: str, start_port: int, end_port: int) -> List[PortResult]:
        """Scan a range of ports on the specified host."""
        if start_port < 1 or end_port > 65535 or start_port > end_port:
            raise ValueError("Invalid port range. Ports must be between 1-65535.")
        
        ports = list(range(start_port, end_port + 1))
        return self.scan_ports(host, ports)
