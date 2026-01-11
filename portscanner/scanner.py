"""Port scanning functionality."""

import socket
import concurrent.futures
from typing import List, Dict, Optional
from dataclasses import dataclass
from enum import Enum

from .config import ScanConfig, DEFAULT_TIMEOUT, MAX_THREADS


class PortStatus(Enum):
    """Enum representing possible port states."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    ERROR = "error"


@dataclass
class ScanResult:
    """Result of scanning a single port."""
    port: int
    status: PortStatus
    service: Optional[str] = None
    error_message: Optional[str] = None


class PortScanner:
    """Handles port scanning operations."""
    
    # Common port to service mappings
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
        """Initialize the scanner with optional configuration."""
        self.config = config or ScanConfig()
    
    def scan_port(self, host: str, port: int) -> ScanResult:
        """Scan a single port on the specified host."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config.timeout)
            
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:
                service = self._get_service_name(port)
                return ScanResult(port=port, status=PortStatus.OPEN, service=service)
            elif result == 111:  # Connection refused
                return ScanResult(port=port, status=PortStatus.CLOSED)
            else:
                return ScanResult(port=port, status=PortStatus.FILTERED)
                
        except socket.timeout:
            return ScanResult(
                port=port, 
                status=PortStatus.FILTERED,
                error_message="Connection timed out"
            )
        except socket.gaierror as e:
            return ScanResult(
                port=port, 
                status=PortStatus.ERROR,
                error_message=f"DNS resolution failed: {e}"
            )
        except PermissionError:
            return ScanResult(
                port=port, 
                status=PortStatus.ERROR,
                error_message="Permission denied - try running with elevated privileges"
            )
        except OSError as e:
            if e.errno == 101:  # Network unreachable
                return ScanResult(
                    port=port,
                    status=PortStatus.ERROR,
                    error_message="Network unreachable"
                )
            elif e.errno == 113:  # No route to host
                return ScanResult(
                    port=port,
                    status=PortStatus.ERROR,
                    error_message="No route to host"
                )
            return ScanResult(
                port=port, 
                status=PortStatus.ERROR,
                error_message=f"OS error: {e}"
            )
        except Exception as e:
            return ScanResult(
                port=port, 
                status=PortStatus.ERROR,
                error_message=str(e)
            )
    
    def scan_ports(self, host: str, ports: List[int]) -> List[ScanResult]:
        """Scan multiple ports on the specified host using thread pool."""
        results = []
        
        # Validate host before scanning
        try:
            socket.gethostbyname(host)
        except socket.gaierror as e:
            # Return error results for all ports if host is invalid
            return [
                ScanResult(
                    port=port, 
                    status=PortStatus.ERROR,
                    error_message=f"Cannot resolve host '{host}': {e}"
                )
                for port in ports
            ]
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.config.threads) as executor:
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
                    results.append(ScanResult(
                        port=port, 
                        status=PortStatus.FILTERED,
                        error_message="Scan timed out"
                    ))
                except Exception as e:
                    port = future_to_port[future]
                    results.append(ScanResult(
                        port=port, 
                        status=PortStatus.ERROR,
                        error_message=str(e)
                    ))
        
        return sorted(results, key=lambda r: r.port)
    
    def scan_range(self, host: str, start_port: int, end_port: int) -> List[ScanResult]:
        """Scan a range of ports on the specified host."""
        ports = list(range(start_port, end_port + 1))
        return self.scan_ports(host, ports)
    
    def _get_service_name(self, port: int) -> Optional[str]:
        """Get the common service name for a port."""
        if port in self.COMMON_PORTS:
            return self.COMMON_PORTS[port]
        
        try:
            return socket.getservbyport(port)
        except (socket.error, OSError):
            return None
