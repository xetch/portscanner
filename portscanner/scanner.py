"""Core port scanning functionality."""

import socket
import concurrent.futures
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Tuple

from portscanner.config import DEFAULT_TIMEOUT, DEFAULT_THREADS


class PortStatus(Enum):
    """Status of a scanned port."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class ScanResult:
    """Result of scanning a single port."""
    port: int
    status: PortStatus
    service: Optional[str] = None
    
    def __str__(self) -> str:
        service_info = f" ({self.service})" if self.service else ""
        return f"Port {self.port}: {self.status.value}{service_info}"


class PortScanner:
    """TCP port scanner for checking open ports on hosts."""
    
    def __init__(
        self,
        host: str,
        timeout: float = DEFAULT_TIMEOUT,
        threads: int = DEFAULT_THREADS
    ):
        """Initialize the port scanner.
        
        Args:
            host: Target hostname or IP address
            timeout: Connection timeout in seconds
            threads: Number of concurrent scanning threads
        """
        self.host = host
        self.timeout = timeout
        self.threads = threads
        self._resolved_ip: Optional[str] = None
    
    def resolve_host(self) -> str:
        """Resolve hostname to IP address.
        
        Returns:
            Resolved IP address
            
        Raises:
            socket.gaierror: If hostname cannot be resolved
        """
        if self._resolved_ip is None:
            self._resolved_ip = socket.gethostbyname(self.host)
        return self._resolved_ip
    
    def scan_port(self, port: int) -> ScanResult:
        """Scan a single port on the target host.
        
        Args:
            port: Port number to scan (1-65535)
            
        Returns:
            ScanResult with port status
        """
        if not 1 <= port <= 65535:
            raise ValueError(f"Port must be between 1 and 65535, got {port}")
        
        try:
            ip = self.resolve_host()
        except socket.gaierror:
            return ScanResult(port=port, status=PortStatus.FILTERED)
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        
        try:
            result = sock.connect_ex((ip, port))
            if result == 0:
                service = self._get_service_name(port)
                return ScanResult(port=port, status=PortStatus.OPEN, service=service)
            else:
                return ScanResult(port=port, status=PortStatus.CLOSED)
        except socket.timeout:
            return ScanResult(port=port, status=PortStatus.FILTERED)
        except socket.error:
            return ScanResult(port=port, status=PortStatus.FILTERED)
        finally:
            sock.close()
    
    def scan_ports(self, ports: List[int]) -> List[ScanResult]:
        """Scan multiple ports concurrently.
        
        Args:
            ports: List of port numbers to scan
            
        Returns:
            List of ScanResult objects sorted by port number
        """
        results = []
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {
                executor.submit(self.scan_port, port): port
                for port in ports
            }
            
            for future in concurrent.futures.as_completed(future_to_port):
                try:
                    result = future.result()
                    results.append(result)
                except Exception:
                    port = future_to_port[future]
                    results.append(ScanResult(port=port, status=PortStatus.FILTERED))
        
        return sorted(results, key=lambda r: r.port)
    
    def scan_range(self, start_port: int, end_port: int) -> List[ScanResult]:
        """Scan a range of ports.
        
        Args:
            start_port: First port in range (inclusive)
            end_port: Last port in range (inclusive)
            
        Returns:
            List of ScanResult objects
        """
        if start_port > end_port:
            start_port, end_port = end_port, start_port
        
        ports = list(range(start_port, end_port + 1))
        return self.scan_ports(ports)
    
    @staticmethod
    def _get_service_name(port: int) -> Optional[str]:
        """Get the common service name for a port.
        
        Args:
            port: Port number
            
        Returns:
            Service name or None if unknown
        """
        try:
            return socket.getservbyport(port, 'tcp')
        except (socket.error, OSError):
            return None
