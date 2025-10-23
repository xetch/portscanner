"""Core port scanning functionality."""

import socket
import concurrent.futures
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Callable

from .config import DEFAULT_TIMEOUT, DEFAULT_THREADS
from .utils import validate_port


class PortStatus(Enum):
    """Enum representing possible port states."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class ScanResult:
    """Result of scanning a single port."""
    port: int
    status: PortStatus
    service: Optional[str] = None
    banner: Optional[str] = None


class PortScanner:
    """A class for scanning ports on a target host."""
    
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
            threads: Number of concurrent threads for scanning
        """
        self.host = host
        self.timeout = timeout
        self.threads = threads
        self._resolved_ip: Optional[str] = None
    
    def resolve_host(self) -> str:
        """Resolve the hostname to an IP address.
        
        Returns:
            Resolved IP address
            
        Raises:
            socket.gaierror: If hostname cannot be resolved
        """
        if self._resolved_ip is None:
            self._resolved_ip = socket.gethostbyname(self.host)
        return self._resolved_ip
    
    def _scan_single_port(self, port: int) -> ScanResult:
        """Scan a single port on the target host.
        
        Args:
            port: Port number to scan
            
        Returns:
            ScanResult with port status and optional service info
        """
        if not validate_port(port):
            raise ValueError(f"Invalid port number: {port}")
        
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.host, port))
                
                if result == 0:
                    service = self._get_service_name(port)
                    banner = self._grab_banner(sock, port)
                    return ScanResult(
                        port=port,
                        status=PortStatus.OPEN,
                        service=service,
                        banner=banner
                    )
                else:
                    return ScanResult(port=port, status=PortStatus.CLOSED)
                    
        except socket.timeout:
            return ScanResult(port=port, status=PortStatus.FILTERED)
        except OSError:
            return ScanResult(port=port, status=PortStatus.FILTERED)
    
    def _get_service_name(self, port: int) -> Optional[str]:
        """Get the common service name for a port.
        
        Args:
            port: Port number
            
        Returns:
            Service name if known, None otherwise
        """
        try:
            return socket.getservbyport(port)
        except OSError:
            return None
    
    def _grab_banner(self, sock: socket.socket, port: int) -> Optional[str]:
        """Attempt to grab a service banner from an open port.
        
        Args:
            sock: Connected socket
            port: Port number
            
        Returns:
            Banner string if available, None otherwise
        """
        try:
            sock.settimeout(1.0)
            sock.send(b'\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner if banner else None
        except (socket.timeout, OSError, UnicodeDecodeError):
            return None
    
    def scan(
        self,
        ports: List[int],
        progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> List[ScanResult]:
        """Scan multiple ports concurrently.
        
        Args:
            ports: List of ports to scan
            progress_callback: Optional callback(completed, total) for progress updates
            
        Returns:
            List of ScanResult objects
        """
        results = []
        total = len(ports)
        completed = 0
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {
                executor.submit(self._scan_single_port, port): port
                for port in ports
            }
            
            for future in concurrent.futures.as_completed(future_to_port):
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    port = future_to_port[future]
                    results.append(ScanResult(port=port, status=PortStatus.FILTERED))
                
                completed += 1
                if progress_callback:
                    progress_callback(completed, total)
        
        # Sort results by port number
        results.sort(key=lambda r: r.port)
        return results
    
    def scan_range(self, start_port: int, end_port: int) -> List[ScanResult]:
        """Scan a range of ports.
        
        Args:
            start_port: Starting port number
            end_port: Ending port number (inclusive)
            
        Returns:
            List of ScanResult objects
        """
        ports = list(range(start_port, end_port + 1))
        return self.scan(ports)
