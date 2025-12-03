"""Port scanning functionality for the portscanner package.

This module provides the PortScanner class which handles all port scanning
operations including single port scans and range scans.
"""

import socket
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from portscanner.config import DEFAULT_TIMEOUT, DEFAULT_THREADS
from portscanner.utils import colorize, PortStatus


class PortScanner:
    """A class for scanning ports on a target host.
    
    This scanner supports single port scanning, range scanning, and
    concurrent scanning for improved performance.
    
    Attributes:
        host (str): The target hostname or IP address.
        timeout (float): Connection timeout in seconds.
        threads (int): Number of concurrent threads for scanning.
    
    Example:
        >>> scanner = PortScanner('localhost', timeout=1.0)
        >>> result = scanner.scan_port(80)
        >>> print(result['status'])
        'open'
        
        >>> results = scanner.scan_range(80, 100)
        >>> open_ports = [r for r in results if r['status'] == 'open']
    """
    
    def __init__(self, host: str, timeout: float = DEFAULT_TIMEOUT, 
                 threads: int = DEFAULT_THREADS):
        """Initialize the PortScanner.
        
        Args:
            host: Target hostname or IP address to scan.
            timeout: Connection timeout in seconds. Defaults to 1.0.
            threads: Number of concurrent threads. Defaults to 100.
        
        Raises:
            ValueError: If host is empty or timeout/threads are invalid.
        """
        if not host:
            raise ValueError("Host cannot be empty")
        if timeout <= 0:
            raise ValueError("Timeout must be positive")
        if threads <= 0:
            raise ValueError("Thread count must be positive")
            
        self.host = host
        self.timeout = timeout
        self.threads = threads
    
    def scan_port(self, port: int) -> Dict:
        """Scan a single port on the target host.
        
        Attempts to establish a TCP connection to determine if the port
        is open, closed, or filtered.
        
        Args:
            port: The port number to scan (1-65535).
        
        Returns:
            A dictionary containing:
                - port (int): The scanned port number
                - status (str): 'open', 'closed', or 'filtered'
                - service (str): Known service name if available
        
        Example:
            >>> scanner = PortScanner('localhost')
            >>> result = scanner.scan_port(22)
            >>> result
            {'port': 22, 'status': 'open', 'service': 'ssh'}
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.host, port))
            sock.close()
            
            if result == 0:
                status = PortStatus.OPEN
            else:
                status = PortStatus.CLOSED
        except socket.timeout:
            status = PortStatus.FILTERED
        except socket.error:
            status = PortStatus.FILTERED
        
        service = self._get_service_name(port)
        
        return {
            'port': port,
            'status': status,
            'service': service
        }
    
    def scan_range(self, start_port: int, end_port: int) -> List[Dict]:
        """Scan a range of ports concurrently.
        
        Uses thread pool for concurrent scanning to improve performance
        when scanning multiple ports.
        
        Args:
            start_port: The first port in the range (inclusive).
            end_port: The last port in the range (inclusive).
        
        Returns:
            A list of dictionaries, each containing port scan results.
            Results are sorted by port number.
        
        Raises:
            ValueError: If port range is invalid.
        
        Example:
            >>> scanner = PortScanner('localhost')
            >>> results = scanner.scan_range(80, 85)
            >>> len(results)
            6
        """
        if start_port > end_port:
            raise ValueError("Start port must be <= end port")
        if start_port < 1 or end_port > 65535:
            raise ValueError("Ports must be in range 1-65535")
        
        results = []
        ports = range(start_port, end_port + 1)
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_port, port): port 
                      for port in ports}
            
            for future in as_completed(futures):
                results.append(future.result())
        
        return sorted(results, key=lambda x: x['port'])
    
    def scan_ports(self, *ports: int) -> List[Dict]:
        """Scan specific ports.
        
        Args:
            *ports: Variable number of port numbers to scan.
        
        Returns:
            A list of scan results for each specified port.
        
        Example:
            >>> scanner = PortScanner('localhost')
            >>> results = scanner.scan_ports(22, 80, 443)
        """
        results = []
        for port in ports:
            results.append(self.scan_port(port))
        return results
    
    def _get_service_name(self, port: int) -> Optional[str]:
        """Get the common service name for a port.
        
        Args:
            port: The port number to look up.
        
        Returns:
            The service name if known, None otherwise.
        """
        try:
            return socket.getservbyport(port)
        except OSError:
            return None
