"""Utility functions for port scanner."""

from typing import List, Tuple


def validate_port(port: int) -> bool:
    """Validate that a port number is within valid range.
    
    Args:
        port: Port number to validate
        
    Returns:
        True if port is valid, False otherwise
    """
    return 1 <= port <= 65535


def parse_port_range(port_range: str) -> List[int]:
    """Parse a port range string into a list of ports.
    
    Args:
        port_range: Port range string (e.g., '80', '80-100', '22,80,443')
        
    Returns:
        List of port numbers
        
    Raises:
        ValueError: If port range format is invalid or ports are out of range
    """
    ports = []
    
    # Handle comma-separated values
    parts = port_range.split(',')
    
    for part in parts:
        part = part.strip()
        
        if '-' in part:
            # Handle range (e.g., '80-100')
            try:
                start, end = part.split('-', 1)
                start_port = int(start.strip())
                end_port = int(end.strip())
            except ValueError:
                raise ValueError(f"Invalid port range format: {part}")
            
            if not validate_port(start_port) or not validate_port(end_port):
                raise ValueError(f"Port numbers must be between 1 and 65535: {part}")
            
            if start_port > end_port:
                raise ValueError(f"Invalid range: start port greater than end port: {part}")
            
            ports.extend(range(start_port, end_port + 1))
        else:
            # Handle single port
            try:
                port = int(part)
            except ValueError:
                raise ValueError(f"Invalid port number: {part}")
            
            if not validate_port(port):
                raise ValueError(f"Port number must be between 1 and 65535: {port}")
            
            ports.append(port)
    
    # Remove duplicates and sort
    return sorted(set(ports))


def format_duration(seconds: float) -> str:
    """Format a duration in seconds to a human-readable string.
    
    Args:
        seconds: Duration in seconds
        
    Returns:
        Formatted duration string
    """
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    elif seconds < 60:
        return f"{seconds:.2f}s"
    else:
        minutes = int(seconds // 60)
        remaining_seconds = seconds % 60
        return f"{minutes}m {remaining_seconds:.1f}s"


def get_common_ports() -> List[int]:
    """Return a list of commonly scanned ports.
    
    Returns:
        List of common port numbers
    """
    return [
        20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
        443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443
    ]
