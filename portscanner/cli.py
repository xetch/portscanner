#!/usr/bin/env python3
"""Port scanner CLI - A lightweight tool for scanning open ports."""

import argparse
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

from colorama import Fore, Style, init

# Initialize colorama for cross-platform color support
init(autoreset=True)


@dataclass
class PortResult:
    """Represents the scan result for a single port."""
    port: int
    status: str  # 'open', 'closed', 'filtered'
    service: Optional[str] = None


def get_service_name(port: int) -> Optional[str]:
    """Attempt to get the service name for a port."""
    try:
        return socket.getservbyport(port)
    except OSError:
        return None


def scan_port(host: str, port: int, timeout: float) -> PortResult:
    """Scan a single port on the target host."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        
        if result == 0:
            service = get_service_name(port)
            return PortResult(port=port, status='open', service=service)
        else:
            return PortResult(port=port, status='closed')
    except socket.timeout:
        return PortResult(port=port, status='filtered')
    except socket.error:
        return PortResult(port=port, status='closed')


def parse_ports(port_string: str) -> List[int]:
    """Parse port specification into a list of ports.
    
    Supports formats: '80', '80,443', '1-100', '22,80,443,8000-8080'
    """
    ports = []
    for part in port_string.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-', 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def format_result(result: PortResult, show_closed: bool = False) -> Optional[str]:
    """Format a port result with colors."""
    if result.status == 'open':
        service_str = f" ({result.service})" if result.service else ""
        return f"{Fore.GREEN}[OPEN]{Style.RESET_ALL}     Port {result.port}{service_str}"
    elif result.status == 'filtered':
        return f"{Fore.YELLOW}[FILTERED]{Style.RESET_ALL} Port {result.port}"
    elif show_closed:
        return f"{Fore.RED}[CLOSED]{Style.RESET_ALL}   Port {result.port}"
    return None


def scan_host(host: str, ports: List[int], timeout: float, threads: int = 100) -> List[PortResult]:
    """Scan multiple ports on a host using thread pool."""
    results = []
    
    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        future_to_port = {
            executor.submit(scan_port, host, port, timeout): port
            for port in ports
        }
        
        for future in as_completed(future_to_port):
            result = future.result()
            results.append(result)
    
    return sorted(results, key=lambda r: r.port)


def export_results(results: List[PortResult], host: str, output_file: str):
    """Export scan results to a file (JSON or plain text)."""
    if output_file.endswith('.json'):
        data = {
            'host': host,
            'scan_time': datetime.now().isoformat(),
            'results': [
                {'port': r.port, 'status': r.status, 'service': r.service}
                for r in results
            ]
        }
        with open(output_file, 'w') as f:
            json.dump(data, f, indent=2)
    else:
        with open(output_file, 'w') as f:
            f.write(f"Port Scan Results for {host}\n")
            f.write(f"Scan Time: {datetime.now().isoformat()}\n")
            f.write("=" * 50 + "\n\n")
            for result in results:
                service_str = f" ({result.service})" if result.service else ""
                f.write(f"Port {result.port}: {result.status.upper()}{service_str}\n")
    
    print(f"\n{Fore.CYAN}Results exported to: {output_file}{Style.RESET_ALL}")


def resolve_host(host: str) -> Optional[str]:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def main():
    """Main entry point for the port scanner CLI."""
    parser = argparse.ArgumentParser(
        description='Scan ports on a target host',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  portscanner 192.168.1.1 -p 80
  portscanner example.com -p 1-1000
  portscanner localhost -p 22,80,443,8080 -o results.json
        """
    )
    parser.add_argument('host', help='Target host (IP address or hostname)')
    parser.add_argument('-p', '--ports', required=True,
                        help='Port(s) to scan (e.g., 80, 1-100, 22,80,443)')
    parser.add_argument('-t', '--timeout', type=float, default=1.0,
                        help='Timeout in seconds (default: 1.0)')
    parser.add_argument('-o', '--output', help='Export results to file (.json or .txt)')
    parser.add_argument('--show-closed', action='store_true',
                        help='Show closed ports in output')
    parser.add_argument('--threads', type=int, default=100,
                        help='Number of threads (default: 100)')
    
    args = parser.parse_args()
    
    # Resolve hostname
    ip_address = resolve_host(args.host)
    if not ip_address:
        print(f"{Fore.RED}Error: Could not resolve host '{args.host}'{Style.RESET_ALL}")
        sys.exit(1)
    
    # Parse ports
    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"{Fore.RED}Error: Invalid port specification: {e}{Style.RESET_ALL}")
        sys.exit(1)
    
    if not ports:
        print(f"{Fore.RED}Error: No valid ports specified{Style.RESET_ALL}")
        sys.exit(1)
    
    # Print scan info
    print(f"\n{Fore.CYAN}Scanning {args.host} ({ip_address}){Style.RESET_ALL}")
    print(f"Ports: {len(ports)} | Timeout: {args.timeout}s\n")
    print("-" * 40)
    
    # Perform scan
    results = scan_host(ip_address, ports, args.timeout, args.threads)
    
    # Display results
    open_count = 0
    for result in results:
        formatted = format_result(result, args.show_closed)
        if formatted:
            print(formatted)
        if result.status == 'open':
            open_count += 1
    
    print("-" * 40)
    print(f"\nScan complete: {Fore.GREEN}{open_count} open{Style.RESET_ALL} / {len(ports)} scanned")
    
    # Export if requested
    if args.output:
        export_results(results, args.host, args.output)


if __name__ == '__main__':
    main()
