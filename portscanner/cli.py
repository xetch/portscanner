"""Command-line interface for the port scanner."""

import argparse
import sys
from typing import Optional

from portscanner.config import DEFAULT_TIMEOUT, DEFAULT_PORTS
from portscanner.scanner import PortScanner
from portscanner.utils import format_results, parse_ports
from portscanner.exporter import Exporter


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser."""
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="A lightweight CLI tool that scans and reports open ports on local or remote hosts",
        epilog="Example: portscanner -H 192.168.1.1 -p 22,80,443"
    )
    
    parser.add_argument(
        "-H", "--host",
        type=str,
        default="localhost",
        help="Target host to scan (default: localhost)"
    )
    
    parser.add_argument(
        "-p", "--ports",
        type=str,
        default=DEFAULT_PORTS,
        help="Ports to scan. Can be single port, comma-separated, or range (e.g., 22,80,443 or 1-1024)"
    )
    
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Connection timeout in seconds (default: {DEFAULT_TIMEOUT})"
    )
    
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )
    
    parser.add_argument(
        "-o", "--output",
        type=str,
        help="Export results to file (specify path)"
    )
    
    parser.add_argument(
        "-f", "--format",
        type=str,
        choices=["json", "text"],
        default="json",
        help="Output format for export (default: json)"
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )
    
    return parser


def main(args: Optional[list] = None) -> int:
    """Main entry point for the CLI.
    
    Args:
        args: Command line arguments (defaults to sys.argv if None)
        
    Returns:
        Exit code (0 for success, non-zero for errors)
    """
    parser = create_parser()
    parsed_args = parser.parse_args(args)
    
    try:
        ports = parse_ports(parsed_args.ports)
    except ValueError as e:
        print(f"Error parsing ports: {e}", file=sys.stderr)
        return 1
    
    if parsed_args.verbose:
        print(f"Scanning {parsed_args.host} on {len(ports)} port(s)...")
    
    scanner = PortScanner(
        host=parsed_args.host,
        timeout=parsed_args.timeout
    )
    
    try:
        results = scanner.scan_ports(ports)
    except Exception as e:
        print(f"Error during scan: {e}", file=sys.stderr)
        return 1
    
    # Display results
    use_color = not parsed_args.no_color
    output = format_results(results, use_color=use_color)
    print(output)
    
    # Export if requested
    if parsed_args.output:
        try:
            exporter = Exporter(results, parsed_args.host)
            output_path = exporter.export(parsed_args.output, parsed_args.format)
            print(f"\nResults exported to: {output_path}")
        except Exception as e:
            print(f"Error exporting results: {e}", file=sys.stderr)
            return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
