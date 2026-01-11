"""Command-line interface for the port scanner."""

import argparse
import sys
from typing import List, Optional

from .scanner import PortScanner, PortStatus, ScanResult
from .config import ScanConfig, DEFAULT_TIMEOUT, MAX_THREADS
from .utils import format_results, parse_port_range, validate_host
from .exporter import export_results


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser."""
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="A lightweight CLI tool that scans and reports open ports on local or remote hosts",
        epilog="Examples:\n"
               "  portscanner localhost 80\n"
               "  portscanner 192.168.1.1 1-1000\n"
               "  portscanner example.com 22,80,443 --output results.json",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        "host",
        help="Target host (IP address or hostname)"
    )
    
    parser.add_argument(
        "ports",
        help="Port(s) to scan: single (80), range (1-100), or list (22,80,443)"
    )
    
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Timeout for each port scan in seconds (default: {DEFAULT_TIMEOUT})"
    )
    
    parser.add_argument(
        "--threads",
        type=int,
        default=MAX_THREADS,
        help=f"Number of concurrent threads (default: {MAX_THREADS})"
    )
    
    parser.add_argument(
        "-o", "--output",
        help="Output file path (supports .json and .txt extensions)"
    )
    
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show all ports including closed ones"
    )
    
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Only show open ports, minimal output"
    )
    
    return parser


def run_scan(args: argparse.Namespace) -> int:
    """Execute the port scan with given arguments."""
    # Validate host
    is_valid, error_msg = validate_host(args.host)
    if not is_valid:
        print(f"Error: {error_msg}", file=sys.stderr)
        return 1
    
    # Parse ports
    try:
        ports = parse_port_range(args.ports)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    
    # Create configuration
    config = ScanConfig(
        timeout=args.timeout,
        threads=args.threads
    )
    
    # Initialize scanner
    scanner = PortScanner(config)
    
    if not args.quiet:
        print(f"Scanning {args.host} ({len(ports)} ports)...")
    
    # Perform scan
    try:
        results = scanner.scan_ports(args.host, ports)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return 130
    except Exception as e:
        print(f"Error during scan: {e}", file=sys.stderr)
        return 1
    
    # Check for critical errors (all ports returned errors)
    error_results = [r for r in results if r.status == PortStatus.ERROR]
    if error_results and len(error_results) == len(results):
        # All scans failed - likely a host issue
        print(f"Error: Unable to scan host '{args.host}'", file=sys.stderr)
        if error_results[0].error_message:
            print(f"Reason: {error_results[0].error_message}", file=sys.stderr)
        return 1
    
    # Format and display results
    use_color = not args.no_color and sys.stdout.isatty()
    output = format_results(
        results, 
        host=args.host,
        use_color=use_color,
        verbose=args.verbose,
        quiet=args.quiet
    )
    print(output)
    
    # Export if requested
    if args.output:
        try:
            export_results(results, args.output, host=args.host)
            if not args.quiet:
                print(f"\nResults exported to {args.output}")
        except ValueError as e:
            print(f"Export error: {e}", file=sys.stderr)
            return 1
        except IOError as e:
            print(f"Error writing to file: {e}", file=sys.stderr)
            return 1
    
    return 0


def main() -> int:
    """Main entry point for the CLI."""
    parser = create_parser()
    args = parser.parse_args()
    
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
