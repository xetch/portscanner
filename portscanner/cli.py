"""Command-line interface for the port scanner."""

import argparse
import sys
from typing import List, Optional

from .scanner import PortScanner, PortStatus
from .config import ScanConfig
from .utils import parse_ports, format_results, ColorOutput
from .exporter import ResultExporter, ExportFormat


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser."""
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="A lightweight CLI tool for scanning ports on hosts",
        epilog="Examples: portscanner localhost 80,443 | portscanner 192.168.1.1 1-1000"
    )

    parser.add_argument(
        "host",
        help="Target host to scan (IP address or hostname)"
    )

    parser.add_argument(
        "ports",
        help="Ports to scan (e.g., 80 | 80,443,8080 | 1-1000)"
    )

    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Timeout for each port scan in seconds (default: 1.0)"
    )

    parser.add_argument(
        "--threads",
        type=int,
        default=100,
        help="Maximum number of concurrent threads (default: 100)"
    )

    parser.add_argument(
        "-o", "--output",
        help="Output file path for results"
    )

    parser.add_argument(
        "-f", "--format",
        choices=["json", "text"],
        default="text",
        help="Output format (default: text)"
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
        help="Suppress non-essential output"
    )

    return parser


def run_scan(args: argparse.Namespace) -> int:
    """Execute the port scan based on parsed arguments."""
    color = ColorOutput(enabled=not args.no_color)

    # Parse ports
    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(color.error(f"Error parsing ports: {e}"))
        return 1

    if not ports:
        print(color.error("No valid ports specified"))
        return 1

    # Configure scanner
    config = ScanConfig(
        timeout=args.timeout,
        max_threads=args.threads
    )
    scanner = PortScanner(config)

    # Print scan info
    if not args.quiet:
        print(f"\nScanning {color.highlight(args.host)} ({len(ports)} ports)...\n")

    # Perform scan
    try:
        results = scanner.scan_ports(args.host, ports)
    except KeyboardInterrupt:
        print(color.warning("\nScan interrupted by user"))
        return 130
    except Exception as e:
        print(color.error(f"Scan failed: {e}"))
        return 1

    # Check for critical errors (like unresolvable host)
    error_results = [r for r in results if r.status == PortStatus.ERROR]
    if error_results and all(r.status == PortStatus.ERROR for r in results):
        # All ports returned errors - likely a host issue
        first_error = error_results[0]
        print(color.error(f"Error: {first_error.error_message}"))
        return 1

    # Filter results if not verbose
    display_results = results
    if not args.verbose:
        display_results = [
            r for r in results 
            if r.status in (PortStatus.OPEN, PortStatus.FILTERED, PortStatus.ERROR)
        ]

    # Format and display results
    if not args.quiet:
        output = format_results(display_results, color)
        print(output)

        # Summary
        open_count = sum(1 for r in results if r.status == PortStatus.OPEN)
        filtered_count = sum(1 for r in results if r.status == PortStatus.FILTERED)
        error_count = sum(1 for r in results if r.status == PortStatus.ERROR)
        
        print(f"\nScan complete: {open_count} open, {filtered_count} filtered", end="")
        if error_count > 0:
            print(f", {error_count} errors", end="")
        print(f" (out of {len(ports)} scanned)\n")

    # Export if requested
    if args.output:
        export_format = ExportFormat.JSON if args.format == "json" else ExportFormat.TEXT
        exporter = ResultExporter()
        
        try:
            exporter.export(results, args.output, export_format, args.host)
            if not args.quiet:
                print(f"Results saved to {args.output}")
        except IOError as e:
            print(color.error(f"Failed to save results: {e}"))
            return 1
        except PermissionError:
            print(color.error(f"Permission denied: Cannot write to {args.output}"))
            return 1

    return 0


def main() -> int:
    """Main entry point for the CLI."""
    parser = create_parser()
    args = parser.parse_args()

    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
