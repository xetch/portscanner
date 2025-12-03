"""Export functionality for port scan results.

This module provides the Exporter class for saving scan results
to various file formats including JSON and plain text.
"""

import json
from datetime import datetime
from typing import List, Dict
from pathlib import Path


class Exporter:
    """Export port scan results to various file formats.
    
    Supports exporting to JSON format for machine-readable output
    or plain text for human-readable reports.
    
    Attributes:
        results (List[Dict]): The scan results to export.
        host (str): The scanned host (included in export metadata).
    
    Example:
        >>> results = [{'port': 80, 'status': 'open', 'service': 'http'}]
        >>> exporter = Exporter(results, 'localhost')
        >>> exporter.to_json('scan_results.json')
        >>> exporter.to_text('scan_results.txt')
    """
    
    def __init__(self, results: List[Dict], host: str):
        """Initialize the Exporter with scan results.
        
        Args:
            results: List of port scan result dictionaries.
            host: The hostname or IP that was scanned.
        """
        self.results = results
        self.host = host
        self.timestamp = datetime.now().isoformat()
    
    def to_json(self, filepath: str) -> None:
        """Export results to a JSON file.
        
        Creates a JSON file containing scan metadata and results.
        The output includes timestamp, host, and all scan results.
        
        Args:
            filepath: Path to the output JSON file.
        
        Raises:
            IOError: If the file cannot be written.
        
        Example:
            >>> exporter.to_json('results.json')
            # Creates file with structure:
            # {
            #   "timestamp": "2024-01-15T10:30:00",
            #   "host": "localhost",
            #   "results": [...]
            # }
        """
        data = {
            'timestamp': self.timestamp,
            'host': self.host,
            'total_ports_scanned': len(self.results),
            'open_ports': len([r for r in self.results if r['status'] == 'open']),
            'results': self.results
        }
        
        path = Path(filepath)
        with open(path, 'w') as f:
            json.dump(data, f, indent=2)
    
    def to_text(self, filepath: str) -> None:
        """Export results to a plain text file.
        
        Creates a human-readable text report of the scan results.
        
        Args:
            filepath: Path to the output text file.
        
        Raises:
            IOError: If the file cannot be written.
        
        Example:
            >>> exporter.to_text('results.txt')
            # Creates formatted text report
        """
        path = Path(filepath)
        
        lines = [
            f"Port Scan Report",
            f"=" * 50,
            f"Host: {self.host}",
            f"Timestamp: {self.timestamp}",
            f"Total ports scanned: {len(self.results)}",
            f"=" * 50,
            "",
            f"{'PORT':<10} {'STATUS':<12} {'SERVICE':<20}",
            f"-" * 42
        ]
        
        for result in self.results:
            service = result.get('service') or 'unknown'
            lines.append(
                f"{result['port']:<10} {result['status']:<12} {service:<20}"
            )
        
        lines.append("")
        lines.append(f"=" * 50)
        open_count = len([r for r in self.results if r['status'] == 'open'])
        lines.append(f"Open ports found: {open_count}")
        
        with open(path, 'w') as f:
            f.write('\n'.join(lines))
    
    def get_summary(self) -> Dict:
        """Get a summary of the scan results.
        
        Returns:
            A dictionary containing scan statistics including
            total ports scanned and counts by status.
        
        Example:
            >>> summary = exporter.get_summary()
            >>> print(summary['open'])
            3
        """
        summary = {
            'host': self.host,
            'timestamp': self.timestamp,
            'total': len(self.results),
            'open': 0,
            'closed': 0,
            'filtered': 0
        }
        
        for result in self.results:
            status = result['status']
            if status in summary:
                summary[status] += 1
        
        return summary
