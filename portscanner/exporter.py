"""Export functionality for port scan results."""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any

from portscanner.scanner import PortResult


class Exporter:
    """Handles exporting scan results to various formats."""
    
    def __init__(self, results: List[PortResult], host: str):
        self.results = results
        self.host = host
        self.timestamp = datetime.now().isoformat()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert results to a dictionary format."""
        return {
            "host": self.host,
            "timestamp": self.timestamp,
            "total_scanned": len(self.results),
            "open_ports": len([r for r in self.results if r.status == "open"]),
            "closed_ports": len([r for r in self.results if r.status == "closed"]),
            "filtered_ports": len([r for r in self.results if r.status == "filtered"]),
            "results": [
                {
                    "port": r.port,
                    "status": r.status,
                    "service": r.service
                }
                for r in self.results
            ]
        }
    
    def export_json(self, filepath: str) -> str:
        """Export results to a JSON file.
        
        Args:
            filepath: Path to the output file.
            
        Returns:
            The absolute path to the created file.
        """
        path = Path(filepath)
        if not path.suffix:
            path = path.with_suffix('.json')
        
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(self.to_dict(), f, indent=2)
        
        return str(path.absolute())
    
    def export_text(self, filepath: str) -> str:
        """Export results to a plain text file.
        
        Args:
            filepath: Path to the output file.
            
        Returns:
            The absolute path to the created file.
        """
        path = Path(filepath)
        if not path.suffix:
            path = path.with_suffix('.txt')
        
        path.parent.mkdir(parents=True, exist_ok=True)
        
        lines = [
            f"Port Scan Report",
            f"="*50,
            f"Host: {self.host}",
            f"Scan Time: {self.timestamp}",
            f"",
            f"Summary:",
            f"  Total ports scanned: {len(self.results)}",
            f"  Open: {len([r for r in self.results if r.status == 'open'])}",
            f"  Closed: {len([r for r in self.results if r.status == 'closed'])}",
            f"  Filtered: {len([r for r in self.results if r.status == 'filtered'])}",
            f"",
            f"Detailed Results:",
            f"-"*50,
        ]
        
        for result in self.results:
            service_info = f" ({result.service})" if result.service != "unknown" else ""
            lines.append(f"  Port {result.port:5d}: {result.status:10s}{service_info}")
        
        lines.append(f"-"*50)
        lines.append(f"End of Report")
        
        with open(path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        
        return str(path.absolute())
    
    def export(self, filepath: str, format: str = "json") -> str:
        """Export results to the specified format.
        
        Args:
            filepath: Path to the output file.
            format: Export format ('json' or 'text').
            
        Returns:
            The absolute path to the created file.
            
        Raises:
            ValueError: If format is not supported.
        """
        if format == "json":
            return self.export_json(filepath)
        elif format == "text":
            return self.export_text(filepath)
        else:
            raise ValueError(f"Unsupported export format: {format}. Use 'json' or 'text'.")
