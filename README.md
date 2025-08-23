# portscanner

A lightweight CLI tool that scans and reports open ports on local or remote hosts. Useful for debugging network services, security audits, or troubleshooting connectivity issues.

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/portscanner.git
cd portscanner

# Install dependencies
pip install -r requirements.txt

# Install the package
pip install -e .
```

## Usage

### Basic Scanning

```bash
# Scan a single port
portscanner 192.168.1.1 -p 80

# Scan a port range
portscanner 192.168.1.1 -p 1-1000

# Scan specific ports
portscanner 192.168.1.1 -p 22,80,443,8080

# Scan localhost
portscanner localhost -p 1-100
```

### Options

```bash
# Set timeout (default: 1 second)
portscanner 192.168.1.1 -p 1-100 -t 0.5

# Export results to JSON
portscanner 192.168.1.1 -p 1-1000 -o results.json

# Export results to plain text
portscanner 192.168.1.1 -p 1-1000 -o results.txt

# Show all ports (including closed)
portscanner 192.168.1.1 -p 1-100 --show-closed
```

### Output Colors

- 🟢 **Green**: Open port
- 🔴 **Red**: Closed port
- 🟡 **Yellow**: Filtered port (timeout)

## Examples

```bash
# Quick scan of common web ports
portscanner example.com -p 80,443,8080,8443

# Full scan with JSON export
portscanner 10.0.0.1 -p 1-65535 -t 0.3 -o full_scan.json
```

## License

MIT License