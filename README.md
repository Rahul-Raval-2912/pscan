# Multi-Mode Network Scanner

A learning-focused CLI network scanner that acts as a smart recon helper and Nmap wrapper, designed for computer engineering students interested in networks, cybersecurity, and penetration testing.

## Features

### 🔍 **Multiple Scan Modes**
- **TCP Connect Scan** (`-t`): Standard TCP connection attempts (like `nmap -sT`)
- **UDP Scan** (`-u`): UDP port probing with protocol-specific payloads
- **Full Scan** (`-f`): Comprehensive TCP (1-1000) + UDP scan with banner grabbing

### 📚 **Learning-Oriented Design**
- **Service Explanations** (`--explain`): Detailed info about each discovered service
- **Next Steps Suggestions**: Practical recommendations for further enumeration
- **Reason Codes** (`--reason`): Explains why each port is in its detected state
- **Educational Output**: Shows scan methodology and concepts

### 🎯 **Smart Profiles**
- **Web** (`--profile web`): Focus on web services (80, 443, 8080, etc.)
- **CTF** (`--profile ctf`): Broad scan for CTF environments
- **Internal** (`--profile internal`): Common internal network services
- **Common** (`--profile common`): Most frequently found services

### 🔧 **Advanced Features**
- **Nmap Integration** (`--nmap`): Automatic detailed scanning of discovered ports
- **Banner Grabbing**: Captures service banners for identification
- **Concurrent Scanning**: Multi-threaded for speed
- **Custom Port Lists**: Flexible port specification
- **Verbosity Levels**: Control output detail (`-v`, `-vv`)

## Installation

```bash
# Clone or download the scanner
cd /home/rahul9raval/Documents/port-scanning
chmod +x scanner.py

# Make sure you have Python 3 (usually pre-installed on Kali)
python3 --version

# Optional: Install Nmap for enhanced scanning
sudo apt update && sudo apt install nmap
```

## Usage Examples

### Basic Scans
```bash
# Simple TCP scan (default)
python3 scanner.py 192.168.1.1

# UDP scan
python3 scanner.py 192.168.1.1 -u

# Full comprehensive scan
python3 scanner.py 192.168.1.1 -f
```

### Learning Mode
```bash
# Get explanations and next steps for discovered services
python3 scanner.py 192.168.1.1 --explain --reason -v

# See why each port is in its state
python3 scanner.py 192.168.1.1 --reason
```

### Profile-Based Scanning
```bash
# Web application focus
python3 scanner.py 10.10.10.10 --profile web --explain

# CTF/Lab environment
python3 scanner.py 10.10.10.10 --profile ctf -v

# Internal network enumeration
python3 scanner.py 192.168.1.100 --profile internal --nmap
```

### Custom Port Scanning
```bash
# Specific ports
python3 scanner.py 192.168.1.1 --ports "22,80,443,3389"

# Port ranges
python3 scanner.py 192.168.1.1 --ports "1-1024"

# Mixed specification
python3 scanner.py 192.168.1.1 --ports "22,80,443,8000-8100"
```

### Advanced Usage
```bash
# Full scan with Nmap integration and explanations
python3 scanner.py 192.168.1.1 -f --explain --nmap -v

# Quick web scan with detailed Nmap follow-up
python3 scanner.py example.com --profile web --nmap --reason

# Custom timeout for slow networks
python3 scanner.py 192.168.1.1 --timeout 5.0 -v
```

## Command Line Options

| Option | Description |
|--------|-------------|
| `target` | IP address or hostname to scan |
| `-t, --tcp` | TCP scan mode (default) |
| `-u, --udp` | UDP scan mode |
| `-f, --full` | Full/advanced scan (TCP + UDP) |
| `-v, -vv` | Verbosity levels (1 or 2) |
| `--reason` | Show explanation for each port state |
| `--explain` | Show service info and next steps |
| `--nmap` | Run Nmap on discovered open ports |
| `--profile PROFILE` | Use predefined scan profile |
| `--ports PORTS` | Custom port specification |
| `--timeout SECONDS` | Per-port timeout (default: 3.0) |

## Scan Profiles

### Web Profile
- **Ports**: 80, 81, 443, 8080, 8443, 8000, 8888
- **Focus**: Web applications and HTTP services
- **Auto-Nmap**: Enabled

### CTF Profile  
- **Ports**: 1-1024 (TCP), common UDP ports
- **Focus**: Broad coverage for CTF environments
- **Auto-Nmap**: Disabled (for speed)

### Internal Profile
- **Ports**: Common internal services (SSH, SMB, RDP, databases)
- **Focus**: Enterprise network enumeration
- **Auto-Nmap**: Enabled

### Common Profile
- **Ports**: Most frequently encountered services
- **Focus**: Quick reconnaissance
- **Auto-Nmap**: Disabled

## Understanding the Output

### Port States
- **open**: Service is accepting connections
- **closed**: Port is reachable but no service listening
- **filtered**: Port appears blocked by firewall
- **open|filtered**: UDP port with no response (common)

### Reason Codes
- **TCP connect() succeeded**: Successful three-way handshake
- **Connection refused (RST received)**: Port closed, RST packet received
- **Connection timed out**: Likely filtered by firewall
- **UDP response received**: Service responded to probe

### Service Information
When using `--explain`, you'll see:
- **Service description**: What the service typically does
- **Next steps**: Practical enumeration suggestions
- **Security considerations**: Common vulnerabilities to check

## Learning Resources

### TCP vs UDP Scanning
- **TCP**: Reliable, connection-oriented. Easy to detect open/closed states.
- **UDP**: Connectionless, harder to scan. Many services don't respond to probes.

### Common Ports to Remember
- **22**: SSH (secure remote access)
- **80/443**: HTTP/HTTPS (web services)
- **21**: FTP (file transfer)
- **25**: SMTP (email)
- **53**: DNS (name resolution)
- **139/445**: SMB (Windows file sharing)
- **3389**: RDP (Windows remote desktop)

### Next Steps After Scanning
1. **Web Services (80, 443)**: Directory enumeration, vulnerability scanning
2. **SSH (22)**: Check for weak passwords, key-based auth
3. **SMB (139, 445)**: Share enumeration, null sessions
4. **Databases (3306, 5432)**: Connection attempts, credential testing

## Troubleshooting

### Permission Issues
```bash
# If you get permission errors
chmod +x scanner.py

# For raw socket operations (advanced UDP), you might need:
sudo python3 scanner.py target -u
```

### Slow Scans
```bash
# Reduce timeout for faster scanning
python3 scanner.py target --timeout 1.0

# Use profiles for focused scanning
python3 scanner.py target --profile web
```

### Nmap Not Found
```bash
# Install Nmap
sudo apt update && sudo apt install nmap

# Or scan without Nmap integration
python3 scanner.py target --explain --reason
```

## Educational Notes

### Why This Tool?
- **Learning**: Understand how port scanning actually works
- **Practical**: Real-world reconnaissance workflow
- **Safe**: Designed for lab environments and authorized testing
- **Extensible**: Easy to modify and add features

### Ethical Usage
- Only scan systems you own or have explicit permission to test
- Respect network policies and rate limits
- Use in lab environments for learning
- Always follow responsible disclosure for any vulnerabilities found

### Comparison with Nmap
- **This tool**: Educational, lightweight, Python-based
- **Nmap**: Production-grade, feature-rich, optimized
- **Best approach**: Learn with this tool, use Nmap for serious work

## Contributing

Feel free to extend this tool with:
- Additional service detection
- More scan techniques
- Better output formatting
- Integration with other tools
- Additional learning resources

## License

Educational use - modify and distribute freely for learning purposes.