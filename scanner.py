#!/usr/bin/env python3
"""
Multi-mode Network Scanner - Smart Recon Helper and Nmap Wrapper
A learning-focused CLI tool for network reconnaissance and port scanning.
"""

import argparse
import socket
import subprocess
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Knowledge base for port explanations and next steps
PORT_KB = {
    21: {
        "service": "FTP",
        "explain": "File Transfer Protocol, often misconfigured or anonymous.",
        "next": [
            "Try anonymous login if allowed in your environment.",
            "Check for sensitive files and misconfigurations."
        ]
    },
    22: {
        "service": "SSH",
        "explain": "Secure remote shell used for administration.",
        "next": [
            "Try ssh user@target if you have valid credentials.",
            "In labs, test for weak passwords with tools like Hydra/Medusa."
        ]
    },
    23: {
        "service": "Telnet",
        "explain": "Unencrypted remote terminal access (legacy).",
        "next": [
            "Try connecting with telnet command.",
            "Look for default credentials or weak passwords."
        ]
    },
    25: {
        "service": "SMTP",
        "explain": "Simple Mail Transfer Protocol for email.",
        "next": [
            "Check for open relay or user enumeration.",
            "Try VRFY/EXPN commands for user discovery."
        ]
    },
    53: {
        "service": "DNS",
        "explain": "Domain Name System; resolves hostnames to IPs.",
        "next": [
            "Use dig/host to query records.",
            "In lab scenarios, attempt zone transfers."
        ]
    },
    80: {
        "service": "HTTP",
        "explain": "Unencrypted web service; often hosts web applications.",
        "next": [
            "Open in a browser and look for login pages or admin panels.",
            "Run content discovery tools (dirsearch, gobuster, feroxbuster)."
        ]
    },
    110: {
        "service": "POP3",
        "explain": "Post Office Protocol for email retrieval.",
        "next": [
            "Try connecting and check for authentication methods.",
            "Look for weak credentials in lab environments."
        ]
    },
    139: {
        "service": "NetBIOS",
        "explain": "NetBIOS Session Service for Windows file sharing.",
        "next": [
            "Use smbclient to enumerate shares.",
            "Check for null sessions and anonymous access."
        ]
    },
    143: {
        "service": "IMAP",
        "explain": "Internet Message Access Protocol for email.",
        "next": [
            "Try connecting and check capabilities.",
            "Look for authentication bypass or weak passwords."
        ]
    },
    443: {
        "service": "HTTPS",
        "explain": "Encrypted web service over TLS/SSL.",
        "next": [
            "Inspect certificate (CN/SAN) for extra domains or hostnames.",
            "Check security headers and TLS configuration."
        ]
    },
    445: {
        "service": "SMB",
        "explain": "Server Message Block for Windows file sharing.",
        "next": [
            "Use smbclient or enum4linux for enumeration.",
            "Check for anonymous access and vulnerable versions."
        ]
    },
    993: {
        "service": "IMAPS",
        "explain": "IMAP over SSL/TLS for secure email access.",
        "next": [
            "Check certificate and encryption strength.",
            "Test authentication methods."
        ]
    },
    995: {
        "service": "POP3S",
        "explain": "POP3 over SSL/TLS for secure email retrieval.",
        "next": [
            "Verify certificate validity.",
            "Test for weak authentication."
        ]
    },
    3306: {
        "service": "MySQL",
        "explain": "Database server commonly used by web apps.",
        "next": [
            "Look for DB credentials in config files of web apps.",
            "In labs, check for weak DB passwords."
        ]
    },
    3389: {
        "service": "RDP",
        "explain": "Remote Desktop Protocol for Windows remote access.",
        "next": [
            "Try connecting with rdesktop or xfreerdp.",
            "Check for weak passwords or certificate issues."
        ]
    },
    5432: {
        "service": "PostgreSQL",
        "explain": "Advanced open-source database server.",
        "next": [
            "Try connecting with psql if credentials available.",
            "Check for misconfigurations and weak passwords."
        ]
    },
    8080: {
        "service": "HTTP-Alt",
        "explain": "Alternative HTTP port, often for web proxies or admin panels.",
        "next": [
            "Check if it's a web application or proxy.",
            "Look for admin interfaces or development servers."
        ]
    },
    8443: {
        "service": "HTTPS-Alt",
        "explain": "Alternative HTTPS port for secure web services.",
        "next": [
            "Inspect certificate and service type.",
            "Check for admin panels or API endpoints."
        ]
    }
}

# Predefined scan profiles
PROFILES = {
    "web": {
        "description": "Focus on web-facing ports",
        "tcp_ports": [80, 81, 443, 8080, 8443, 8000, 8888],
        "udp_ports": [53],
        "use_nmap": True
    },
    "ctf": {
        "description": "CTF lab profile, more breadth",
        "tcp_ports": list(range(1, 1025)),
        "udp_ports": [53, 67, 68, 123, 161],
        "use_nmap": False
    },
    "internal": {
        "description": "Internal network enumeration",
        "tcp_ports": [21, 22, 23, 25, 80, 110, 139, 143, 445, 3389, 3306, 5432],
        "udp_ports": [53, 161],
        "use_nmap": True
    },
    "common": {
        "description": "Most common ports for quick scan",
        "tcp_ports": [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432],
        "udp_ports": [53, 67, 123, 161],
        "use_nmap": False
    }
}

def parse_ports(port_string):
    """Parse port string like '22,80,443' or '1-1024' into list of integers."""
    ports = []
    for part in port_string.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))

def tcp_scan_port(target, port, timeout):
    """Scan a single TCP port and return result dictionary."""
    result = {
        "port": port,
        "proto": "tcp",
        "state": "unknown",
        "reason": "",
        "error": None,
        "banner": ""
    }
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        start_time = time.time()
        result_code = sock.connect_ex((target, port))
        
        if result_code == 0:
            result["state"] = "open"
            result["reason"] = "TCP connect() succeeded"
            
            # Try banner grab for common text protocols
            if port in [21, 22, 23, 25, 110, 143]:
                try:
                    sock.settimeout(2)
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    result["banner"] = banner[:100]  # Limit banner length
                except:
                    pass
            # HTTP banner grab
            elif port in [80, 8080, 8000, 8888]:
                try:
                    sock.settimeout(2)
                    sock.send(b"GET / HTTP/1.0\r\n\r\n")
                    response = sock.recv(1024).decode('utf-8', errors='ignore')
                    if "HTTP/" in response:
                        result["banner"] = response.split('\n')[0].strip()
                except:
                    pass
        else:
            if result_code == 111:  # Connection refused
                result["state"] = "closed"
                result["reason"] = "Connection refused (RST received)"
            else:
                result["state"] = "filtered"
                result["reason"] = f"Connection failed (errno {result_code})"
                
        sock.close()
        
    except socket.timeout:
        result["state"] = "filtered"
        result["reason"] = "Connection timed out"
    except Exception as e:
        result["state"] = "error"
        result["reason"] = f"Error: {str(e)}"
        result["error"] = str(e)
    
    return result

def udp_scan_port(target, port, timeout):
    """Scan a single UDP port and return result dictionary."""
    result = {
        "port": port,
        "proto": "udp",
        "state": "unknown",
        "reason": "",
        "error": None,
        "banner": ""
    }
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        
        # Send probe based on port
        if port == 53:  # DNS
            probe = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
        elif port == 161:  # SNMP
            probe = b'\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00'
        else:
            probe = b"probe"
        
        sock.sendto(probe, (target, port))
        
        try:
            data, addr = sock.recvfrom(1024)
            result["state"] = "open"
            result["reason"] = "UDP response received"
            if len(data) > 0:
                result["banner"] = data[:50].hex()  # Show hex of response
        except socket.timeout:
            result["state"] = "open|filtered"
            result["reason"] = "No response (could be filtered or open-but-silent)"
            
        sock.close()
        
    except Exception as e:
        result["state"] = "error"
        result["reason"] = f"Error: {str(e)}"
        result["error"] = str(e)
    
    return result

def run_tcp_scan(target, ports, timeout, verbosity):
    """Run TCP scan on specified ports."""
    if verbosity >= 1:
        print(f"Mode: TCP connect scan (similar to Nmap -sT)")
        print(f"Scanning {len(ports)} TCP ports on {target}")
    
    results = []
    with ThreadPoolExecutor(max_workers=50) as executor:
        future_to_port = {executor.submit(tcp_scan_port, target, port, timeout): port 
                         for port in ports}
        
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                result = future.result()
                results.append(result)
                if verbosity >= 2:
                    print(f"Probed TCP {port}: {result['state']}")
            except Exception as e:
                if verbosity >= 1:
                    print(f"Error scanning TCP {port}: {e}")
    
    return sorted(results, key=lambda x: x['port'])

def run_udp_scan(target, ports, timeout, verbosity):
    """Run UDP scan on specified ports."""
    if verbosity >= 1:
        print(f"Mode: Simple UDP scan (inspired by Nmap -sU)")
        print(f"Scanning {len(ports)} UDP ports on {target}")
    
    results = []
    with ThreadPoolExecutor(max_workers=20) as executor:  # Lower concurrency for UDP
        future_to_port = {executor.submit(udp_scan_port, target, port, timeout): port 
                         for port in ports}
        
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                result = future.result()
                results.append(result)
                if verbosity >= 2:
                    print(f"Probed UDP {port}: {result['state']}")
            except Exception as e:
                if verbosity >= 1:
                    print(f"Error scanning UDP {port}: {e}")
    
    return sorted(results, key=lambda x: x['port'])

def run_full_scan(target, timeout, verbosity):
    """Run comprehensive full scan with TCP and UDP."""
    if verbosity >= 1:
        print("Mode: Full/Advanced scan (comprehensive TCP + UDP)")
    
    # Large TCP range for full scan
    tcp_ports = list(range(1, 1001))  # 1-1000 for reasonable speed
    udp_ports = [53, 67, 68, 123, 161, 500, 69, 137, 138, 139, 445, 514, 1434]
    
    results = []
    
    # TCP scan with banner grabbing
    tcp_results = run_tcp_scan(target, tcp_ports, timeout, verbosity)
    results.extend(tcp_results)
    
    # UDP scan
    udp_results = run_udp_scan(target, udp_ports, timeout, verbosity)
    results.extend(udp_results)
    
    return results

def print_result(result, args):
    """Print a single scan result with formatting based on arguments."""
    port = result['port']
    proto = result['proto'].upper()
    state = result['state']
    
    # Get service name from knowledge base
    service = PORT_KB.get(port, {}).get('service', 'unknown')
    
    # Basic output format
    output = f"{port}/{proto} {state}"
    if service != 'unknown':
        output += f" ({service})"
    
    # Add reason if requested
    if args.reason and result['reason']:
        output += f" - {result['reason']}"
    
    # Add banner if available
    if result['banner'] and args.verbosity >= 1:
        output += f" | Banner: {result['banner']}"
    
    print(output)
    
    # Add explanations if requested
    if args.explain and port in PORT_KB:
        kb_entry = PORT_KB[port]
        print(f"  └─ {kb_entry['explain']}")
        for next_step in kb_entry['next']:
            print(f"     • {next_step}")

def run_nmap_scan(target, open_ports, verbosity):
    """Run Nmap on discovered open ports for detailed analysis."""
    if not open_ports:
        return
    
    port_list = ','.join(map(str, open_ports))
    cmd = ['nmap', '-sV', '-p', port_list, '--reason', target]
    
    if verbosity >= 2:
        cmd.append('-vv')
    elif verbosity >= 1:
        cmd.append('-v')
    
    print(f"\n{'='*50}")
    print("Nmap detailed scan")
    print(f"{'='*50}")
    print(f"Command: {' '.join(cmd)}")
    print()
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        print(result.stdout)
        if result.stderr and verbosity >= 1:
            print("Nmap stderr:", result.stderr)
    except subprocess.TimeoutExpired:
        print("Nmap scan timed out after 5 minutes")
    except FileNotFoundError:
        print("Nmap not found. Install with: sudo apt install nmap")
    except Exception as e:
        print(f"Error running Nmap: {e}")

def main():
    parser = argparse.ArgumentParser(
        description="Multi-mode Network Scanner - Smart Recon Helper",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 192.168.1.1                    # Basic TCP scan
  %(prog)s 192.168.1.1 -u                 # UDP scan
  %(prog)s 192.168.1.1 -f --explain       # Full scan with explanations
  %(prog)s 192.168.1.1 --profile web -v   # Web-focused scan
  %(prog)s 192.168.1.1 --ports "22,80,443" --reason --nmap
        """
    )
    
    parser.add_argument('target', help='Target IP address or hostname')
    
    # Scan modes
    parser.add_argument('-t', '--tcp', action='store_true', 
                       help='TCP scan mode (default)')
    parser.add_argument('-u', '--udp', action='store_true',
                       help='UDP scan mode')
    parser.add_argument('-f', '--full', action='store_true',
                       help='Full/advanced scan (TCP + UDP, large port range)')
    
    # Output options
    parser.add_argument('-v', '--verbosity', action='count', default=0,
                       help='Increase verbosity (-v, -vv)')
    parser.add_argument('--reason', action='store_true',
                       help='Show reason for each port state')
    parser.add_argument('--explain', action='store_true',
                       help='Show service explanations and next steps')
    
    # Advanced options
    parser.add_argument('--nmap', action='store_true',
                       help='Run Nmap on discovered open ports')
    parser.add_argument('--profile', choices=PROFILES.keys(),
                       help='Use predefined scan profile')
    parser.add_argument('--ports', 
                       help='Custom port list (e.g., "22,80,443" or "1-1024")')
    parser.add_argument('--timeout', type=float, default=3.0,
                       help='Timeout per port in seconds (default: 3.0)')
    
    args = parser.parse_args()
    
    # Validate target
    try:
        socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"Error: Cannot resolve hostname '{args.target}'")
        sys.exit(1)
    
    print(f"Network Scanner - Target: {args.target}")
    print(f"Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 50)
    
    # Determine scan mode and ports
    if args.profile:
        profile = PROFILES[args.profile]
        print(f"Using profile: {args.profile} - {profile['description']}")
        
        if args.ports:
            # Custom ports override profile
            tcp_ports = udp_ports = parse_ports(args.ports)
        else:
            tcp_ports = profile['tcp_ports']
            udp_ports = profile['udp_ports']
        
        # Auto-enable nmap if profile suggests it and not explicitly disabled
        if profile['use_nmap'] and not args.nmap:
            args.nmap = True
            
    elif args.ports:
        tcp_ports = udp_ports = parse_ports(args.ports)
    else:
        # Default port lists
        tcp_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432]
        udp_ports = [53, 67, 123, 161]
    
    results = []
    
    # Execute scans based on mode
    if args.full:
        results = run_full_scan(args.target, args.timeout, args.verbosity)
    elif args.udp:
        results = run_udp_scan(args.target, udp_ports, args.timeout, args.verbosity)
    else:  # TCP is default
        results = run_tcp_scan(args.target, tcp_ports, args.timeout, args.verbosity)
    
    # Print results
    print(f"\nScan Results:")
    print("-" * 30)
    
    open_ports = []
    for result in results:
        if result['state'] in ['open', 'open|filtered']:
            print_result(result, args)
            if result['state'] == 'open':
                open_ports.append(result['port'])
        elif args.verbosity >= 1:
            print_result(result, args)
    
    # Summary
    open_count = len([r for r in results if r['state'] == 'open'])
    total_count = len(results)
    print(f"\nSummary: {open_count} open ports out of {total_count} scanned")
    
    # Run Nmap if requested and we have open ports
    if args.nmap and open_ports:
        run_nmap_scan(args.target, open_ports, args.verbosity)
    
    print(f"\nScan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)