# C-Shark: Network Packet Analyzer

A terminal-based packet sniffer and protocol analyzer built in C, featuring comprehensive layer-by-layer packet inspection, filtering capabilities, and real-time network traffic analysis.

## Features

- **Multi-Layer Protocol Decoding**
  - Layer 2: Ethernet frame parsing (MAC addresses, EtherType)
  - Layer 3: IPv4 and IPv6 header analysis, ARP identification
  - Layer 4: TCP and UDP protocol support with port identification
  - Layer 7: Application layer protocol detection (HTTP, HTTPS, DNS, mDNS)

- **Advanced Packet Analysis**
  - Real-time packet capture with live display
  - Packet storage and inspection capabilities
  - Hex dump and ASCII visualization
  - Detailed per-layer header breakdowns
  - BPF (Berkeley Packet Filter) support

- **Interactive Modes**
  - Live packet stream monitoring
  - Stored packet inspection
  - Filter-based capture (HTTP, HTTPS, DNS, ARP, TCP, UDP)
  - Signal-driven packet capture control

## Requirements

### System Requirements
- POSIX-compliant operating system (Linux, macOS, BSD)
- Root/administrator privileges for packet capture

### Dependencies
- **libpcap** (development headers required)
  - macOS: `brew install libpcap`
  - Ubuntu/Debian: `sudo apt-get install libpcap-dev`
  - Fedora/RHEL: `sudo yum install libpcap-devel`

- **C Compiler**: GCC or Clang with C11 support

## Building

\`\`\`bash
make
\`\`\`

The Makefile automatically detects libpcap installation via:
1. pkg-config (preferred method)
2. Homebrew prefix (macOS fallback)
3. System default locations

To clean build artifacts:
\`\`\`bash
make clean
\`\`\`

## Usage

### Running C-Shark

\`\`\`bash
sudo ./cshark
\`\`\`

**Note:** Root privileges are required for promiscuous mode packet capture.

### Interactive Menu Options

1. **List Available Interfaces**
   - Displays all network interfaces available for capture

2. **Sniff All Packets**
   - Captures and displays all network traffic on selected interface
   - Press SIGTSTP (Ctrl+Z) to stop capture

3. **Sniff with Filter**
   - HTTP/HTTPS: Captures web traffic on ports 80/443
   - DNS: Captures domain name queries/responses on port 53
   - ARP: Captures address resolution packets
   - TCP/UDP: Captures transport layer traffic

4. **Inspect Stored Packets**
   - Browse previously captured packets
   - View detailed per-layer analysis
   - Examine hex dumps and decoded fields

5. **Exit**

### Example Session

\`\`\`bash
$ sudo ./cshark

========================
   C-SHARK MAIN MENU
========================
1) List Available Interfaces
2) Sniff All Packets
3) Sniff HTTP/HTTPS
4) Sniff DNS
5) Sniff ARP
6) Sniff TCP
7) Sniff UDP
8) Inspect Stored Packets
9) Exit
========================
Enter your choice:
\`\`\`

## Architecture

### Code Organization

\`\`\`
cshark
├── cshark_phase1.c       # Main entry point and menu system
├── cshark_capture.[ch]   # Packet capture engine
├── cshark_phase2.[ch]    # Layer 2 (Ethernet) decoder
├── cshark_phase2_l3.[ch] # Layer 3 (IP/ARP) decoder
├── cshark_phase2_l4.[ch] # Layer 4 (TCP/UDP) decoder
├── cshark_phase2_l7.[ch] # Layer 7 (Application) decoder
├── cshark_phase3.[ch]    # Packet storage management
├── cshark_inspect.[ch]   # Interactive packet inspector
├── cshark_signals.[ch]   # Signal handling utilities
├── cshark_store.[ch]     # In-memory packet storage
├── cshark_globals.h      # Global handle definitions
└── cshark_common.h       # Common definitions
\`\`\`

### Processing Pipeline

1. **Capture Phase**: Raw packet acquisition via libpcap
2. **Decode Phase**: Layer-by-layer protocol parsing
3. **Storage Phase**: In-memory packet archival
4. **Inspection Phase**: Interactive analysis and visualization

## Technical Details

- **Capture Settings**
  - Snaplen: 65535 bytes (maximum packet size)
  - Promiscuous Mode: Enabled
  - Timeout: 1000ms
  - Link Layer: Assumes Ethernet (DLT_EN10MB)

- **Packet Numbering**
  - 1-based indexing for user display
  - 0-based internal storage
  - Consistent numbering across capture sessions

- **Memory Management**
  - In-memory packet storage (non-persistent)
  - Configurable MAX_PACKETS limit
  - Session-based cleanup

## Limitations

- IPv6 extension headers not fully parsed
- No TCP stream reassembly
- No checksum validation
- Assumes Ethernet link layer (DLT=1)
- Truncated packet handling is conservative
- Single-threaded operation

## Contributing

This project demonstrates:
- Low-level network programming in C
- Raw packet parsing without platform-specific headers
- Signal handling and user interaction
- Memory-efficient packet storage
- Modular architecture and clean code organization
