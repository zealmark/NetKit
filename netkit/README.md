# NetKit - Network Engineer's Toolkit

A bundled desktop application for network engineers, featuring four essential tools in one cohesive interface.

## Features

### 📊 Subnet Calculator + Visualizer
- CIDR notation input with automatic calculation
- Network information: broadcast, netmask, usable hosts, network class
- VLSM planning for splitting blocks into named subnets
- Visual collapsible tree showing subnet breakdowns

### 🔍 Network Inventory Manager
- Scan networks using nmap integration
- Ping sweep to discover live hosts
- Port scanning and service detection
- OS fingerprinting
- Store results in local SQLite database
- Export to CSV/JSON
- Add tags and notes to devices

### 🌐 BGP/ASN Lookup Tool
- Search by IP address, ASN, or network prefix
- Integration with RIPE NCC, ARIN, and BGP.he.net APIs
- View AS name, organization, prefixes, and route history
- Quick links to external tools (RIPE Stat, BGP.he.net, ARIN WHOIS)

### 🔐 VPN Config Generator
- Generate WireGuard or OpenVPN configurations via form
- Server configuration with customizable IP, port, and DNS
- Add multiple peers with automatic key generation
- Download configurations as ZIP file
- QR code support for WireGuard mobile setup
- Save configurations to local database

## Requirements

- Python 3.8+
- PyQt6
- python-nmap (requires nmap binary installed on system)
- qrcode[pil] (for QR code generation)
- requests
- SQLite3 (included with Python)

## Installation

### Windows

1. **Install Python** from https://python.org (make sure to add to PATH)

2. **Install nmap** from https://nmap.org/download.html (required for scanner module)

3. **Clone or download** this repository

4. **Install dependencies:**
   ```cmd
   pip install -r requirements.txt
   ```

5. **Run the application:**
   ```cmd
   python main.py
   ```

### Build Windows .exe

To create a standalone executable:

```cmd
pip install pyinstaller
pyinstaller --onefile --windowed --name NetKit main.py
```

The executable will be in the `dist` folder.

### Linux (for testing)

```bash
pip install -r requirements.txt
sudo apt-get install nmap  # For scanner module
python main.py
```

## Usage

1. Launch `NetKit.exe` (or run `python main.py`)
2. Select a tool from the tabs at the top
3. Use each tool according to its purpose:
   - **Subnet Calculator**: Enter CIDR notation and calculate
   - **Network Scanner**: Enter target network and start scan
   - **BGP Lookup**: Enter IP, ASN, or prefix to lookup
   - **VPN Generator**: Configure server and peers, then generate

## Project Structure

```
netkit/
├── main.py              # Main application code
├── requirements.txt     # Python dependencies
├── build.sh            # Build script (Linux/Mac)
├── build.bat           # Build script (Windows)
├── netkit.db           # SQLite database (created on first run)
└── README.md           # This file
```

## Database

The application uses SQLite for local storage:
- Device inventory with timestamps
- Saved VPN configurations
- Database file: `netkit.db` (created automatically)

## Notes

### Network Scanner
- Requires nmap binary to be installed on your system
- On Windows, install from https://nmap.org/download.html
- Administrative/root privileges may be required for certain scan types

### BGP Lookup
- Uses public APIs from RIPE NCC
- Rate limiting may apply for frequent queries
- Internet connection required

### VPN Generator
- Generates configuration files only
- You must set up the actual VPN server separately
- Keys generated are for demonstration; use proper crypto in production

## Troubleshooting

### "python-nmap not available"
- Install nmap binary from https://nmap.org
- Install Python package: `pip install python-nmap`

### "No space left on device" during installation
- Clean up disk space
- Try installing packages one at a time

### Scanner doesn't find hosts
- Ensure you have proper network permissions
- Try running as administrator
- Check firewall settings

## License

MIT License - See LICENSE file for details

## Version

1.0.0 - Initial Release
