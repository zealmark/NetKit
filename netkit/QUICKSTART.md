# Quick Start Guide

## For Windows Users

### Option 1: Run from Source (Recommended for Testing)

1. **Install Python 3.8+**
   - Download from https://python.org
   - During installation, check "Add Python to PATH"

2. **Install nmap** (for network scanner)
   - Download from https://nmap.org/download.html
   - Run the installer

3. **Open Command Prompt in the netkit folder**
   - Navigate to the folder where you downloaded NetKit
   - Or right-click in the folder and select "Open in Terminal"

4. **Install dependencies:**
   ```cmd
   pip install -r requirements.txt
   ```

5. **Run the application:**
   ```cmd
   python main.py
   ```

### Option 2: Build Standalone .exe

1. Follow steps 1-3 above

2. **Run the build script:**
   ```cmd
   build.bat
   ```

3. **Find your executable:**
   - After building, find `NetKit.exe` in the `dist` folder
   - You can copy this .exe file anywhere and run it without Python installed

## Features Overview

### Subnet Calculator
- Enter CIDR notation like `192.168.1.0/24`
- Click "Calculate" to see network details
- Use VLSM Planning to split networks into smaller subnets

### Network Scanner
- Enter target network (e.g., `192.168.1.0/24`)
- Choose scan type:
  - Ping Sweep: Fast discovery of live hosts
  - Quick Scan: Common ports only
  - Full Port Scan: All 65535 ports
  - Service Detection: Identify running services
- Results are saved automatically

### BGP/ASN Lookup
- Search by:
  - IP address: `8.8.8.8`
  - ASN: `AS15169`
  - Prefix: `192.168.0.0/16`
- Uses RIPE API for accurate data

### VPN Generator
1. Choose WireGuard or OpenVPN
2. Enter server IP/hostname and port
3. Add peers (clients) with names
4. Click "Generate Configuration"
5. Download as ZIP file

## Troubleshooting

### "Module not found" errors
```cmd
pip install PyQt6 python-nmap qrcode[pil] requests
```

### Scanner doesn't work
- Make sure nmap is installed from nmap.org
- Run as Administrator for full scanning capabilities

### Application won't start
- Make sure Python is in your PATH
- Try running: `python main.py` from command line to see errors

## Support

For issues or questions, check the README.md file for more detailed information.
