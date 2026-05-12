#!/bin/bash
# NetKit Build Script for Windows .exe
# This script creates a standalone Windows executable

echo "=== NetKit Build Script ==="
echo ""

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

# Install PyInstaller
pip install pyinstaller

# Create the .exe (for Windows, run this on Windows or use Wine/cross-compilation)
echo ""
echo "Building executable..."
echo "Note: To build a Windows .exe, run this script on Windows or use:"
echo "  - Wine on Linux"
echo "  - Cross-compilation tools"
echo "  - Or run directly on Windows with: python -m PyInstaller netkit.spec"

# Generate PyInstaller spec file if it doesn't exist
if [ ! -f "netkit.spec" ]; then
    pyi-makespec --onefile --windowed --name NetKit main.py
fi

echo ""
echo "To build the Windows executable, run on Windows:"
echo "  python -m PyInstaller netkit.spec"
echo ""
echo "Or on Linux with Wine, you may need to set up a Windows Python environment."
echo ""
echo "For testing, you can run directly with:"
echo "  python main.py"
