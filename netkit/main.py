#!/usr/bin/env python3
"""
NetKit - Network Engineer's Toolkit
A bundled desktop application with:
- Subnet Calculator + Visualizer
- Network Inventory Manager (nmap scanner)
- BGP/ASN Lookup Tool
- VPN Config Generator (WireGuard/OpenVPN)
"""

import sys
import os
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QTabWidget, QWidget, QVBoxLayout, 
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QTextEdit, 
    QTableWidget, QTableWidgetItem, QHeaderView, QComboBox,
    QSpinBox, QCheckBox, QFileDialog, QMessageBox, QTreeWidget,
    QTreeWidgetItem, QSplitter, QGroupBox, QFormLayout, QRadioButton
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QUrl
from PyQt6.QtGui import QFont, QDesktopServices
import sqlite3
import json
import ipaddress
import re
import subprocess
import tempfile
import shutil
import zipfile
from datetime import datetime
from io import BytesIO

# Optional imports with fallbacks
try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False
    print("Warning: python-nmap not available. Scanner module will be limited.")

try:
    import qrcode
    from PIL import Image
    QR_AVAILABLE = True
except ImportError:
    QR_AVAILABLE = False
    print("Warning: qrcode/PIL not available. QR code generation disabled.")

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    print("Warning: requests not available. BGP lookup will be limited.")


class DatabaseManager:
    """SQLite database manager for inventory and saved configs."""
    
    def __init__(self, db_path="netkit.db"):
        self.db_path = db_path
        self.init_db()
    
    def init_db(self):
        """Initialize database tables."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Inventory table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE,
                mac_address TEXT,
                hostname TEXT,
                os_info TEXT,
                ports TEXT,
                tags TEXT,
                notes TEXT,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Saved VPN configs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vpn_configs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                vpn_type TEXT,
                config_data TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def add_device(self, ip, mac="", hostname="", os_info="", ports="", tags="", notes=""):
        """Add or update a device in inventory."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO devices 
            (ip_address, mac_address, hostname, os_info, ports, tags, notes, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ''', (ip, mac, hostname, os_info, ports, tags, notes))
        conn.commit()
        conn.close()
    
    def get_all_devices(self):
        """Get all devices from inventory."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM devices ORDER BY last_seen DESC')
        devices = cursor.fetchall()
        conn.close()
        return devices
    
    def delete_device(self, ip):
        """Delete a device from inventory."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('DELETE FROM devices WHERE ip_address = ?', (ip,))
        conn.commit()
        conn.close()
    
    def save_vpn_config(self, name, vpn_type, config_data):
        """Save a VPN configuration."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO vpn_configs (name, vpn_type, config_data)
            VALUES (?, ?, ?)
        ''', (name, vpn_type, config_data))
        conn.commit()
        conn.close()
    
    def get_saved_vpn_configs(self):
        """Get all saved VPN configurations."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM vpn_configs ORDER BY created_at DESC')
        configs = cursor.fetchall()
        conn.close()
        return configs


class SubnetCalculator(QWidget):
    """Subnet calculator and visualizer module."""
    
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        
        # Input section
        input_group = QGroupBox("CIDR Input")
        input_layout = QFormLayout()
        
        self.cidr_input = QLineEdit("192.168.1.0/24")
        self.cidr_input.setPlaceholderText("Enter CIDR notation (e.g., 192.168.1.0/24)")
        
        calc_btn = QPushButton("Calculate")
        calc_btn.clicked.connect(self.calculate_subnet)
        
        input_layout.addRow("Network:", self.cidr_input)
        input_layout.addRow(calc_btn)
        input_group.setLayout(input_layout)
        
        # Results section
        results_group = QGroupBox("Network Information")
        results_layout = QVBoxLayout()
        
        self.results_text = QTextEdit()
        self.results_text.setReadOnly(True)
        self.results_text.setMaximumHeight(200)
        
        results_layout.addWidget(self.results_text)
        results_group.setLayout(results_layout)
        
        # VLSM Planning
        vlsm_group = QGroupBox("VLSM Planning")
        vlsm_layout = QVBoxLayout()
        
        vlsm_input_layout = QHBoxLayout()
        self.vlsm_network = QLineEdit("192.168.1.0/24")
        self.vlsm_prefix = QSpinBox()
        self.vlsm_prefix.setRange(25, 30)
        self.vlsm_prefix.setValue(26)
        self.vlsm_name = QLineEdit()
        self.vlsm_name.setPlaceholderText("Subnet name")
        
        add_subnet_btn = QPushButton("Add Subnet")
        add_subnet_btn.clicked.connect(self.add_vlsm_subnet)
        clear_vlsm_btn = QPushButton("Clear")
        clear_vlsm_btn.clicked.connect(self.clear_vlsm)
        
        vlsm_input_layout.addWidget(QLabel("Network:"))
        vlsm_input_layout.addWidget(self.vlsm_network)
        vlsm_input_layout.addWidget(QLabel("/Prefix:"))
        vlsm_input_layout.addWidget(self.vlsm_prefix)
        vlsm_input_layout.addWidget(self.vlsm_name)
        vlsm_input_layout.addWidget(add_subnet_btn)
        vlsm_input_layout.addWidget(clear_vlsm_btn)
        
        self.vlsm_tree = QTreeWidget()
        self.vlsm_tree.setHeaderLabels(["Subnet", "CIDR", "Range", "Usable Hosts", "Name"])
        self.vlsm_tree.setColumnWidth(0, 200)
        self.vlsm_tree.setColumnWidth(1, 120)
        self.vlsm_tree.setColumnWidth(2, 200)
        self.vlsm_tree.setColumnWidth(3, 120)
        
        vlsm_layout.addLayout(vlsm_input_layout)
        vlsm_layout.addWidget(self.vlsm_tree)
        vlsm_group.setLayout(vlsm_layout)
        
        # Visual tree
        visual_group = QGroupBox("Visual Breakdown")
        visual_layout = QVBoxLayout()
        self.visual_tree = QTreeWidget()
        self.visual_tree.setHeaderLabels(["Level", "Network", "Description"])
        visual_layout.addWidget(self.visual_tree)
        visual_group.setLayout(visual_layout)
        
        layout.addWidget(input_group)
        layout.addWidget(results_group)
        layout.addWidget(vlsm_group)
        layout.addWidget(visual_group)
        
        self.setLayout(layout)
        self.vlsm_subnets = []
    
    def calculate_subnet(self):
        """Calculate subnet information."""
        cidr = self.cidr_input.text().strip()
        
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            
            info = f"""Network Address: {network.network_address}
Broadcast Address: {network.broadcast_address}
Netmask: {network.netmask}
Wildcard Mask: {int(network.hostmask)}
Total Hosts: {network.num_addresses}
Usable Hosts: {max(0, network.num_addresses - 2)}
Network Class: {self.get_network_class(network)}
First Usable: {list(network.hosts())[0] if network.num_addresses > 2 else 'N/A'}
Last Usable: {list(network.hosts())[-1] if network.num_addresses > 2 else 'N/A'}
Binary: {bin(int(network.network_address))[2:].zfill(32)[:8]}.{bin(int(network.netmask))[2:].zfill(32)[:8]}
            """
            
            self.results_text.setText(info)
            
            # Update visual tree
            self.visual_tree.clear()
            root = QTreeWidgetItem(self.visual_tree, ["Root", str(network), f"/{network.prefixlen}"])
            
            if network.prefixlen < 24:
                # Show first few subnets if large network
                subnets = list(network.subnets(new_prefix=min(network.prefixlen + 4, 28)))
                for i, subnet in enumerate(subnets[:8]):
                    child = QTreeWidgetItem(root, [f"Subnet {i+1}", str(subnet), f"/{subnet.prefixlen}"])
                if len(subnets) > 8:
                    more = QTreeWidgetItem(root, ["...", f"+{len(subnets) - 8} more subnets", ""])
            
        except ValueError as e:
            self.results_text.setText(f"Error: {str(e)}")
    
    def get_network_class(self, network):
        """Determine network class."""
        first_octet = int(str(network.network_address).split('.')[0])
        if first_octet < 128:
            return "A"
        elif first_octet < 192:
            return "B"
        elif first_octet < 224:
            return "C"
        elif first_octet < 240:
            return "D (Multicast)"
        else:
            return "E (Experimental)"
    
    def add_vlsm_subnet(self):
        """Add a VLSM subnet to the planning tree."""
        network_str = self.vlsm_network.text().strip()
        prefix = self.vlsm_prefix.value()
        name = self.vlsm_name.text().strip() or f"Subnet {len(self.vlsm_subnets) + 1}"
        
        try:
            network = ipaddress.ip_network(network_str, strict=False)
            subnets = list(network.subnets(new_prefix=prefix))
            
            if len(self.vlsm_subnets) >= len(subnets):
                QMessageBox.warning(self, "No Space", "No more subnets available at this prefix length.")
                return
            
            new_subnet = subnets[len(self.vlsm_subnets)]
            self.vlsm_subnets.append({
                'network': new_subnet,
                'name': name
            })
            
            hosts = list(new_subnet.hosts())
            usable = len(hosts)
            range_str = f"{hosts[0]} - {hosts[-1]}" if hosts else "N/A"
            
            item = QTreeWidgetItem(self.vlsm_tree, [
                str(len(self.vlsm_subnets)),
                str(new_subnet),
                range_str,
                str(usable),
                name
            ])
            
            self.vlsm_name.clear()
            
        except ValueError as e:
            QMessageBox.critical(self, "Error", str(e))
    
    def clear_vlsm(self):
        """Clear VLSM planning."""
        self.vlsm_tree.clear()
        self.vlsm_subnets = []


class NetworkScanner(QWidget):
    """Network inventory manager using nmap."""
    
    scan_result = pyqtSignal(dict)
    
    def __init__(self, db_manager):
        super().__init__()
        self.db = db_manager
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        
        # Controls
        controls_group = QGroupBox("Scan Controls")
        controls_layout = QFormLayout()
        
        self.target_input = QLineEdit("192.168.1.0/24")
        self.target_input.setPlaceholderText("Target IP or range (e.g., 192.168.1.0/24)")
        
        self.scan_type = QComboBox()
        self.scan_type.addItems(["Ping Sweep", "Quick Scan", "Full Port Scan", "Service Detection"])
        
        self.ports_input = QLineEdit("-F")
        self.ports_input.setPlaceholderText("Ports (e.g., -F, 80,443, or 1-1000)")
        self.ports_input.setEnabled(False)
        
        self.scan_type.currentTextChanged.connect(lambda t: self.ports_input.setEnabled(t in ["Quick Scan", "Full Port Scan", "Service Detection"]))
        
        scan_btn = QPushButton("Start Scan")
        scan_btn.clicked.connect(self.start_scan)
        
        controls_layout.addRow("Target:", self.target_input)
        controls_layout.addRow("Scan Type:", self.scan_type)
        controls_layout.addRow("Ports:", self.ports_input)
        controls_layout.addRow(scan_btn)
        controls_group.setLayout(controls_layout)
        
        # Results table
        results_group = QGroupBox("Discovered Devices")
        results_layout = QVBoxLayout()
        
        self.device_table = QTableWidget()
        self.device_table.setColumnCount(7)
        self.device_table.setHorizontalHeaderLabels([
            "IP", "MAC", "Hostname", "OS", "Ports", "Tags", "Actions"
        ])
        self.device_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        
        export_btn = QPushButton("Export to CSV")
        export_btn.clicked.connect(self.export_csv)
        
        results_layout.addWidget(self.device_table)
        results_layout.addWidget(export_btn)
        results_group.setLayout(results_layout)
        
        # Status
        self.status_label = QLabel("Ready")
        
        layout.addWidget(controls_group)
        layout.addWidget(results_group)
        layout.addWidget(self.status_label)
        
        self.setLayout(layout)
        self.scan_thread = None
        self.load_inventory()
    
    def load_inventory(self):
        """Load devices from database."""
        devices = self.db.get_all_devices()
        self.device_table.setRowCount(0)
        
        for device in devices:
            row = self.device_table.rowCount()
            self.device_table.insertRow(row)
            
            self.device_table.setItem(row, 0, QTableWidgetItem(device[1]))  # IP
            self.device_table.setItem(row, 1, QTableWidgetItem(device[2] or ""))  # MAC
            self.device_table.setItem(row, 2, QTableWidgetItem(device[3] or ""))  # Hostname
            self.device_table.setItem(row, 3, QTableWidgetItem(device[4] or ""))  # OS
            self.device_table.setItem(row, 4, QTableWidgetItem(device[5] or ""))  # Ports
            self.device_table.setItem(row, 5, QTableWidgetItem(device[6] or ""))  # Tags
            
            # Actions button
            delete_btn = QPushButton("Delete")
            delete_btn.clicked.connect(lambda checked, ip=device[1]: self.delete_device(ip))
            self.device_table.setCellWidget(row, 6, delete_btn)
    
    def start_scan(self):
        """Start network scan."""
        target = self.target_input.text().strip()
        scan_type = self.scan_type.currentText()
        ports = self.ports_input.text().strip()
        
        if not target:
            QMessageBox.warning(self, "Error", "Please enter a target.")
            return
        
        if not NMAP_AVAILABLE:
            QMessageBox.warning(self, "Warning", 
                "python-nmap is not available. Please install it: pip install python-nmap\n"
                "Note: nmap binary must also be installed on your system.")
            return
        
        self.status_label.setText(f"Scanning {target}...")
        self.scan_thread = ScanWorker(target, scan_type, ports)
        self.scan_thread.scan_complete.connect(self.on_scan_complete)
        self.scan_thread.start()
    
    def on_scan_complete(self, results):
        """Handle scan completion."""
        self.device_table.setRowCount(0)
        
        for ip, data in results.items():
            row = self.device_table.rowCount()
            self.device_table.insertRow(row)
            
            self.device_table.setItem(row, 0, QTableWidgetItem(ip))
            self.device_table.setItem(row, 1, QTableWidgetItem(data.get('mac', '')))
            self.device_table.setItem(row, 2, QTableWidgetItem(data.get('hostname', '')))
            self.device_table.setItem(row, 3, QTableWidgetItem(data.get('os', '')))
            self.device_table.setItem(row, 4, QTableWidgetItem(data.get('ports', '')))
            self.device_table.setItem(row, 5, QTableWidgetItem(""))
            
            # Add to database
            self.db.add_device(
                ip=ip,
                mac=data.get('mac', ''),
                hostname=data.get('hostname', ''),
                os_info=data.get('os', ''),
                ports=data.get('ports', '')
            )
            
            delete_btn = QPushButton("Delete")
            delete_btn.clicked.connect(lambda checked, i=ip: self.delete_device(i))
            self.device_table.setCellWidget(row, 6, delete_btn)
        
        self.status_label.setText(f"Scan complete. Found {len(results)} hosts.")
        QMessageBox.information(self, "Scan Complete", f"Found {len(results)} hosts.")
    
    def delete_device(self, ip):
        """Delete a device from inventory."""
        reply = QMessageBox.question(self, "Confirm Delete", 
            f"Delete {ip} from inventory?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        
        if reply == QMessageBox.StandardButton.Yes:
            self.db.delete_device(ip)
            self.load_inventory()
    
    def export_csv(self):
        """Export inventory to CSV."""
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export to CSV", "inventory.csv", "CSV Files (*.csv)")
        
        if file_path:
            devices = self.db.get_all_devices()
            with open(file_path, 'w') as f:
                f.write("IP,MAC,Hostname,OS,Ports,Tags,Notes,Last Seen\n")
                for device in devices:
                    f.write(f'"{device[1]}","{device[2]}","{device[3]}","{device[4]}","{device[5]}","{device[6]}","{device[7]}","{device[8]}"\n')
            
            QMessageBox.information(self, "Export Complete", f"Exported to {file_path}")


class ScanWorker(QThread):
    """Worker thread for nmap scanning."""
    
    scan_complete = pyqtSignal(dict)
    
    def __init__(self, target, scan_type, ports):
        super().__init__()
        self.target = target
        self.scan_type = scan_type
        self.ports = ports
    
    def run(self):
        """Perform the scan."""
        results = {}
        
        try:
            nm = nmap.PortScanner()
            
            # Build arguments based on scan type
            args = f"-T4"
            
            if self.scan_type == "Ping Sweep":
                args += " -sn"
            elif self.scan_type == "Quick Scan":
                args += f" {self.ports if self.ports else '-F'}"
            elif self.scan_type == "Full Port Scan":
                args += f" {self.ports if self.ports else '-p-'}"
            elif self.scan_type == "Service Detection":
                args += " -sV -O"
            
            nm.scan(hosts=self.target, arguments=args)
            
            for host in nm.all_hosts():
                host_data = {
                    'mac': '',
                    'hostname': '',
                    'os': '',
                    'ports': ''
                }
                
                # Get hostname
                if host in nm[host].hostname():
                    host_data['hostname'] = nm[host].hostname()
                
                # Get MAC
                if 'addresses' in nm[host] and 'mac' in nm[host]['addresses']:
                    host_data['mac'] = nm[host]['addresses']['mac']
                
                # Get OS
                if 'osmatch' in nm[host]:
                    os_matches = nm[host]['osmatch']
                    if os_matches:
                        host_data['os'] = os_matches[0]['name']
                
                # Get ports
                ports_list = []
                for proto in nm[host].all_protocols():
                    for port in nm[host][proto]:
                        state = nm[host][proto][port]['state']
                        service = nm[host][proto][port].get('name', '')
                        version = nm[host][proto][port].get('version', '')
                        ports_list.append(f"{port}/{proto}:{state} ({service} {version})")
                
                host_data['ports'] = "; ".join(ports_list[:10])  # Limit to 10 ports
                
                results[host] = host_data
            
        except Exception as e:
            print(f"Scan error: {e}")
        
        self.scan_complete.emit(results)


class BGPLookup(QWidget):
    """BGP/ASN lookup tool."""
    
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        
        # Search section
        search_group = QGroupBox("Lookup")
        search_layout = QFormLayout()
        
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Enter IP, ASN, or Prefix (e.g., 8.8.8.8, AS15169, 192.168.0.0/16)")
        
        search_btn = QPushButton("Lookup")
        search_btn.clicked.connect(self.perform_lookup)
        
        search_layout.addRow("Query:", self.search_input)
        search_layout.addRow(search_btn)
        search_group.setLayout(search_layout)
        
        # Results
        results_group = QGroupBox("Results")
        results_layout = QVBoxLayout()
        
        self.results_text = QTextEdit()
        self.results_text.setReadOnly(True)
        
        results_layout.addWidget(self.results_text)
        results_group.setLayout(results_layout)
        
        # Quick links
        links_group = QGroupBox("External Tools")
        links_layout = QHBoxLayout()
        
        ripe_btn = QPushButton("RIPE Stat")
        ripe_btn.clicked.connect(lambda: self.open_link("https://stat.ripe.net/"))
        
        bgp_he_btn = QPushButton("BGP.he.net")
        bgp_he_btn.clicked.connect(lambda: self.open_link("https://bgp.he.net/"))
        
        arin_btn = QPushButton("ARIN WHOIS")
        arin_btn.clicked.connect(lambda: self.open_link("https://search.arin.net/rdap/"))
        
        links_layout.addWidget(ripe_btn)
        links_layout.addWidget(bgp_he_btn)
        links_layout.addWidget(arin_btn)
        links_group.setLayout(links_layout)
        
        layout.addWidget(search_group)
        layout.addWidget(results_group)
        layout.addWidget(links_group)
        
        self.setLayout(layout)
    
    def perform_lookup(self):
        """Perform BGP/ASN lookup."""
        query = self.search_input.text().strip()
        
        if not query:
            QMessageBox.warning(self, "Error", "Please enter a query.")
            return
        
        if not REQUESTS_AVAILABLE:
            self.results_text.setText("requests library not available.\nInstall with: pip install requests")
            return
        
        self.results_text.setText(f"Looking up {query}...\n")
        
        try:
            results = []
            
            # Determine query type
            if query.upper().startswith("AS"):
                # ASN lookup
                asn = query[2:]
                results.append(self.lookup_asn(asn))
            elif '/' in query:
                # Prefix lookup
                results.append(self.lookup_prefix(query))
            else:
                # IP lookup
                results.append(self.lookup_ip(query))
            
            # Format results
            output = "\n\n".join(results)
            self.results_text.setText(output)
            
        except Exception as e:
            self.results_text.setText(f"Error: {str(e)}")
    
    def lookup_ip(self, ip):
        """Lookup IP address."""
        try:
            # RIPE API
            url = f"https://stat.ripe.net/data/whois/search.json?resource={ip}"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                result = f"=== IP Lookup: {ip} ===\n\n"
                
                # Extract relevant info
                if 'data' in data and 'records' in data['data']:
                    for record in data['data']['records']:
                        for key, value in record.items():
                            if key in ['asn', 'as-name', 'descr', 'country', 'org']:
                                result += f"{key}: {value}\n"
                
                return result
            else:
                return f"RIPE API returned status {response.status_code}"
                
        except Exception as e:
            return f"IP lookup error: {str(e)}"
    
    def lookup_asn(self, asn):
        """Lookup ASN."""
        try:
            # RIPE API
            url = f"https://stat.ripe.net/data/whois/search.json?resource=AS{asn}"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                result = f"=== ASN Lookup: AS{asn} ===\n\n"
                
                if 'data' in data and 'records' in data['data']:
                    for record in data['data']['records']:
                        for key, value in record.items():
                            if key in ['as-name', 'descr', 'country', 'org', 'admin-c', 'tech-c']:
                                result += f"{key}: {value}\n"
                
                # Try to get prefixes from BGP.he.net (scraping, use carefully)
                result += "\n\nCheck https://bgp.he.net/AS" + asn + " for detailed prefix information."
                
                return result
            else:
                return f"RIPE API returned status {response.status_code}"
                
        except Exception as e:
            return f"ASN lookup error: {str(e)}"
    
    def lookup_prefix(self, prefix):
        """Lookup network prefix."""
        try:
            url = f"https://stat.ripe.net/data/whois/search.json?resource={prefix}"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                result = f"=== Prefix Lookup: {prefix} ===\n\n"
                
                if 'data' in data and 'records' in data['data']:
                    for record in data['data']['records']:
                        for key, value in record.items():
                            if key in ['origin', 'descr', 'country', 'org', 'status']:
                                result += f"{key}: {value}\n"
                
                return result
            else:
                return f"RIPE API returned status {response.status_code}"
                
        except Exception as e:
            return f"Prefix lookup error: {str(e)}"
    
    def open_link(self, url):
        """Open URL in default browser."""
        QDesktopServices.openUrl(QUrl(url))


class VPNGenerator(QWidget):
    """VPN configuration generator."""
    
    def __init__(self, db_manager):
        super().__init__()
        self.db = db_manager
        self.init_ui()
    
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)
        
        # VPN Type selection
        type_group = QGroupBox("VPN Type")
        type_layout = QHBoxLayout()
        
        self.wireguard_radio = QRadioButton("WireGuard")
        self.openvpn_radio = QRadioButton("OpenVPN")
        self.wireguard_radio.setChecked(True)
        
        type_layout.addWidget(self.wireguard_radio)
        type_layout.addWidget(self.openvpn_radio)
        type_group.setLayout(type_layout)
        
        # Server configuration
        server_group = QGroupBox("Server Configuration")
        server_layout = QFormLayout()
        
        self.server_ip = QLineEdit()
        self.server_ip.setPlaceholderText("e.g., vpn.example.com or 203.0.113.1")
        
        self.server_port = QLineEdit("51820")
        self.server_port.setPlaceholderText("WireGuard: 51820, OpenVPN: 1194")
        
        self.dns_server = QLineEdit("8.8.8.8")
        self.dns_server.setPlaceholderText("DNS server for VPN clients")
        
        self.server_privkey = QLineEdit()
        self.server_privkey.setPlaceholderText("Leave empty to generate")
        
        server_layout.addRow("Server IP/Hostname:", self.server_ip)
        server_layout.addRow("Port:", self.server_port)
        server_layout.addRow("DNS Server:", self.dns_server)
        server_layout.addRow("Server Private Key:", self.server_privkey)
        server_group.setLayout(server_layout)
        
        # Peers
        peers_group = QGroupBox("Peers")
        peers_layout = QVBoxLayout()
        
        peer_input_layout = QHBoxLayout()
        self.peer_name = QLineEdit()
        self.peer_name.setPlaceholderText("Peer name (e.g., john-phone)")
        
        add_peer_btn = QPushButton("Add Peer")
        add_peer_btn.clicked.connect(self.add_peer)
        
        peer_input_layout.addWidget(QLabel("Peer Name:"))
        peer_input_layout.addWidget(self.peer_name)
        peer_input_layout.addWidget(add_peer_btn)
        
        self.peers_list = QTableWidget()
        self.peers_list.setColumnCount(3)
        self.peers_list.setHorizontalHeaderLabels(["Name", "Public Key", "Actions"])
        self.peers_list.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        
        peers_layout.addLayout(peer_input_layout)
        peers_layout.addWidget(self.peers_list)
        peers_group.setLayout(peers_layout)
        
        # Generate button
        gen_btn = QPushButton("Generate Configuration")
        gen_btn.clicked.connect(self.generate_config)
        
        # Results
        results_group = QGroupBox("Generated Configuration")
        results_layout = QVBoxLayout()
        
        self.config_text = QTextEdit()
        self.config_text.setReadOnly(True)
        self.config_text.setFont(QFont("Courier New", 10))
        
        download_btn = QPushButton("Download ZIP")
        download_btn.clicked.connect(self.download_zip)
        
        results_layout.addWidget(self.config_text)
        results_layout.addWidget(download_btn)
        results_group.setLayout(results_layout)
        
        layout.addWidget(type_group)
        layout.addWidget(server_group)
        layout.addWidget(peers_group)
        layout.addWidget(gen_btn)
        layout.addWidget(results_group)
        
        self.setLayout(layout)
        self.peers = []
    
    def add_peer(self):
        """Add a peer to the list."""
        name = self.peer_name.text().strip()
        
        if not name:
            QMessageBox.warning(self, "Error", "Please enter a peer name.")
            return
        
        # Generate key pair (simplified - in production use proper crypto)
        # For demo, we'll use placeholder keys
        import hashlib
        import time
        
        seed = f"{name}{time.time()}".encode()
        private_key = hashlib.sha256(seed).hexdigest() + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
        public_key = hashlib.sha256(private_key.encode()).hexdigest() + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
        
        self.peers.append({
            'name': name,
            'private_key': private_key,
            'public_key': public_key
        })
        
        row = self.peers_list.rowCount()
        self.peers_list.insertRow(row)
        self.peers_list.setItem(row, 0, QTableWidgetItem(name))
        self.peers_list.setItem(row, 1, QTableWidgetItem(public_key[:20] + "..."))
        
        remove_btn = QPushButton("Remove")
        remove_btn.clicked.connect(lambda checked, n=name: self.remove_peer(n))
        self.peers_list.setCellWidget(row, 2, remove_btn)
        
        self.peer_name.clear()
    
    def remove_peer(self, name):
        """Remove a peer from the list."""
        self.peers = [p for p in self.peers if p['name'] != name]
        self.peers_list.setRowCount(0)
        
        for peer in self.peers:
            row = self.peers_list.rowCount()
            self.peers_list.insertRow(row)
            self.peers_list.setItem(row, 0, QTableWidgetItem(peer['name']))
            self.peers_list.setItem(row, 1, QTableWidgetItem(peer['public_key'][:20] + "..."))
            
            remove_btn = QPushButton("Remove")
            remove_btn.clicked.connect(lambda checked, n=peer['name']: self.remove_peer(n))
            self.peers_list.setCellWidget(row, 2, remove_btn)
    
    def generate_config(self):
        """Generate VPN configuration."""
        server_ip = self.server_ip.text().strip()
        server_port = self.server_port.text().strip()
        dns_server = self.dns_server.text().strip()
        server_privkey = self.server_privkey.text().strip()
        
        if not server_ip:
            QMessageBox.warning(self, "Error", "Please enter server IP/hostname.")
            return
        
        if not self.peers:
            QMessageBox.warning(self, "Error", "Please add at least one peer.")
            return
        
        is_wireguard = self.wireguard_radio.isChecked()
        
        if is_wireguard:
            config = self.generate_wireguard_config(server_ip, server_port, dns_server, server_privkey)
        else:
            config = self.generate_openvpn_config(server_ip, server_port, dns_server)
        
        self.config_text.setText(config)
        
        # Save to database
        config_name = f"{'WireGuard' if is_wireguard else 'OpenVPN'}_{server_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.db.save_vpn_config(config_name, "wireguard" if is_wireguard else "openvpn", config)
    
    def generate_wireguard_config(self, server_ip, server_port, dns_server, server_privkey):
        """Generate WireGuard configuration."""
        if not server_privkey:
            # Generate a placeholder server private key
            import hashlib
            import time
            seed = f"server{time.time()}".encode()
            server_privkey = hashlib.sha256(seed).hexdigest() + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
        
        # Derive server public key (placeholder)
        server_pubkey = hashlib.sha256(server_privkey.encode()).hexdigest() + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
        
        config = f"""# WireGuard Server Configuration
# Save as wg0.conf

[Interface]
Address = 10.0.0.1/24
ListenPort = {server_port}
PrivateKey = {server_privkey}
# PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
# PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

"""
        
        for i, peer in enumerate(self.peers):
            config += f"""
# Peer: {peer['name']}
[Peer]
PublicKey = {peer['public_key']}
AllowedIPs = 10.0.0.{i+2}/32

"""
        
        config += "\n\n" + "="*60 + "\n\n"
        
        # Generate peer configs
        for i, peer in enumerate(self.peers):
            config += f"""# Peer Configuration: {peer['name']}
# Save as {peer['name']}.conf

[Interface]
PrivateKey = {peer['private_key']}
Address = 10.0.0.{i+2}/32
DNS = {dns_server}

[Peer]
PublicKey = {server_pubkey}
Endpoint = {server_ip}:{server_port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25

"""
            
            # Add QR code info
            if QR_AVAILABLE:
                qr_data = f"[Interface]\nPrivateKey = {peer['private_key']}\nAddress = 10.0.0.{i+2}/32\nDNS = {dns_server}\n\n[Peer]\nPublicKey = {server_pubkey}\nEndpoint = {server_ip}:{server_port}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25"
                config += f"# QR Code available for mobile setup (scan with WireGuard app)\n"
        
        return config
    
    def generate_openvpn_config(self, server_ip, server_port, dns_server):
        """Generate OpenVPN configuration."""
        config = f"""# OpenVPN Server Configuration
# Save as server.conf

port {server_port}
proto udp
dev tun

ca ca.crt
cert server.crt
key server.key
dh dh2048.pem

server 10.8.0.0 255.255.255.0
ifconfig-pool-persist ipp.txt

push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS {dns_server}"

keepalive 10 120
cipher AES-256-CBC
user nobody
group nogroup
persist-key
persist-tun

status openvpn-status.log
verb 3

"""
        
        config += "\n\n" + "="*60 + "\n\n"
        
        # Generate client configs
        for peer in self.peers:
            config += f"""# Client Configuration: {peer['name']}
# Save as {peer['name']}.ovpn

client
dev tun
proto udp
remote {server_ip} {server_port}
resolv-retry infinite
nobind
user nobody
group nogroup
persist-key
persist-tun

<ca>
# Paste CA certificate here
</ca>

<cert>
# Paste client certificate here
</cert>

<key>
# Paste client private key here
</key>

cipher AES-256-CBC
verb 3

"""
        
        return config
    
    def download_zip(self):
        """Download configuration as ZIP."""
        if not self.config_text.toPlainText():
            QMessageBox.warning(self, "Error", "Please generate configuration first.")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save ZIP", "vpn_configs.zip", "ZIP Files (*.zip)")
        
        if file_path:
            try:
                with zipfile.ZipFile(file_path, 'w') as zf:
                    # Add main config
                    config_name = "wg0.conf" if self.wireguard_radio.isChecked() else "server.conf"
                    zf.writestr(config_name, self.config_text.toPlainText())
                    
                    # Add individual peer configs
                    lines = self.config_text.toPlainText().split('\n')
                    current_config = []
                    current_name = None
                    
                    for line in lines:
                        if line.startswith('# Peer Configuration:') or line.startswith('# Client Configuration:'):
                            if current_name and current_config:
                                ext = ".conf" if self.wireguard_radio.isChecked() else ".ovpn"
                                zf.writestr(f"{current_name}{ext}", '\n'.join(current_config))
                            current_name = line.split(': ')[1].strip()
                            current_config = []
                        elif line.startswith('# Save as '):
                            continue
                        elif current_name is not None:
                            if line.startswith('#') and not line.startswith('# Peer') and not line.startswith('# Client'):
                                continue
                            current_config.append(line)
                    
                    # Add last config
                    if current_name and current_config:
                        ext = ".conf" if self.wireguard_radio.isChecked() else ".ovpn"
                        zf.writestr(f"{current_name}{ext}", '\n'.join(current_config))
                
                QMessageBox.information(self, "Download Complete", f"Configuration saved to {file_path}")
                
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to create ZIP: {str(e)}")


class MainWindow(QMainWindow):
    """Main application window."""
    
    def __init__(self):
        super().__init__()
        self.db = DatabaseManager()
        self.init_ui()
    
    def init_ui(self):
        self.setWindowTitle("NetKit - Network Engineer's Toolkit")
        self.setMinimumSize(1200, 800)
        
        # Create tab widget
        tabs = QTabWidget()
        
        # Add modules as tabs
        tabs.addTab(SubnetCalculator(), "📊 Subnet Calculator")
        tabs.addTab(NetworkScanner(self.db), "🔍 Network Scanner")
        tabs.addTab(BGPLookup(), "🌐 BGP/ASN Lookup")
        tabs.addTab(VPNGenerator(self.db), "🔐 VPN Generator")
        
        self.setCentralWidget(tabs)
        
        # Status bar
        self.statusBar().showMessage("Ready - Select a tool from the tabs above")
        
        # Menu bar
        menubar = self.menuBar()
        
        file_menu = menubar.addMenu("&File")
        
        exit_action = exit_action = file_menu.addAction("&Exit")
        exit_action.triggered.connect(self.close)
        
        help_menu = menubar.addMenu("&Help")
        
        about_action = help_menu.addAction("&About")
        about_action.triggered.connect(self.show_about)
    
    def show_about(self):
        """Show about dialog."""
        QMessageBox.about(
            self,
            "About NetKit",
            """<h2>NetKit v1.0</h2>
            <p>Network Engineer's Toolkit</p>
            <p>A bundled desktop application featuring:</p>
            <ul>
                <li>Subnet Calculator + VLSM Planner</li>
                <li>Network Inventory Manager (nmap)</li>
                <li>BGP/ASN Lookup Tool</li>
                <li>VPN Config Generator (WireGuard/OpenVPN)</li>
            </ul>
            <p>Built with Python + PyQt6</p>
            """
        )


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    
    window = MainWindow()
    window.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
