#!/usr/bin/env python3
"""
Compliance Reporter - Healthcare Wireless Security Assessment Report Generator

Analyzes Kismet capture data and generates professional compliance reports
mapped to HIPAA Security Rule and NIST guidelines.

Usage:
    python3 compliance_reporter.py -i capture.kismet -c "Client Name" -o report.html

Author: Liz4rd04 for Medcurity
License: MIT
Repository: https://github.com/Liz4rd04/wifi-report-tool
"""

import sqlite3
import argparse
import json
import sys
import os
import re
from datetime import datetime
from pathlib import Path
from collections import defaultdict

try:
    from jinja2 import Template
except ImportError:
    print("Error: jinja2 is required. Install with: pip install jinja2")
    sys.exit(1)

# Try to import optional PDF support
try:
    import weasyprint
    WEASYPRINT_AVAILABLE = True
except ImportError:
    WEASYPRINT_AVAILABLE = False

# HIPAA Security Rule mappings
HIPAA_MAPPINGS = {
    'open_network': {
        'regulation': '45 CFR §164.312(e)(1)',
        'requirement': 'Transmission Security',
        'description': 'Implement technical security measures to guard against unauthorized access to ePHI transmitted over electronic communications networks.',
        'risk': 'CRITICAL'
    },
    'wep_encryption': {
        'regulation': '45 CFR §164.312(e)(2)(ii)',
        'requirement': 'Encryption (Addressable)',
        'description': 'Implement a mechanism to encrypt ePHI whenever deemed appropriate.',
        'risk': 'CRITICAL'
    },
    'wpa_personal': {
        'regulation': '45 CFR §164.312(d)',
        'requirement': 'Person or Entity Authentication',
        'description': 'Implement procedures to verify that a person or entity seeking access to ePHI is the one claimed.',
        'risk': 'HIGH'
    },
    'no_802_1x': {
        'regulation': '45 CFR §164.312(d)',
        'requirement': 'Person or Entity Authentication',
        'description': 'Enterprise authentication (802.1X) provides individual accountability required for access control.',
        'risk': 'HIGH'
    },
    'rogue_ap': {
        'regulation': '45 CFR §164.308(a)(1)(ii)(D)',
        'requirement': 'Information System Activity Review',
        'description': 'Implement procedures to regularly review records of information system activity.',
        'risk': 'CRITICAL'
    },
    'signal_bleed': {
        'regulation': '45 CFR §164.310(a)(2)(ii)',
        'requirement': 'Facility Security Plan',
        'description': 'Implement policies and procedures to safeguard the facility and equipment from unauthorized physical access.',
        'risk': 'MEDIUM'
    },
    'default_ssid': {
        'regulation': '45 CFR §164.308(a)(4)',
        'requirement': 'Information Access Management',
        'description': 'Default configurations may expose network information and facilitate unauthorized access.',
        'risk': 'LOW'
    },
    'hidden_network': {
        'regulation': '45 CFR §164.312(b)',
        'requirement': 'Audit Controls',
        'description': 'Hidden SSIDs do not provide security and complicate network auditing.',
        'risk': 'LOW'
    },
    'channel_congestion': {
        'regulation': '45 CFR §164.310(d)(2)(iv)',
        'requirement': 'Contingency Operations',
        'description': 'Network congestion can impact availability of systems containing ePHI.',
        'risk': 'MEDIUM'
    }
}

# Known default SSIDs that indicate unconfigured equipment
DEFAULT_SSIDS = [
    'linksys', 'NETGEAR', 'dlink', 'default', 'wireless', 'ASUS', 'belkin',
    'TP-Link', 'SETUP', 'HOME-', 'Wireless Network', 'MySpectrumWiFi',
    'xfinitywifi', 'ATT', 'CenturyLink', 'Frontier'
]

# Colors for severity
SEVERITY_COLORS = {
    'CRITICAL': '#dc3545',
    'HIGH': '#fd7e14',
    'MEDIUM': '#ffc107',
    'LOW': '#17a2b8',
    'INFO': '#6c757d'
}


class ComplianceReporter:
    """Main class for generating compliance reports from Kismet data."""
    
    def __init__(self, kismet_db, client_name, assessor="Medcurity", verbose=False):
        """
        Initialize the compliance reporter.
        
        Args:
            kismet_db: Path to Kismet .kismet database file
            client_name: Name of the client/organization
            assessor: Name of assessor or company
            verbose: Enable verbose output
        """
        self.kismet_db = kismet_db
        self.client_name = client_name
        self.assessor = assessor
        self.verbose = verbose
        
        self.networks = []
        self.findings = []
        self.stats = {}
        
    def log(self, msg):
        """Print message if verbose mode enabled."""
        if self.verbose:
            print(f"[*] {msg}")
    
    def load_data(self):
        """Load network data from Kismet database."""
        self.log(f"Loading data from {self.kismet_db}")
        
        conn = sqlite3.connect(self.kismet_db)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Get all WiFi access points
        cursor.execute("""
            SELECT devmac, type, first_time, last_time, strongest_signal, 
                   avg_lat, avg_lon, device, bytes_data
            FROM devices 
            WHERE type = 'Wi-Fi AP'
        """)
        
        for row in cursor.fetchall():
            network = {
                'bssid': row['devmac'],
                'type': row['type'],
                'first_seen': datetime.fromtimestamp(row['first_time']).isoformat() if row['first_time'] else None,
                'last_seen': datetime.fromtimestamp(row['last_time']).isoformat() if row['last_time'] else None,
                'signal': row['strongest_signal'],
                'lat': row['avg_lat'],
                'lon': row['avg_lon'],
                'packets': row['bytes_data'],
                'ssid': None,
                'encryption': None,
                'channel': None,
                'frequency': None,
                'manufacturer': None,
                'wpa_version': None,
                'cipher': None,
                'auth': None
            }
            
            # Parse device JSON for detailed info
            if row['device']:
                try:
                    device_json = json.loads(row['device'])
                    
                    # Get manufacturer
                    network['manufacturer'] = device_json.get('kismet.device.base.manuf', 'Unknown')
                    
                    # Get 802.11 specific info
                    dot11 = device_json.get('dot11.device', {})
                    if dot11:
                        # Get SSID info
                        ssid_record = dot11.get('dot11.device.last_beaconed_ssid_record', {})
                        if ssid_record:
                            network['ssid'] = ssid_record.get('dot11.advertisedssid.ssid', '')
                            network['channel'] = ssid_record.get('dot11.advertisedssid.channel')
                            network['encryption'] = ssid_record.get('dot11.advertisedssid.crypt_string', '')
                            
                            # Parse encryption details
                            crypt_set = ssid_record.get('dot11.advertisedssid.crypt_set', 0)
                            network['crypt_set'] = crypt_set
                            
                            # Determine WPA version and auth type
                            if 'WPA3' in network['encryption']:
                                network['wpa_version'] = 'WPA3'
                            elif 'WPA2' in network['encryption']:
                                network['wpa_version'] = 'WPA2'
                            elif 'WPA' in network['encryption']:
                                network['wpa_version'] = 'WPA'
                            elif 'WEP' in network['encryption']:
                                network['wpa_version'] = 'WEP'
                            elif 'Open' in network['encryption'] or network['encryption'] == '':
                                network['wpa_version'] = 'Open'
                            
                            # Check for enterprise auth
                            if 'EAP' in network['encryption'] or '802.1X' in network['encryption']:
                                network['auth'] = 'Enterprise (802.1X)'
                            elif 'PSK' in network['encryption']:
                                network['auth'] = 'Personal (PSK)'
                            elif network['wpa_version'] == 'Open':
                                network['auth'] = 'None'
                            else:
                                network['auth'] = 'Unknown'
                                
                except (json.JSONDecodeError, TypeError) as e:
                    self.log(f"Error parsing device JSON: {e}")
            
            self.networks.append(network)
        
        # Get scan metadata
        cursor.execute("SELECT * FROM KISMET LIMIT 1")
        meta = cursor.fetchone()
        if meta:
            self.stats['kismet_version'] = dict(meta).get('kismet_version', 'Unknown')
        
        conn.close()
        
        self.log(f"Loaded {len(self.networks)} networks")
        self._calculate_stats()
    
    def _calculate_stats(self):
        """Calculate summary statistics."""
        self.stats['total_networks'] = len(self.networks)
        self.stats['unique_ssids'] = len(set(n['ssid'] for n in self.networks if n['ssid']))
        self.stats['hidden_networks'] = len([n for n in self.networks if not n['ssid']])
        
        # Encryption breakdown
        encryption_counts = defaultdict(int)
        for n in self.networks:
            enc = n.get('wpa_version', 'Unknown')
            encryption_counts[enc] += 1
        self.stats['encryption_breakdown'] = dict(encryption_counts)
        
        # Auth breakdown
        auth_counts = defaultdict(int)
        for n in self.networks:
            auth = n.get('auth', 'Unknown')
            auth_counts[auth] += 1
        self.stats['auth_breakdown'] = dict(auth_counts)
        
        # Channel distribution
        channel_counts = defaultdict(int)
        for n in self.networks:
            if n['channel']:
                channel_counts[n['channel']] += 1
        self.stats['channel_distribution'] = dict(channel_counts)
        
        # Band distribution
        band_counts = defaultdict(int)
        for n in self.networks:
            ch = n['channel']
            if ch:
                # Extract numeric part from channel strings like '6HT40+', '149VHT80'
                ch_match = re.match(r'^(\d+)', str(ch))
                if ch_match:
                    ch_num = int(ch_match.group(1))
                    if ch_num <= 14:
                        band_counts['2.4 GHz'] += 1
                    elif ch_num <= 177:
                        band_counts['5 GHz'] += 1
                    else:
                        band_counts['6 GHz'] += 1
        self.stats['band_distribution'] = dict(band_counts)
    
    def analyze_compliance(self):
        """Analyze networks for compliance issues."""
        self.log("Analyzing compliance...")
        
        for network in self.networks:
            ssid = network['ssid'] or '[Hidden]'
            bssid = network['bssid']
            
            # Check for open networks
            if network['wpa_version'] == 'Open' or network['auth'] == 'None':
                if network['ssid']:  # Skip hidden open networks (may be guest captive portals)
                    self.findings.append({
                        'type': 'open_network',
                        'severity': 'CRITICAL',
                        'ssid': ssid,
                        'bssid': bssid,
                        'title': 'Open Wireless Network Detected',
                        'description': f"Network '{ssid}' has no encryption. Any data transmitted is visible to attackers.",
                        'recommendation': 'Implement WPA3-Enterprise or WPA2-Enterprise encryption immediately.',
                        'hipaa': HIPAA_MAPPINGS['open_network']
                    })
            
            # Check for WEP
            elif network['wpa_version'] == 'WEP':
                self.findings.append({
                    'type': 'wep_encryption',
                    'severity': 'CRITICAL',
                    'ssid': ssid,
                    'bssid': bssid,
                    'title': 'WEP Encryption Detected',
                    'description': f"Network '{ssid}' uses WEP encryption which can be cracked in minutes.",
                    'recommendation': 'Upgrade to WPA3-Enterprise or WPA2-Enterprise immediately.',
                    'hipaa': HIPAA_MAPPINGS['wep_encryption']
                })
            
            # Check for WPA/WPA2 Personal in clinical networks
            elif network['auth'] == 'Personal (PSK)':
                # Flag if SSID suggests clinical/corporate use
                clinical_indicators = ['corp', 'clinic', 'medical', 'health', 'patient', 
                                       'staff', 'secure', 'internal', 'private', 'ehr', 'emr']
                ssid_lower = ssid.lower()
                is_clinical = any(ind in ssid_lower for ind in clinical_indicators)
                
                if is_clinical:
                    severity = 'HIGH'
                    desc = f"Clinical network '{ssid}' uses pre-shared key authentication. PSK does not provide individual user accountability."
                else:
                    severity = 'MEDIUM'
                    desc = f"Network '{ssid}' uses pre-shared key authentication which lacks individual accountability."
                
                self.findings.append({
                    'type': 'wpa_personal',
                    'severity': severity,
                    'ssid': ssid,
                    'bssid': bssid,
                    'title': 'Pre-Shared Key Authentication',
                    'description': desc,
                    'recommendation': 'Implement 802.1X/RADIUS authentication for individual user accountability.',
                    'hipaa': HIPAA_MAPPINGS['wpa_personal']
                })
            
            # Check for default SSIDs
            for default in DEFAULT_SSIDS:
                if default.lower() in ssid.lower():
                    self.findings.append({
                        'type': 'default_ssid',
                        'severity': 'LOW',
                        'ssid': ssid,
                        'bssid': bssid,
                        'title': 'Default or Generic SSID',
                        'description': f"Network '{ssid}' appears to use a default or ISP-provided configuration.",
                        'recommendation': 'Verify this is an authorized network. Rename and secure if organization-owned.',
                        'hipaa': HIPAA_MAPPINGS['default_ssid']
                    })
                    break
            
            # Check for hidden networks
            if not network['ssid']:
                self.findings.append({
                    'type': 'hidden_network',
                    'severity': 'LOW',
                    'ssid': '[Hidden]',
                    'bssid': bssid,
                    'title': 'Hidden Network Detected',
                    'description': 'Hidden SSIDs provide no security benefit and complicate network auditing.',
                    'recommendation': 'Enable SSID broadcast and implement proper access controls instead.',
                    'hipaa': HIPAA_MAPPINGS['hidden_network']
                })
        
        # Check for channel congestion (multiple APs on same channel)
        channel_counts = defaultdict(list)
        for n in self.networks:
            if n['channel']:
                channel_counts[n['channel']].append(n['ssid'] or n['bssid'])
        
        for channel, networks in channel_counts.items():
            if len(networks) > 5:  # More than 5 APs on same channel
                self.findings.append({
                    'type': 'channel_congestion',
                    'severity': 'MEDIUM',
                    'ssid': 'Multiple',
                    'bssid': 'N/A',
                    'title': f'Channel Congestion on Channel {channel}',
                    'description': f'{len(networks)} networks detected on channel {channel}, which may cause interference and connectivity issues.',
                    'recommendation': 'Perform wireless site survey and optimize channel assignments.',
                    'hipaa': HIPAA_MAPPINGS['channel_congestion']
                })
        
        # Sort findings by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        self.findings.sort(key=lambda x: severity_order.get(x['severity'], 5))
        
        # Calculate finding stats
        self.stats['total_findings'] = len(self.findings)
        finding_counts = defaultdict(int)
        for f in self.findings:
            finding_counts[f['severity']] += 1
        self.stats['findings_by_severity'] = dict(finding_counts)
        
        self.log(f"Found {len(self.findings)} compliance issues")
    
    def generate_html_report(self, output_path, include_heatmap=None):
        """Generate HTML compliance report."""
        self.log(f"Generating report: {output_path}")
        
        report_date = datetime.now().strftime("%B %d, %Y")
        report_time = datetime.now().strftime("%H:%M:%S")
        
        # Calculate risk score (0-100)
        risk_weights = {'CRITICAL': 25, 'HIGH': 15, 'MEDIUM': 5, 'LOW': 1}
        risk_score = min(100, sum(risk_weights.get(f['severity'], 0) for f in self.findings))
        
        if risk_score >= 75:
            risk_rating = 'CRITICAL'
            risk_color = SEVERITY_COLORS['CRITICAL']
        elif risk_score >= 50:
            risk_rating = 'HIGH'
            risk_color = SEVERITY_COLORS['HIGH']
        elif risk_score >= 25:
            risk_rating = 'MEDIUM'
            risk_color = SEVERITY_COLORS['MEDIUM']
        else:
            risk_rating = 'LOW'
            risk_color = SEVERITY_COLORS['LOW']
        
        template = Template(HTML_TEMPLATE)
        html = template.render(
            client_name=self.client_name,
            assessor=self.assessor,
            report_date=report_date,
            report_time=report_time,
            stats=self.stats,
            findings=self.findings,
            networks=self.networks,
            risk_score=risk_score,
            risk_rating=risk_rating,
            risk_color=risk_color,
            severity_colors=SEVERITY_COLORS,
            heatmap_path=include_heatmap,
            hipaa_mappings=HIPAA_MAPPINGS
        )
        
        with open(output_path, 'w') as f:
            f.write(html)
        
        return output_path
    
    def generate_pdf_report(self, html_path, pdf_path):
        """Convert HTML to PDF (requires weasyprint)."""
        if not WEASYPRINT_AVAILABLE:
            print("Warning: weasyprint not available. Install with:")
            print("  pip install weasyprint")
            return None
        
        self.log(f"Generating PDF: {pdf_path}")
        weasyprint.HTML(filename=html_path).write_pdf(pdf_path)
        return pdf_path
    
    def export_json(self, output_path):
        """Export findings as JSON for integration with other tools."""
        data = {
            'client': self.client_name,
            'assessor': self.assessor,
            'generated': datetime.now().isoformat(),
            'stats': self.stats,
            'findings': self.findings,
            'networks': self.networks
        }
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2)
        return output_path


# HTML Report Template
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Wireless Security Assessment - {{ client_name }}</title>
    <style>
        :root {
            --primary: #2c3e50;
            --secondary: #34495e;
            --accent: #3498db;
            --success: #27ae60;
            --warning: #f39c12;
            --danger: #e74c3c;
            --light: #ecf0f1;
            --dark: #2c3e50;
        }
        
        * { margin: 0; padding: 0; box-sizing: border-box; }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f6fa;
        }
        
        .container { max-width: 1100px; margin: 0 auto; padding: 20px; }
        
        .report-header {
            background: linear-gradient(135deg, var(--primary), var(--secondary));
            color: white;
            padding: 40px;
            margin-bottom: 30px;
            border-radius: 8px;
        }
        
        .report-header h1 { font-size: 2.5em; margin-bottom: 10px; }
        .report-header .subtitle { font-size: 1.2em; opacity: 0.9; }
        
        .report-meta {
            display: flex;
            gap: 30px;
            margin-top: 20px;
            font-size: 0.95em;
        }
        
        .report-meta div {
            background: rgba(255,255,255,0.1);
            padding: 10px 20px;
            border-radius: 5px;
        }
        
        .risk-score-section {
            background: white;
            border-radius: 8px;
            padding: 30px;
            margin-bottom: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            display: flex;
            align-items: center;
            gap: 30px;
        }
        
        .risk-gauge {
            width: 150px;
            height: 150px;
            border-radius: 50%;
            background: conic-gradient(
                {{ risk_color }} {{ risk_score * 3.6 }}deg,
                #e0e0e0 {{ risk_score * 3.6 }}deg
            );
            display: flex;
            align-items: center;
            justify-content: center;
            position: relative;
        }
        
        .risk-gauge::before {
            content: '';
            width: 120px;
            height: 120px;
            background: white;
            border-radius: 50%;
            position: absolute;
        }
        
        .risk-gauge .score {
            position: relative;
            font-size: 2.5em;
            font-weight: bold;
            color: {{ risk_color }};
        }
        
        .risk-details h2 { color: {{ risk_color }}; margin-bottom: 10px; }
        
        .section {
            background: white;
            border-radius: 8px;
            padding: 30px;
            margin-bottom: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        
        .section h2 {
            color: var(--primary);
            border-bottom: 2px solid var(--accent);
            padding-bottom: 10px;
            margin-bottom: 20px;
        }
        
        .exec-summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }
        
        .stat-card {
            background: var(--light);
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }
        
        .stat-card .number {
            font-size: 2.5em;
            font-weight: bold;
            color: var(--primary);
        }
        
        .stat-card .label { color: #666; font-size: 0.9em; }
        
        .finding {
            border-left: 4px solid;
            padding: 20px;
            margin-bottom: 20px;
            background: #fafafa;
            border-radius: 0 8px 8px 0;
        }
        
        .finding.CRITICAL { border-color: {{ severity_colors['CRITICAL'] }}; }
        .finding.HIGH { border-color: {{ severity_colors['HIGH'] }}; }
        .finding.MEDIUM { border-color: {{ severity_colors['MEDIUM'] }}; }
        .finding.LOW { border-color: {{ severity_colors['LOW'] }}; }
        
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        
        .finding-title { font-weight: bold; font-size: 1.1em; }
        
        .severity-badge {
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-size: 0.85em;
            font-weight: bold;
        }
        
        .severity-badge.CRITICAL { background: {{ severity_colors['CRITICAL'] }}; }
        .severity-badge.HIGH { background: {{ severity_colors['HIGH'] }}; }
        .severity-badge.MEDIUM { background: {{ severity_colors['MEDIUM'] }}; }
        .severity-badge.LOW { background: {{ severity_colors['LOW'] }}; }
        
        .finding-details { margin: 15px 0; }
        .finding-details p { margin-bottom: 10px; }
        .finding-details .label { font-weight: bold; color: #555; }
        
        .hipaa-ref {
            background: #e8f4fc;
            padding: 15px;
            border-radius: 5px;
            margin-top: 15px;
            font-size: 0.9em;
        }
        
        .hipaa-ref .regulation { font-weight: bold; color: var(--accent); }
        
        .network-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9em;
        }
        
        .network-table th {
            background: var(--primary);
            color: white;
            padding: 12px;
            text-align: left;
        }
        
        .network-table td {
            padding: 10px 12px;
            border-bottom: 1px solid #eee;
        }
        
        .network-table tr:hover { background: #f5f5f5; }
        
        .encryption-badge {
            padding: 3px 10px;
            border-radius: 3px;
            font-size: 0.85em;
        }
        
        .encryption-badge.secure { background: #d4edda; color: #155724; }
        .encryption-badge.warning { background: #fff3cd; color: #856404; }
        .encryption-badge.danger { background: #f8d7da; color: #721c24; }
        
        .chart-container {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
        }
        
        .chart-box {
            background: #fafafa;
            padding: 20px;
            border-radius: 8px;
        }
        
        .chart-box h3 { margin-bottom: 15px; color: var(--secondary); }
        
        .bar-chart .bar-row {
            display: flex;
            align-items: center;
            margin-bottom: 10px;
        }
        
        .bar-chart .bar-label { width: 100px; font-size: 0.9em; }
        
        .bar-chart .bar-container {
            flex: 1;
            height: 25px;
            background: #e0e0e0;
            border-radius: 3px;
            overflow: hidden;
        }
        
        .bar-chart .bar {
            height: 100%;
            background: var(--accent);
            display: flex;
            align-items: center;
            padding-left: 10px;
            color: white;
            font-size: 0.85em;
        }
        
        .report-footer {
            text-align: center;
            padding: 30px;
            color: #666;
            font-size: 0.9em;
        }
        
        @media print {
            body { background: white; }
            .container { max-width: 100%; }
            .section { box-shadow: none; border: 1px solid #ddd; }
            .finding { page-break-inside: avoid; }
        }
    </style>
</head>
<body>
    <div class="container">
        <header class="report-header">
            <h1>Wireless Security Assessment</h1>
            <div class="subtitle">{{ client_name }}</div>
            <div class="report-meta">
                <div><strong>Assessment Date:</strong> {{ report_date }}</div>
                <div><strong>Prepared By:</strong> {{ assessor }}</div>
                <div><strong>Report Generated:</strong> {{ report_time }}</div>
            </div>
        </header>
        
        <div class="risk-score-section">
            <div class="risk-gauge">
                <span class="score">{{ risk_score }}</span>
            </div>
            <div class="risk-details">
                <h2>Overall Risk: {{ risk_rating }}</h2>
                <p>Based on {{ stats.total_findings }} findings across {{ stats.total_networks }} wireless networks detected during the assessment.</p>
                <p style="margin-top: 10px;">
                    {% if risk_rating == 'CRITICAL' %}
                    <strong>Immediate action required.</strong> Critical vulnerabilities were identified that could lead to unauthorized access to protected health information (PHI).
                    {% elif risk_rating == 'HIGH' %}
                    <strong>Prompt remediation recommended.</strong> Significant security gaps were identified that should be addressed within 30 days.
                    {% elif risk_rating == 'MEDIUM' %}
                    <strong>Improvements recommended.</strong> Moderate risks were identified that should be addressed as part of regular security maintenance.
                    {% else %}
                    <strong>Good security posture.</strong> Minor improvements recommended to further strengthen wireless security.
                    {% endif %}
                </p>
            </div>
        </div>
        
        <div class="section">
            <h2>Executive Summary</h2>
            <div class="exec-summary">
                <div class="stat-card">
                    <div class="number">{{ stats.total_networks }}</div>
                    <div class="label">Networks Detected</div>
                </div>
                <div class="stat-card">
                    <div class="number">{{ stats.total_findings }}</div>
                    <div class="label">Security Findings</div>
                </div>
                <div class="stat-card">
                    <div class="number" style="color: {{ severity_colors['CRITICAL'] }}">{{ stats.findings_by_severity.get('CRITICAL', 0) }}</div>
                    <div class="label">Critical Issues</div>
                </div>
                <div class="stat-card">
                    <div class="number" style="color: {{ severity_colors['HIGH'] }}">{{ stats.findings_by_severity.get('HIGH', 0) }}</div>
                    <div class="label">High Risk Issues</div>
                </div>
            </div>
            
            <div class="chart-container">
                <div class="chart-box">
                    <h3>Encryption Types</h3>
                    <div class="bar-chart">
                        {% for enc, count in stats.encryption_breakdown.items() %}
                        <div class="bar-row">
                            <div class="bar-label">{{ enc }}</div>
                            <div class="bar-container">
                                <div class="bar" style="width: {{ (count / stats.total_networks * 100)|int }}%; 
                                    background: {% if enc == 'Open' or enc == 'WEP' %}{{ severity_colors['CRITICAL'] }}{% elif enc == 'WPA' %}{{ severity_colors['HIGH'] }}{% else %}{{ severity_colors['LOW'] }}{% endif %}">
                                    {{ count }}
                                </div>
                            </div>
                        </div>
                        {% endfor %}
                    </div>
                </div>
                
                <div class="chart-box">
                    <h3>Authentication Methods</h3>
                    <div class="bar-chart">
                        {% for auth, count in stats.auth_breakdown.items() %}
                        <div class="bar-row">
                            <div class="bar-label">{{ auth }}</div>
                            <div class="bar-container">
                                <div class="bar" style="width: {{ (count / stats.total_networks * 100)|int }}%;
                                    background: {% if auth == 'None' %}{{ severity_colors['CRITICAL'] }}{% elif auth == 'Personal (PSK)' %}{{ severity_colors['MEDIUM'] }}{% else %}#27ae60{% endif %}">
                                    {{ count }}
                                </div>
                            </div>
                        </div>
                        {% endfor %}
                    </div>
                </div>
            </div>
        </div>
        
        <div class="section">
            <h2>Security Findings</h2>
            {% if findings %}
                {% for finding in findings %}
                <div class="finding {{ finding.severity }}">
                    <div class="finding-header">
                        <span class="finding-title">{{ finding.title }}</span>
                        <span class="severity-badge {{ finding.severity }}">{{ finding.severity }}</span>
                    </div>
                    <div class="finding-details">
                        <p><span class="label">Network:</span> {{ finding.ssid }} ({{ finding.bssid }})</p>
                        <p><span class="label">Description:</span> {{ finding.description }}</p>
                        <p><span class="label">Recommendation:</span> {{ finding.recommendation }}</p>
                    </div>
                    <div class="hipaa-ref">
                        <span class="regulation">{{ finding.hipaa.regulation }}</span> - {{ finding.hipaa.requirement }}<br>
                        <small>{{ finding.hipaa.description }}</small>
                    </div>
                </div>
                {% endfor %}
            {% else %}
                <p style="text-align: center; padding: 40px; color: #27ae60;">
                    <strong>✓ No critical security findings identified.</strong><br>
                    The wireless networks assessed appear to follow security best practices.
                </p>
            {% endif %}
        </div>
        
        <div class="section">
            <h2>Network Inventory</h2>
            <table class="network-table">
                <thead>
                    <tr>
                        <th>SSID</th>
                        <th>BSSID</th>
                        <th>Channel</th>
                        <th>Signal</th>
                        <th>Encryption</th>
                        <th>Authentication</th>
                    </tr>
                </thead>
                <tbody>
                    {% for network in networks %}
                    <tr>
                        <td>{{ network.ssid or '[Hidden]' }}</td>
                        <td><code>{{ network.bssid }}</code></td>
                        <td>{{ network.channel or 'N/A' }}</td>
                        <td>{{ network.signal }} dBm</td>
                        <td>
                            <span class="encryption-badge 
                                {% if network.wpa_version == 'Open' or network.wpa_version == 'WEP' %}danger
                                {% elif network.wpa_version == 'WPA' %}warning
                                {% else %}secure{% endif %}">
                                {{ network.wpa_version or 'Unknown' }}
                            </span>
                        </td>
                        <td>{{ network.auth or 'Unknown' }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h2>Remediation Priorities</h2>
            
            <h3 style="color: {{ severity_colors['CRITICAL'] }}; margin-bottom: 15px;">🔴 Immediate (0-7 days)</h3>
            <ul style="margin-bottom: 20px; margin-left: 20px;">
                {% set critical_count = stats.findings_by_severity.get('CRITICAL', 0) %}
                {% if critical_count > 0 %}
                <li>Address all open/unencrypted wireless networks</li>
                <li>Replace WEP encryption with WPA2/WPA3-Enterprise</li>
                <li>Investigate and remove any rogue access points</li>
                {% else %}
                <li>No critical items identified</li>
                {% endif %}
            </ul>
            
            <h3 style="color: {{ severity_colors['HIGH'] }}; margin-bottom: 15px;">🟠 Short-Term (8-30 days)</h3>
            <ul style="margin-bottom: 20px; margin-left: 20px;">
                {% set high_count = stats.findings_by_severity.get('HIGH', 0) %}
                {% if high_count > 0 %}
                <li>Implement 802.1X/RADIUS authentication for clinical networks</li>
                <li>Migrate from WPA-Personal to WPA-Enterprise</li>
                <li>Segment guest networks from clinical infrastructure</li>
                {% else %}
                <li>No high-priority items identified</li>
                {% endif %}
            </ul>
            
            <h3 style="color: {{ severity_colors['MEDIUM'] }}; margin-bottom: 15px;">🟡 Medium-Term (31-90 days)</h3>
            <ul style="margin-bottom: 20px; margin-left: 20px;">
                <li>Optimize channel assignments to reduce interference</li>
                <li>Implement wireless intrusion detection/prevention</li>
                <li>Document authorized network inventory</li>
                <li>Establish regular wireless security assessment schedule</li>
            </ul>
        </div>
        
        <div class="section">
            <h2>HIPAA Security Rule Reference</h2>
            <p style="margin-bottom: 20px;">The findings in this report are mapped to the following HIPAA Security Rule requirements:</p>
            <table class="network-table">
                <thead>
                    <tr>
                        <th>Regulation</th>
                        <th>Requirement</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
                    {% for key, mapping in hipaa_mappings.items() %}
                    <tr>
                        <td><strong>{{ mapping.regulation }}</strong></td>
                        <td>{{ mapping.requirement }}</td>
                        <td>{{ mapping.description }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        
        <footer class="report-footer">
            <p><strong>{{ assessor }}</strong></p>
            <p>Healthcare Security & Compliance</p>
            <p style="margin-top: 20px; font-size: 0.85em;">
                This report is confidential and intended solely for the use of {{ client_name }}.<br>
                Assessment performed using Kismet wireless analysis framework.
            </p>
        </footer>
    </div>
</body>
</html>
'''


def main():
    parser = argparse.ArgumentParser(
        description='Generate HIPAA-compliant wireless security assessment reports',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate HTML report
  python3 compliance_reporter.py -i scan.kismet -c "ABC Healthcare" -o report.html

  # Generate PDF report (requires weasyprint)
  python3 compliance_reporter.py -i scan.kismet -c "ABC Healthcare" -o report.html --pdf

  # With custom assessor name
  python3 compliance_reporter.py -i scan.kismet -c "Client" -a "John Smith, CISSP" -o report.html
  
  # Export JSON for integration
  python3 compliance_reporter.py -i scan.kismet -c "Client" -o report.html --json findings.json
        """
    )
    
    parser.add_argument('-i', '--input', required=True, help='Kismet database file (.kismet)')
    parser.add_argument('-c', '--client', required=True, help='Client/organization name')
    parser.add_argument('-o', '--output', default='compliance_report.html', help='Output HTML file')
    parser.add_argument('-a', '--assessor', default='Medcurity', help='Assessor name/company')
    parser.add_argument('--pdf', action='store_true', help='Also generate PDF (requires weasyprint)')
    parser.add_argument('--json', metavar='FILE', help='Export findings as JSON')
    parser.add_argument('--heatmap', help='Include heatmap file path in report')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    if not os.path.exists(args.input):
        print(f"Error: Input file not found: {args.input}")
        sys.exit(1)
    
    print("""
    ╔═╗╔═╗╔╦╗╔═╗╦  ╦╔═╗╔╗╔╔═╗╔═╗  ╦═╗╔═╗╔═╗╔═╗╦═╗╔╦╗╔═╗╦═╗
    ║  ║ ║║║║╠═╝║  ║╠═╣║║║║  ║╣   ╠╦╝║╣ ╠═╝║ ║╠╦╝ ║ ║╣ ╠╦╝
    ╚═╝╚═╝╩ ╩╩  ╩═╝╩╩ ╩╝╚╝╚═╝╚═╝  ╩╚═╚═╝╩  ╚═╝╩╚═ ╩ ╚═╝╩╚═
    Healthcare Wireless Security Assessment
    """)
    
    reporter = ComplianceReporter(
        kismet_db=args.input,
        client_name=args.client,
        assessor=args.assessor,
        verbose=args.verbose
    )
    
    # Load and analyze
    reporter.load_data()
    reporter.analyze_compliance()
    
    # Generate HTML report
    html_path = reporter.generate_html_report(args.output, include_heatmap=args.heatmap)
    print(f"\n✓ HTML report saved to: {html_path}")
    
    # Generate PDF if requested
    if args.pdf:
        pdf_path = args.output.replace('.html', '.pdf')
        result = reporter.generate_pdf_report(html_path, pdf_path)
        if result:
            print(f"✓ PDF report saved to: {pdf_path}")
    
    # Export JSON if requested
    if args.json:
        reporter.export_json(args.json)
        print(f"✓ JSON exported to: {args.json}")
    
    # Print summary
    print(f"\n{'='*50}")
    print(f"Assessment Summary: {args.client}")
    print(f"{'='*50}")
    print(f"Networks Analyzed:  {reporter.stats['total_networks']}")
    print(f"Total Findings:     {reporter.stats['total_findings']}")
    print(f"  - Critical:       {reporter.stats['findings_by_severity'].get('CRITICAL', 0)}")
    print(f"  - High:           {reporter.stats['findings_by_severity'].get('HIGH', 0)}")
    print(f"  - Medium:         {reporter.stats['findings_by_severity'].get('MEDIUM', 0)}")
    print(f"  - Low:            {reporter.stats['findings_by_severity'].get('LOW', 0)}")
    print(f"{'='*50}")
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
