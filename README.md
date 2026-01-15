# WiFi Compliance Reporter

**Healthcare Wireless Security Assessment Report Generator**

Generate professional, HIPAA-compliant wireless security assessment reports from Kismet capture data. Built for healthcare security assessments by [Medcurity](https://medcurity.com).

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

- 🔍 **Parses Kismet `.kismet` databases** - SQLite-based capture files
- 🏥 **HIPAA Security Rule mapping** - Findings linked to 45 CFR §164.312
- 📊 **Risk scoring** - Automated severity ratings (Critical/High/Medium/Low)
- 📄 **Professional reports** - HTML with charts, tables, and executive summary
- 📑 **PDF export** - Print-ready reports for clients
- 🔗 **JSON export** - Integration with other security tools

## Detections

| Finding | Severity | HIPAA Reference |
|---------|----------|-----------------|
| Open/Unencrypted Networks | CRITICAL | §164.312(e)(1) |
| WEP Encryption | CRITICAL | §164.312(e)(2)(ii) |
| WPA-Personal (PSK) | MEDIUM/HIGH | §164.312(d) |
| Default/Generic SSIDs | LOW | §164.308(a)(4) |
| Hidden Networks | LOW | §164.312(b) |
| Channel Congestion | MEDIUM | §164.310(d)(2)(iv) |

## Installation

### Requirements
- Python 3.8+
- Kismet capture files (`.kismet`)

### Install Dependencies

```bash
# Clone the repo
git clone https://github.com/Liz4rd04/wifi-report-tool.git
cd wifi-report-tool

# Install required packages
pip install -r requirements.txt

# Optional: Install PDF support
pip install weasyprint
```

### System Dependencies (for PDF generation)

```bash
# Debian/Ubuntu/Raspberry Pi OS
sudo apt install libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0

# macOS
brew install pango
```

## Quick Start

### Generate HTML Report
```bash
python3 compliance_reporter.py -i capture.kismet -c "ABC Healthcare" -o report.html
```

### Generate HTML + PDF Report
```bash
python3 compliance_reporter.py -i capture.kismet -c "ABC Healthcare" -o report.html --pdf
```

### With Custom Assessor Name
```bash
python3 compliance_reporter.py -i capture.kismet -c "Client Name" -a "John Smith, CISSP" -o report.html
```

### Export JSON for Integration
```bash
python3 compliance_reporter.py -i capture.kismet -c "Client Name" -o report.html --json findings.json
```

## Usage

```
usage: compliance_reporter.py [-h] -i INPUT -c CLIENT [-o OUTPUT] [-a ASSESSOR]
                              [--pdf] [--json FILE] [--heatmap HEATMAP] [-v]

Generate HIPAA-compliant wireless security assessment reports

Required arguments:
  -i, --input INPUT     Kismet database file (.kismet)
  -c, --client CLIENT   Client/organization name

Optional arguments:
  -o, --output OUTPUT   Output HTML file (default: compliance_report.html)
  -a, --assessor NAME   Assessor name/company (default: Medcurity)
  --pdf                 Also generate PDF (requires weasyprint)
  --json FILE           Export findings as JSON
  --heatmap PATH        Include heatmap file path in report
  -v, --verbose         Verbose output
```

## Example Output

### Console Output
```
╔═╗╔═╗╔╦╗╔═╗╦  ╦╔═╗╔╗╔╔═╗╔═╗  ╦═╗╔═╗╔═╗╔═╗╦═╗╔╦╗╔═╗╦═╗
║  ║ ║║║║╠═╝║  ║╠═╣║║║║  ║╣   ╠╦╝║╣ ╠═╝║ ║╠╦╝ ║ ║╣ ╠╦╝
╚═╝╚═╝╩ ╩╩  ╩═╝╩╩ ╩╝╚╝╚═╝╚═╝  ╩╚═╚═╝╩  ╚═╝╩╚═ ╩ ╚═╝╩╚═
Healthcare Wireless Security Assessment

✓ HTML report saved to: report.html
✓ PDF report saved to: report.pdf

==================================================
Assessment Summary: ABC Healthcare
==================================================
Networks Analyzed:  202
Total Findings:     284
  - Critical:       8
  - High:           0
  - Medium:         161
  - Low:            115
==================================================
```

### Report Sections
1. **Executive Summary** - Risk score gauge, key metrics
2. **Security Findings** - Detailed findings with HIPAA mappings
3. **Network Inventory** - Full table of detected networks
4. **Remediation Priorities** - Prioritized action items
5. **HIPAA Reference** - Compliance regulation lookup

## Workflow

### 1. Capture Data with Kismet
```bash
# Start Kismet
kismet -c wlan1

# Or use the WarBox start script
./scripts/start_wardrive.sh
```

### 2. Generate Report
```bash
# After capture is complete
python3 compliance_reporter.py \
    -i ~/scans/kismet/capture.kismet \
    -c "Healthcare Client" \
    -o ~/reports/assessment.html \
    --pdf \
    -v
```

### 3. Deliver to Client
- HTML for interactive viewing
- PDF for formal delivery
- JSON for ticketing system integration

## Integration

### With Kismap (Heatmaps)
```bash
# Generate heatmap first
python3 kismap.py -i capture.kismet -o heatmap.html

# Include in report
python3 compliance_reporter.py -i capture.kismet -c "Client" -o report.html --heatmap heatmap.html
```

### JSON Schema
The `--json` export follows this structure:
```json
{
  "client": "Client Name",
  "assessor": "Medcurity",
  "generated": "2024-12-30T23:30:00",
  "stats": {
    "total_networks": 202,
    "total_findings": 284,
    "findings_by_severity": {
      "CRITICAL": 8,
      "HIGH": 0,
      "MEDIUM": 161,
      "LOW": 115
    }
  },
  "findings": [...],
  "networks": [...]
}
```

## Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Development Setup
```bash
git clone https://github.com/Liz4rd04/wifi-report-tool.git
cd wifi-report-tool
pip install -r requirements.txt
pip install -r requirements-dev.txt  # For testing
```

### Running Tests
```bash
python -m pytest tests/
```

## Roadmap

- [ ] Custom branding/logo support
- [ ] Baseline comparison (detect changes between scans)
- [ ] Email delivery integration
- [ ] NIST 800-153 mapping
- [ ] Multi-language support
- [ ] Interactive HTML charts

## License

MIT License - See [LICENSE](LICENSE) for details.

## Credits

- Built for [Medcurity](https://medcurity.com) healthcare security assessments
- Uses [Kismet](https://kismetwireless.net/) for wireless capture
- PDF generation via [WeasyPrint](https://weasyprint.org/)

## Related Tools

- [kismap](https://github.com/Liz4rd04/kismap) - WiFi heatmap generator
- [handshake-hunter](https://github.com/Liz4rd04/handshake-hunter) - WPA handshake capture
- [rogue-ap-detector](https://github.com/Liz4rd04/rogue-ap-detector) - Evil Twin detection
