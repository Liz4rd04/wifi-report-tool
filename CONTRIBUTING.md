# Contributing to WiFi Compliance Reporter

Thanks for your interest in contributing! This document outlines how to contribute to the project.

## Getting Started

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/YOUR-USERNAME/wifi-report-tool.git
   cd wifi-report-tool
   ```
3. Create a branch for your feature:
   ```bash
   git checkout -b feature/your-feature-name
   ```

## Development Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Optional: Install PDF support for testing
pip install weasyprint
```

## Code Style

- Follow PEP 8 guidelines
- Use meaningful variable and function names
- Add docstrings to functions and classes
- Keep functions focused and under 50 lines when possible

## Making Changes

### Adding New Detections

1. Add the HIPAA mapping in `HIPAA_MAPPINGS` dictionary
2. Create the detection logic in `analyze_compliance()` method
3. Test with sample Kismet captures
4. Update README.md with the new detection

### Modifying the Report Template

The HTML template is in `HTML_TEMPLATE` at the bottom of the file. When modifying:
- Test both HTML and PDF output
- Ensure print styles work correctly
- Keep the report professional and readable

## Submitting Changes

1. Commit your changes:
   ```bash
   git add .
   git commit -m "Add feature: description of your change"
   ```

2. Push to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```

3. Open a Pull Request with:
   - Clear description of the change
   - Any related issue numbers
   - Screenshots if UI-related

## Testing

Before submitting, test your changes:

```bash
# Basic test with a capture file
python3 compliance_reporter.py -i test.kismet -c "Test" -o test.html -v

# Test PDF generation
python3 compliance_reporter.py -i test.kismet -c "Test" -o test.html --pdf

# Test JSON export
python3 compliance_reporter.py -i test.kismet -c "Test" -o test.html --json test.json
```

## Reporting Issues

When reporting bugs, include:
- Python version (`python3 --version`)
- Operating system
- Kismet version if relevant
- Full error message/traceback
- Steps to reproduce

## Feature Requests

Feature requests are welcome! Please include:
- Use case description
- Expected behavior
- Any relevant HIPAA/compliance context

## Questions?

Open an issue with the "question" label or reach out to the maintainers.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
