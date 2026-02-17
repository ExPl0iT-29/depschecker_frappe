# DepCheckr-Frappe

**Dependency Graph & Risk Auditor for Python + Frappe/ERPNext Projects**

DepCheckr-Frappe extends dependency auditing capabilities to support Frappe Framework and ERPNext projects, providing comprehensive analysis of Python dependencies, Frappe app dependencies, security vulnerabilities, and compatibility risks.

## Features

- 🔍 **Bench Detection** - Automatically detects Frappe Bench structure
- 🐍 **Python Dependency Analysis** - Analyzes Python packages from requirements.txt, pyproject.toml, and installed packages
- 📦 **Frappe App Dependency Graphing** - Maps app-to-app dependencies from hooks.py
- 🔗 **Doctype Dependency Graph** - Advanced parsing of doctype relationships
- ⚠️ **Security Vulnerability Detection** - Checks against OSV.dev, Safety DB, and GitHub Advisory DB
- 🔒 **Frappe-Specific Security Checks** - Detects unsafe SQL patterns, whitelist misuse, and security smells
- 📊 **Risk Scoring** - Composite risk score (0-100) with severity levels
- 📈 **Comprehensive Reports** - Markdown, HTML, and JSON output formats
- 🎯 **ERPNext Compatibility** - Validates ERPNext/Frappe version alignment

## Installation

```bash
pip install depcheckr-frappe
```

## Quick Start

```bash
# Scan a Frappe Bench
depcheckr-frappe scan /path/to/bench

# Enable doctype graph analysis
depcheckr-frappe scan /path/to/bench --doctype-graph

# CI mode (JSON only)
depcheckr-frappe scan /path/to/bench --ci-mode

# Fail on critical risks
depcheckr-frappe scan /path/to/bench --fail-on critical
```

## Usage

### Basic Scan

```bash
depcheckr-frappe scan /path/to/bench
```

### Advanced Options

```bash
depcheckr-frappe scan /path/to/bench \
  --doctype-graph \
  --include-dev \
  --fail-on critical \
  --output report.html
```

### CLI Options

| Flag                 | Description                          |
| -------------------- | ------------------------------------ |
| `--doctype-graph`    | Enable deep doctype parsing          |
| `--no-python-scan`   | Skip Python vulnerability scanning   |
| `--fail-on critical` | Exit with non-zero on critical risks |
| `--ci-mode`          | JSON output only                     |
| `--include-dev`      | Include development apps             |
| `--offline`          | Disable API calls                    |
| `--output`           | Output file path                     |

## Architecture

```
depcheckr_frappe/
  ├── bench/          # Bench detection and analysis
  ├── python/         # Python dependency resolution
  ├── apps/           # Frappe app dependency mapping
  ├── doctypes/       # Doctype relationship analysis
  ├── risk_engine/    # Risk scoring and assessment
  ├── static_analysis/# Security pattern detection
  ├── report/         # Report generation
  └── cli/            # Command-line interface
```

## Report Sections

- **Bench Summary** - Overview of detected bench structure
- **Python Dependency Risks** - Vulnerable Python packages
- **App-Level Risks** - Frappe app dependency issues
- **Doctype Graph Issues** - Circular references and broken links
- **Vulnerability Table** - Detailed security findings
- **Compatibility Issues** - Version mismatches
- **Configuration Risks** - Security configuration problems
- **Patch Status** - Migration and patch analysis
- **Risk Score Breakdown** - Detailed scoring explanation

## Security

DepCheckr-Frappe is designed with security in mind:

- ✅ Never executes Frappe code
- ✅ Static parsing only
- ✅ Sandboxed Python resolution
- ✅ No modifications to your project
- ✅ Safe for CI/CD pipelines

## Requirements

- Python 3.8+
- Access to Frappe Bench directory
- Network access for vulnerability databases (optional with `--offline`)

## License

MIT License

## Contributing

Contributions are welcome! Please read our contributing guidelines and submit pull requests.

## Support

For issues and feature requests, please use the GitHub issue tracker.

