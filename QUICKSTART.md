# Quick Start Guide

## Installation

```bash
pip install depcheckr-frappe
```

Or install from source:

```bash
git clone <repository-url>
cd dep_checker_frappe
pip install -e .
```

## Basic Usage

### Scan a Frappe Bench

```bash
depcheckr-frappe scan /path/to/bench
```

### Generate HTML Report

```bash
depcheckr-frappe scan /path/to/bench --output report.html
```

### CI/CD Mode (JSON Output)

```bash
depcheckr-frappe scan /path/to/bench --ci-mode --output report.json
```

### Enable Doctype Analysis

```bash
depcheckr-frappe scan /path/to/bench --doctype-graph
```

### Fail on Critical Risks

```bash
depcheckr-frappe scan /path/to/bench --fail-on critical
```

## What Gets Analyzed

1. **Bench Structure** - Detects Frappe Bench and extracts configuration
2. **Python Dependencies** - Analyzes requirements.txt and installed packages
3. **Vulnerabilities** - Checks Python packages against OSV.dev database
4. **Frappe Apps** - Maps app dependencies from hooks.py
5. **Security Patterns** - Scans for unsafe SQL, whitelist misuse, etc.
6. **ERPNext Compatibility** - Validates ERPNext/Frappe version alignment
7. **Patches** - Checks patch files and migration status
8. **Abandoned Apps** - Detects inactive or archived repositories
9. **Configuration** - Analyzes bench config for security risks

## Output Formats

- **Markdown** (default) - Human-readable report
- **HTML** - Interactive dashboard with visualizations
- **JSON** - Machine-readable output for CI/CD integration

## Risk Score

The tool calculates a composite risk score (0-100) based on:

- Python vulnerabilities (30%)
- App security issues (25%)
- Compatibility problems (20%)
- Maintenance concerns (15%)
- Configuration risks (10%)

Severity levels:
- **0-20**: Low
- **21-40**: Moderate
- **41-70**: High
- **71-100**: Critical

## Examples

### Basic Scan

```bash
$ depcheckr-frappe scan ~/frappe-bench

✓ Bench detected: /home/user/frappe-bench
✓ Found 45 Python dependencies
✓ Analyzed 3 apps
✓ Found 2 security findings
...
```

### With Custom Output

```bash
$ depcheckr-frappe scan ~/frappe-bench --output audit-report.html --doctype-graph

✓ Bench detected: /home/user/frappe-bench
...
✓ HTML report saved to audit-report.html
```

### CI Integration

```bash
$ depcheckr-frappe scan ~/frappe-bench --ci-mode --fail-on high --output report.json

# Exit code 1 if risk score >= 41
```

## Troubleshooting

### "Not a valid Frappe Bench structure"

Ensure the path contains:
- `apps/` directory
- `sites/` directory
- `common_site_config.json` or `Procfile`

### "Python executable not found"

The tool tries to detect the bench Python environment automatically. If it fails, ensure:
- Bench virtual environment exists at `bench/env/`
- Python is accessible at `bench/env/bin/python` (Linux/Mac) or `bench/env/Scripts/python.exe` (Windows)

### Offline Mode

Use `--offline` flag to skip API calls:
- Vulnerability scanning (OSV.dev)
- Abandoned app detection (GitHub API)

This is useful for:
- Air-gapped environments
- Rate limit concerns
- Faster scans

