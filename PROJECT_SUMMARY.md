# DepCheckr-Frappe Project Summary

## Overview

DepCheckr-Frappe is a comprehensive dependency graph and risk auditor for Python + Frappe/ERPNext projects. It provides automated analysis of dependencies, security vulnerabilities, compatibility issues, and configuration risks.

## Project Structure

```
depcheckr_frappe/
├── __init__.py                 # Package initialization
├── bench/                      # Bench detection module
│   ├── __init__.py
│   └── detector.py            # Detects and validates Frappe Bench structure
├── python/                     # Python dependency analysis
│   ├── __init__.py
│   └── analyzer.py            # Analyzes Python dependencies from multiple sources
├── apps/                       # Frappe app dependency analysis
│   ├── __init__.py
│   ├── analyzer.py            # Parses hooks.py and app.json
│   └── graph.py               # Builds app dependency graphs
├── doctypes/                   # Doctype relationship analysis
│   ├── __init__.py
│   └── analyzer.py            # Analyzes doctype dependencies
├── vulnerability/             # Vulnerability scanning
│   ├── __init__.py
│   └── scanner.py             # Scans Python packages via OSV.dev API
├── static_analysis/            # Security pattern detection
│   ├── __init__.py
│   └── scanner.py             # Scans code for security patterns
├── erpnext/                    # ERPNext-specific analysis
│   ├── __init__.py
│   └── analyzer.py            # ERPNext/Frappe compatibility checking
├── patches/                    # Patch and migration analysis
│   ├── __init__.py
│   └── analyzer.py            # Validates patches and migrations
├── abandoned/                  # Abandoned app detection
│   ├── __init__.py
│   └── detector.py            # Detects inactive/archived apps via GitHub API
├── config/                     # Configuration risk analysis
│   ├── __init__.py
│   └── analyzer.py            # Analyzes bench configuration files
├── risk_engine/                # Risk scoring system
│   ├── __init__.py
│   └── scorer.py              # Calculates composite risk scores
├── report/                     # Report generation
│   ├── __init__.py
│   └── generator.py           # Generates Markdown, HTML, and JSON reports
└── cli/                        # Command-line interface
    ├── __init__.py
    └── main.py                 # Main CLI entry point
```

## Key Features Implemented

### ✅ Bench Detection
- Automatically detects Frappe Bench structure
- Validates required directories and files
- Extracts bench configuration

### ✅ Python Dependency Analysis
- Parses `requirements.txt` files
- Supports `pyproject.toml` (basic)
- Uses `pip freeze` and `pipdeptree` for installed packages
- Enriches dependencies with installed versions

### ✅ Frappe App Dependency Graphing
- Parses `hooks.py` using AST analysis
- Extracts `required_apps` and `depends_on`
- Builds dependency graphs
- Detects circular dependencies
- Finds missing dependencies
- Identifies orphan apps

### ✅ Doctype Dependency Analysis
- Scans doctype JSON files
- Extracts link fields, child tables, dynamic links
- Builds relationship graphs
- Detects circular references
- Finds broken references
- Identifies orphan doctypes

### ✅ Vulnerability Detection
- Integrates with OSV.dev API
- Scans Python packages for known vulnerabilities
- Extracts severity information
- Supports offline mode

### ✅ Static Security Analysis
- Detects unsafe SQL patterns
- Finds `frappe.whitelist()` misuse
- Identifies `ignore_permissions=True` usage
- Detects potential hardcoded credentials
- Uses regex and AST-based analysis

### ✅ ERPNext Compatibility
- Validates ERPNext/Frappe version alignment
- Checks compatibility matrix
- Detects end-of-life versions
- Flags version mismatches

### ✅ Patch & Migration Analysis
- Validates patch files
- Detects missing patches
- Checks patch syntax
- Identifies broken patch references

### ✅ Abandoned App Detection
- Checks GitHub repository status
- Detects archived repositories
- Analyzes commit activity
- Identifies inactive apps
- Supports offline mode

### ✅ Configuration Risk Analysis
- Analyzes `common_site_config.json`
- Checks site-specific configurations
- Detects debug mode in production
- Identifies insecure Redis configs
- Finds hardcoded passwords

### ✅ Risk Scoring System
- Composite risk score (0-100)
- Category-based scoring:
  - Python vulnerabilities (30%)
  - App security (25%)
  - Compatibility (20%)
  - Maintenance (15%)
  - Configuration (10%)
- Severity levels: Low, Moderate, High, Critical

### ✅ Report Generation
- **Markdown**: Human-readable text reports
- **HTML**: Interactive dashboard with styling
- **JSON**: Machine-readable output for CI/CD

### ✅ CLI Interface
- Comprehensive command-line interface
- Progress indicators
- Rich console output
- Multiple output formats
- CI/CD integration support
- Configurable failure thresholds

## Dependencies

### Core Dependencies
- `requests` - HTTP client for API calls
- `packaging` - Version parsing
- `pipdeptree` - Dependency tree analysis
- `pyyaml` - YAML parsing (for future use)
- `jinja2` - Template engine for HTML reports
- `click` - CLI framework
- `rich` - Rich terminal output

### Development Dependencies
- `pytest` - Testing framework
- `pytest-cov` - Coverage reporting
- `black` - Code formatting
- `ruff` - Linting
- `mypy` - Type checking

## Usage Examples

### Basic Scan
```bash
depcheckr-frappe scan /path/to/bench
```

### Generate HTML Report
```bash
depcheckr-frappe scan /path/to/bench --output report.html
```

### CI Mode with Failure Threshold
```bash
depcheckr-frappe scan /path/to/bench --ci-mode --fail-on high
```

### Full Analysis with Doctype Graph
```bash
depcheckr-frappe scan /path/to/bench --doctype-graph --output full-report.html
```

## Security Considerations

- ✅ Never executes Frappe code
- ✅ Static parsing only
- ✅ Sandboxed Python resolution
- ✅ No modifications to project files
- ✅ Safe for CI/CD pipelines
- ✅ Supports offline mode

## Performance Targets

- < 45 seconds for medium bench
- < 1 minute for ERPNext + 5 custom apps
- Memory usage < 700MB

## Future Enhancements (Phase 2)

- SBOM (CycloneDX) export
- Bench upgrade simulation
- App compatibility predictor
- Multi-bench comparison
- GitHub App integration
- SaaS dashboard version

## Testing

To run tests (when implemented):
```bash
pytest
```

## Installation

```bash
pip install -e .
```

Or install from PyPI (when published):
```bash
pip install depcheckr-frappe
```

## License

MIT License

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

