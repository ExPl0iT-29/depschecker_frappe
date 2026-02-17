# Contributing to DepCheckr-Frappe

Thank you for your interest in contributing to DepCheckr-Frappe!

## Development Setup

1. Clone the repository
2. Create a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```
3. Install dependencies:
   ```bash
   pip install -e ".[dev]"
   ```

## Code Style

- Follow PEP 8 style guidelines
- Use `black` for code formatting
- Use `ruff` for linting
- Type hints are encouraged

## Running Tests

```bash
pytest
```

## Submitting Changes

1. Create a feature branch
2. Make your changes
3. Add tests if applicable
4. Ensure all tests pass
5. Submit a pull request

## Project Structure

- `depcheckr_frappe/bench/` - Bench detection
- `depcheckr_frappe/python/` - Python dependency analysis
- `depcheckr_frappe/apps/` - Frappe app analysis
- `depcheckr_frappe/doctypes/` - Doctype analysis
- `depcheckr_frappe/vulnerability/` - Vulnerability scanning
- `depcheckr_frappe/static_analysis/` - Security pattern detection
- `depcheckr_frappe/erpnext/` - ERPNext compatibility
- `depcheckr_frappe/patches/` - Patch analysis
- `depcheckr_frappe/abandoned/` - Abandoned app detection
- `depcheckr_frappe/config/` - Configuration analysis
- `depcheckr_frappe/risk_engine/` - Risk scoring
- `depcheckr_frappe/report/` - Report generation
- `depcheckr_frappe/cli/` - Command-line interface

