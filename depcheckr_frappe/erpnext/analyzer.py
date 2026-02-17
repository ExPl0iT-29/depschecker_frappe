"""ERPNext-specific compatibility and risk analysis."""

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from packaging import version


class ERPNextAnalyzer:
    """Analyzes ERPNext-specific compatibility and risks."""

    # Known ERPNext/Frappe version compatibility matrix
    COMPATIBILITY_MATRIX = {
        "14": {"frappe": "14", "python": "3.10"},
        "13": {"frappe": "13", "python": "3.9"},
        "12": {"frappe": "12", "python": "3.8"},
        "11": {"frappe": "11", "python": "3.7"},
    }

    def __init__(self, bench_path: str, apps: Dict[str, Dict]):
        """Initialize ERPNext analyzer.

        Args:
            bench_path: Path to bench directory
            apps: Dictionary of app information
        """
        self.bench_path = Path(bench_path)
        self.apps = apps
        self.erpnext_version: Optional[str] = None
        self.frappe_version: Optional[str] = None

    def analyze(self) -> Dict:
        """Analyze ERPNext compatibility and risks.

        Returns:
            Dictionary with compatibility analysis results
        """
        issues = []

        # Detect ERPNext and Frappe versions
        self._detect_versions()

        if not self.erpnext_version or not self.frappe_version:
            return {
                "erpnext_detected": False,
                "issues": [],
                "compatibility_status": "unknown",
            }

        # Check version compatibility
        compatibility_issues = self._check_compatibility()
        issues.extend(compatibility_issues)

        # Check for end-of-life versions
        eol_issues = self._check_end_of_life()
        issues.extend(eol_issues)

        return {
            "erpnext_detected": True,
            "erpnext_version": self.erpnext_version,
            "frappe_version": self.frappe_version,
            "issues": issues,
            "compatibility_status": "compatible" if not issues else "incompatible",
        }

    def _detect_versions(self) -> None:
        """Detect ERPNext and Frappe versions from apps."""
        # Check ERPNext app
        if "erpnext" in self.apps:
            erpnext_info = self.apps["erpnext"]
            self.erpnext_version = erpnext_info.get("version")

            # Try to get version from app.json
            erpnext_path = Path(erpnext_info.get("path", ""))
            app_json = erpnext_path / "app.json"
            if app_json.exists():
                try:
                    with open(app_json, "r") as f:
                        app_data = json.load(f)
                        self.erpnext_version = app_data.get("version")
                except (json.JSONDecodeError, IOError):
                    pass

        # Check Frappe app
        if "frappe" in self.apps:
            frappe_info = self.apps["frappe"]
            self.frappe_version = frappe_info.get("version")

            # Try to get version from app.json
            frappe_path = Path(frappe_info.get("path", ""))
            app_json = frappe_path / "app.json"
            if app_json.exists():
                try:
                    with open(app_json, "r") as f:
                        app_data = json.load(f)
                        self.frappe_version = app_data.get("version")
                except (json.JSONDecodeError, IOError):
                    pass

    def _check_compatibility(self) -> List[Dict]:
        """Check ERPNext/Frappe version compatibility."""
        issues = []

        if not self.erpnext_version or not self.frappe_version:
            return issues

        # Extract major version
        erpnext_major = self._extract_major_version(self.erpnext_version)
        frappe_major = self._extract_major_version(self.frappe_version)

        if not erpnext_major or not frappe_major:
            return issues

        # Check compatibility matrix
        if erpnext_major in self.COMPATIBILITY_MATRIX:
            expected_frappe = self.COMPATIBILITY_MATRIX[erpnext_major]["frappe"]
            if frappe_major != expected_frappe:
                issues.append(
                    {
                        "type": "version_mismatch",
                        "severity": "HIGH",
                        "message": f"ERPNext v{erpnext_major} requires Frappe v{expected_frappe}, but Frappe v{frappe_major} is installed",
                        "erpnext_version": self.erpnext_version,
                        "frappe_version": self.frappe_version,
                        "expected_frappe": expected_frappe,
                    }
                )
        else:
            issues.append(
                {
                    "type": "unknown_version",
                    "severity": "MEDIUM",
                    "message": f"Unknown ERPNext version {erpnext_major} - compatibility cannot be verified",
                    "erpnext_version": self.erpnext_version,
                }
            )

        return issues

    def _check_end_of_life(self) -> List[Dict]:
        """Check for end-of-life versions."""
        issues = []

        if not self.erpnext_version:
            return issues

        erpnext_major = self._extract_major_version(self.erpnext_version)

        # Known EOL versions (this would be updated based on actual EOL dates)
        eol_versions = ["11", "10"]  # Example

        if erpnext_major in eol_versions:
            issues.append(
                {
                    "type": "end_of_life",
                    "severity": "CRITICAL",
                    "message": f"ERPNext v{erpnext_major} is end-of-life and no longer supported",
                    "erpnext_version": self.erpnext_version,
                }
            )

        return issues

    def _extract_major_version(self, version_str: str) -> Optional[str]:
        """Extract major version number from version string."""
        if not version_str:
            return None

        try:
            # Try parsing with packaging
            v = version.parse(version_str)
            return str(v.major)
        except Exception:
            # Fallback: extract first number
            parts = version_str.split(".")
            if parts:
                return parts[0]
            return None

