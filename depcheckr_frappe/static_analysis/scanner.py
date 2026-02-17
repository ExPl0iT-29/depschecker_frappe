"""Static code analysis for Frappe security patterns."""

import ast
import re
from pathlib import Path
from typing import Dict, List, Tuple


class StaticAnalyzer:
    """Scans Frappe code for security patterns and smells."""

    SECURITY_PATTERNS = [
        {
            "name": "unsafe_sql_no_params",
            "pattern": r'frappe\.db\.sql\s*\(\s*["\']',
            "severity": "HIGH",
            "description": "Direct SQL query without parameterization",
        },
        {
            "name": "whitelist_no_auth",
            "pattern": r'@frappe\.whitelist\s*\(\s*\)',
            "severity": "MEDIUM",
            "description": "Whitelisted function without authentication check",
        },
        {
            "name": "ignore_permissions",
            "pattern": r'ignore_permissions\s*=\s*True',
            "severity": "HIGH",
            "description": "ignore_permissions=True may bypass security",
        },
        {
            "name": "hardcoded_password",
            "pattern": r'(password|pwd|secret|api_key)\s*=\s*["\'][^"\']+["\']',
            "severity": "CRITICAL",
            "description": "Potential hardcoded credentials",
        },
        {
            "name": "raw_sql_execution",
            "pattern": r'frappe\.db\.sql\s*\([^)]*\)',
            "severity": "MEDIUM",
            "description": "Raw SQL execution detected",
        },
    ]

    def __init__(self, bench_path: str):
        """Initialize static analyzer.

        Args:
            bench_path: Path to bench directory
        """
        self.bench_path = Path(bench_path)
        self.apps_path = self.bench_path / "apps"

    def scan_apps(self, app_names: List[str] = None) -> List[Dict]:
        """Scan apps for security patterns.

        Args:
            app_names: Optional list of app names to scan. If None, scans all apps.

        Returns:
            List of security findings
        """
        findings = []

        if not self.apps_path.exists():
            return findings

        apps_to_scan = app_names or [
            d.name
            for d in self.apps_path.iterdir()
            if d.is_dir() and not d.name.startswith(".")
        ]

        for app_name in apps_to_scan:
            app_dir = self.apps_path / app_name
            if app_dir.exists():
                app_findings = self._scan_app(app_dir, app_name)
                findings.extend(app_findings)

        return findings

    def _scan_app(self, app_dir: Path, app_name: str) -> List[Dict]:
        """Scan a single app for security patterns."""
        findings = []

        # Scan Python files
        for py_file in app_dir.rglob("*.py"):
            # Skip certain directories
            if any(
                skip in str(py_file)
                for skip in ["__pycache__", ".git", "node_modules", "dist", "build"]
            ):
                continue

            file_findings = self._scan_file(py_file, app_name)
            findings.extend(file_findings)

        return findings

    def _scan_file(self, file_path: Path, app_name: str) -> List[Dict]:
        """Scan a single Python file."""
        findings = []

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
                lines = content.splitlines()

            # Pattern-based scanning
            for pattern_info in self.SECURITY_PATTERNS:
                matches = re.finditer(pattern_info["pattern"], content, re.MULTILINE)
                for match in matches:
                    line_num = content[: match.start()].count("\n") + 1
                    line_content = lines[line_num - 1] if line_num <= len(lines) else ""

                    # Additional validation for some patterns
                    if not self._validate_finding(
                        pattern_info["name"], match.group(), line_content
                    ):
                        continue

                    findings.append(
                        {
                            "app": app_name,
                            "file": str(file_path.relative_to(self.bench_path)),
                            "line": line_num,
                            "pattern": pattern_info["name"],
                            "severity": pattern_info["severity"],
                            "description": pattern_info["description"],
                            "code_snippet": line_content.strip(),
                            "match": match.group(),
                        }
                    )

            # AST-based analysis for more complex patterns
            ast_findings = self._analyze_ast(file_path, app_name, content)
            findings.extend(ast_findings)

        except (IOError, UnicodeDecodeError, SyntaxError):
            pass

        return findings

    def _validate_finding(self, pattern_name: str, match: str, line: str) -> bool:
        """Validate if a pattern match is a real security issue."""
        # Filter out false positives
        if pattern_name == "unsafe_sql_no_params":
            # Check if parameters are used elsewhere in the line
            if "%s" in line or "%(" in line or "?" in line:
                return False

        if pattern_name == "hardcoded_password":
            # Skip if it's a comment or docstring
            if line.strip().startswith("#") or '"""' in line or "'''" in line:
                return False
            # Skip common false positives
            if any(
                skip in line.lower()
                for skip in ["password_field", "password_type", "password_hash"]
            ):
                return False

        return True

    def _analyze_ast(self, file_path: Path, app_name: str, content: str) -> List[Dict]:
        """Perform AST-based analysis."""
        findings = []

        try:
            tree = ast.parse(content, filename=str(file_path))

            for node in ast.walk(tree):
                # Check for frappe.db.sql calls without proper parameterization
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute):
                        if (
                            isinstance(node.func.value, ast.Attribute)
                            and node.func.value.attr == "db"
                            and isinstance(node.func.value.value, ast.Name)
                            and node.func.value.value.id == "frappe"
                            and node.func.attr == "sql"
                        ):
                            # Check if arguments are properly parameterized
                            if len(node.args) == 1:
                                # Only one argument - likely unsafe
                                findings.append(
                                    {
                                        "app": app_name,
                                        "file": str(file_path.relative_to(self.bench_path)),
                                        "line": node.lineno,
                                        "pattern": "unsafe_sql_ast",
                                        "severity": "HIGH",
                                        "description": "SQL query without parameters (AST analysis)",
                                        "code_snippet": "",
                                    }
                                )

        except SyntaxError:
            pass

        return findings

