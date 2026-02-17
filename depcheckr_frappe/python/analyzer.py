"""Python dependency analysis module."""

import json
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Set

import yaml


class PythonAnalyzer:
    """Analyzes Python dependencies from various sources."""

    def __init__(self, bench_path: str, python_executable: Optional[str] = None):
        """Initialize Python analyzer.

        Args:
            bench_path: Path to bench directory
            python_executable: Optional path to Python executable
        """
        self.bench_path = Path(bench_path)
        self.python_executable = python_executable or "python"
        self.dependencies: List[Dict] = []
        self.installed_packages: Dict[str, str] = {}

    def analyze(self) -> Dict:
        """Analyze Python dependencies.

        Returns:
            Dictionary with dependency information
        """
        # Collect from multiple sources
        requirements_deps = self._parse_requirements()
        pyproject_deps = self._parse_pyproject()
        installed_deps = self._get_installed_packages()

        # Merge dependencies
        all_deps = {}
        for dep in requirements_deps + pyproject_deps:
            name = dep.get("name", "").lower()
            if name:
                all_deps[name] = dep

        # Enrich with installed versions
        for name, version in installed_deps.items():
            name_lower = name.lower()
            if name_lower in all_deps:
                all_deps[name_lower]["installed_version"] = version
            else:
                all_deps[name_lower] = {
                    "name": name,
                    "installed_version": version,
                    "source": "installed",
                }

        self.dependencies = list(all_deps.values())

        return {
            "dependencies": self.dependencies,
            "total_count": len(self.dependencies),
            "sources": {
                "requirements_txt": len(requirements_deps),
                "pyproject_toml": len(pyproject_deps),
                "installed": len(installed_deps),
            },
        }

    def _parse_requirements(self) -> List[Dict]:
        """Parse requirements.txt files."""
        dependencies = []
        requirements_files = [
            self.bench_path / "requirements.txt",
            self.bench_path / "apps" / "frappe" / "requirements.txt",
            self.bench_path / "apps" / "erpnext" / "requirements.txt",
        ]

        for req_file in requirements_files:
            if req_file.exists():
                try:
                    with open(req_file, "r") as f:
                        for line in f:
                            line = line.strip()
                            if not line or line.startswith("#"):
                                continue

                            # Parse requirement line
                            dep = self._parse_requirement_line(line)
                            if dep:
                                dep["source_file"] = str(req_file.relative_to(self.bench_path))
                                dependencies.append(dep)
                except IOError:
                    pass

        return dependencies

    def _parse_requirement_line(self, line: str) -> Optional[Dict]:
        """Parse a single requirement line."""
        # Remove comments
        line = line.split("#")[0].strip()
        if not line:
            return None

        # Handle -e editable installs
        if line.startswith("-e "):
            line = line[3:].strip()

        # Parse package specifiers
        parts = line.split("==")
        if len(parts) == 2:
            name = parts[0].strip()
            version = parts[1].strip()
            return {"name": name, "specifier": f"=={version}", "source": "requirements.txt"}

        parts = line.split(">=")
        if len(parts) == 2:
            name = parts[0].strip()
            version = parts[1].strip()
            return {"name": name, "specifier": f">={version}", "source": "requirements.txt"}

        # Just package name
        if line and not line.startswith("-"):
            return {"name": line.strip(), "source": "requirements.txt"}

        return None

    def _parse_pyproject(self) -> List[Dict]:
        """Parse pyproject.toml files."""
        dependencies = []
        pyproject_files = [
            self.bench_path / "pyproject.toml",
        ]

        for pyproject_file in pyproject_files:
            if pyproject_file.exists():
                try:
                    # Try parsing as TOML (simplified - full TOML parsing would need tomli/tomllib)
                    with open(pyproject_file, "r") as f:
                        content = f.read()
                        # Basic extraction - in production, use proper TOML parser
                        # This is a simplified version
                        if "[project]" in content or "[tool.poetry]" in content:
                            # Would need proper TOML parsing here
                            pass
                except IOError:
                    pass

        return dependencies

    def _get_installed_packages(self) -> Dict[str, str]:
        """Get installed packages using pip freeze or pipdeptree."""
        installed = {}

        # Try pip freeze first
        try:
            result = subprocess.run(
                [self.python_executable, "-m", "pip", "freeze"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if "==" in line:
                        name, version = line.split("==", 1)
                        installed[name.strip().lower()] = version.strip()
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # Try pipdeptree for better dependency tree
        try:
            result = subprocess.run(
                [self.python_executable, "-m", "pipdeptree", "--json"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if result.returncode == 0:
                tree_data = json.loads(result.stdout)
                self._extract_from_pipdeptree(tree_data, installed)
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            pass

        self.installed_packages = installed
        return installed

    def _extract_from_pipdeptree(self, tree_data: List[Dict], installed: Dict[str, str]) -> None:
        """Extract package versions from pipdeptree JSON output."""
        for item in tree_data:
            package_name = item.get("package", {}).get("key", "").lower()
            package_version = item.get("package", {}).get("installed_version", "")
            if package_name and package_version:
                installed[package_name] = package_version

            # Recursively process dependencies
            dependencies = item.get("dependencies", [])
            if dependencies:
                self._extract_from_pipdeptree(dependencies, installed)

