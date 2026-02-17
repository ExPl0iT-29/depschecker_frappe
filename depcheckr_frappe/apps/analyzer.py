"""Frappe app dependency analyzer."""

import ast
import json
from pathlib import Path
from typing import Dict, List, Optional, Set


class AppAnalyzer:
    """Analyzes Frappe app dependencies from hooks.py and app.json."""

    def __init__(self, bench_path: str):
        """Initialize app analyzer.

        Args:
            bench_path: Path to bench directory
        """
        self.bench_path = Path(bench_path)
        self.apps_path = self.bench_path / "apps"
        self.apps: Dict[str, Dict] = {}

    def analyze(self, include_dev: bool = False) -> Dict:
        """Analyze all Frappe apps.

        Args:
            include_dev: Include development apps

        Returns:
            Dictionary with app analysis results
        """
        if not self.apps_path.exists():
            return {"apps": [], "total_count": 0}

        app_dirs = [
            d
            for d in self.apps_path.iterdir()
            if d.is_dir() and not d.name.startswith(".")
        ]

        for app_dir in app_dirs:
            app_name = app_dir.name
            app_info = self._analyze_app(app_dir, app_name)
            if app_info:
                self.apps[app_name] = app_info

        return {
            "apps": list(self.apps.values()),
            "total_count": len(self.apps),
        }

    def _analyze_app(self, app_dir: Path, app_name: str) -> Optional[Dict]:
        """Analyze a single Frappe app.

        Args:
            app_dir: Path to app directory
            app_name: Name of the app

        Returns:
            Dictionary with app information
        """
        app_info = {
            "name": app_name,
            "path": str(app_dir),
            "required_apps": [],
            "depends_on": [],
            "modules": [],
            "patches": [],
            "version": None,
            "description": None,
        }

        # Parse hooks.py
        hooks_path = app_dir / "hooks.py"
        if hooks_path.exists():
            hooks_data = self._parse_hooks(hooks_path)
            app_info.update(hooks_data)

        # Parse app.json
        app_json_path = app_dir / "app.json"
        if app_json_path.exists():
            app_json_data = self._parse_app_json(app_json_path)
            app_info.update(app_json_data)

        # Parse modules.txt
        modules_path = app_dir / "modules.txt"
        if modules_path.exists():
            app_info["modules"] = self._parse_modules(modules_path)

        # Parse patches.txt
        patches_path = app_dir / "patches.txt"
        if patches_path.exists():
            app_info["patches"] = self._parse_patches(patches_path)

        return app_info

    def _parse_hooks(self, hooks_path: Path) -> Dict:
        """Parse hooks.py file to extract app dependencies."""
        data = {
            "required_apps": [],
            "depends_on": [],
        }

        try:
            with open(hooks_path, "r", encoding="utf-8") as f:
                content = f.read()

            # Parse Python AST to extract hooks
            tree = ast.parse(content, filename=str(hooks_path))

            for node in ast.walk(tree):
                # Look for hooks dictionary assignments
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id == "hooks":
                            if isinstance(node.value, ast.Dict):
                                # Extract required_apps
                                for key, value in zip(node.value.keys, node.value.values):
                                    if (
                                        isinstance(key, ast.Constant)
                                        and key.value == "required_apps"
                                    ):
                                        if isinstance(value, ast.List):
                                            data["required_apps"] = [
                                                self._extract_string(el)
                                                for el in value.elts
                                                if self._extract_string(el)
                                            ]

                                # Extract depends_on
                                for key, value in zip(node.value.keys, node.value.values):
                                    if (
                                        isinstance(key, ast.Constant)
                                        and key.value == "depends_on"
                                    ):
                                        if isinstance(value, ast.List):
                                            data["depends_on"] = [
                                                self._extract_string(el)
                                                for el in value.elts
                                                if self._extract_string(el)
                                            ]

        except (SyntaxError, IOError, UnicodeDecodeError) as e:
            # Fallback: try simple string matching
            try:
                with open(hooks_path, "r", encoding="utf-8") as f:
                    content = f.read()
                    # Simple regex-like extraction
                    if "required_apps" in content:
                        # This is a fallback - not as reliable as AST parsing
                        pass
            except IOError:
                pass

        return data

    def _extract_string(self, node: ast.AST) -> Optional[str]:
        """Extract string value from AST node."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        elif isinstance(node, ast.Str):  # Python < 3.8 compatibility
            return node.s
        return None

    def _parse_app_json(self, app_json_path: Path) -> Dict:
        """Parse app.json file."""
        data = {}
        try:
            with open(app_json_path, "r", encoding="utf-8") as f:
                app_data = json.load(f)
                data["version"] = app_data.get("version")
                data["description"] = app_data.get("description")
        except (json.JSONDecodeError, IOError):
            pass

        return data

    def _parse_modules(self, modules_path: Path) -> List[str]:
        """Parse modules.txt file."""
        modules = []
        try:
            with open(modules_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        modules.append(line)
        except IOError:
            pass

        return modules

    def _parse_patches(self, patches_path: Path) -> List[str]:
        """Parse patches.txt file."""
        patches = []
        try:
            with open(patches_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        patches.append(line)
        except IOError:
            pass

        return patches

    def get_apps(self) -> Dict[str, Dict]:
        """Get analyzed apps dictionary."""
        return self.apps.copy()

