"""Patch and migration risk analyzer."""

import re
from pathlib import Path
from typing import Dict, List, Optional


class PatchAnalyzer:
    """Analyzes patches and migrations for risks."""

    def __init__(self, bench_path: str, apps: Dict[str, Dict]):
        """Initialize patch analyzer.

        Args:
            bench_path: Path to bench directory
            apps: Dictionary of app information
        """
        self.bench_path = Path(bench_path)
        self.apps = apps

    def analyze(self) -> Dict:
        """Analyze patches across all apps.

        Returns:
            Dictionary with patch analysis results
        """
        all_patches = []
        issues = []

        for app_name, app_info in self.apps.items():
            app_path = Path(app_info.get("path", ""))
            patches = app_info.get("patches", [])

            for patch_name in patches:
                patch_info = self._analyze_patch(app_name, app_path, patch_name)
                if patch_info:
                    all_patches.append(patch_info)
                    if patch_info.get("issues"):
                        issues.extend(patch_info["issues"])

        return {
            "patches": all_patches,
            "total_count": len(all_patches),
            "issues": issues,
            "broken_patches": [p for p in all_patches if p.get("broken")],
            "missing_patches": [p for p in all_patches if p.get("missing")],
        }

    def _analyze_patch(
        self, app_name: str, app_path: Path, patch_name: str
    ) -> Optional[Dict]:
        """Analyze a single patch.

        Args:
            app_name: Name of the app
            app_path: Path to app directory
            patch_name: Name of the patch

        Returns:
            Dictionary with patch information
        """
        patch_info = {
            "app": app_name,
            "name": patch_name,
            "path": None,
            "exists": False,
            "broken": False,
            "missing": False,
            "issues": [],
        }

        # Try to find patch file
        # Patches are typically in patches/ directory
        patches_dir = app_path / "patches"
        if patches_dir.exists():
            # Look for patch file (could be .py or .json)
            patch_files = list(patches_dir.glob(f"{patch_name}.py")) + list(
                patches_dir.glob(f"{patch_name}.json")
            )

            if patch_files:
                patch_info["path"] = str(patch_files[0].relative_to(self.bench_path))
                patch_info["exists"] = True

                # Check if patch file is valid
                patch_issues = self._validate_patch_file(patch_files[0])
                patch_info["issues"].extend(patch_issues)
                if patch_issues:
                    patch_info["broken"] = True
            else:
                patch_info["missing"] = True
                patch_info["issues"].append(
                    {
                        "type": "missing_patch",
                        "severity": "MEDIUM",
                        "message": f"Patch '{patch_name}' referenced in patches.txt but file not found",
                    }
                )

        else:
            patch_info["missing"] = True
            patch_info["issues"].append(
                {
                    "type": "missing_patches_dir",
                    "severity": "LOW",
                    "message": f"Patches directory not found for app '{app_name}'",
                }
            )

        return patch_info

    def _validate_patch_file(self, patch_path: Path) -> List[Dict]:
        """Validate a patch file for issues."""
        issues = []

        try:
            if patch_path.suffix == ".py":
                # Check Python patch file
                with open(patch_path, "r", encoding="utf-8") as f:
                    content = f.read()

                # Check for common issues
                if "execute" not in content and "migrate" not in content:
                    issues.append(
                        {
                            "type": "invalid_patch",
                            "severity": "LOW",
                            "message": "Patch file does not appear to contain migration logic",
                        }
                    )

                # Check for syntax errors (basic)
                try:
                    compile(content, str(patch_path), "exec")
                except SyntaxError as e:
                    issues.append(
                        {
                            "type": "syntax_error",
                            "severity": "HIGH",
                            "message": f"Syntax error in patch file: {e}",
                        }
                    )

        except IOError:
            issues.append(
                {
                    "type": "read_error",
                    "severity": "MEDIUM",
                    "message": "Could not read patch file",
                }
            )

        return issues

    def check_patch_order(self) -> List[Dict]:
        """Check for potential patch ordering issues."""
        issues = []

        # This would require tracking patch dependencies
        # For now, return empty list
        return issues

