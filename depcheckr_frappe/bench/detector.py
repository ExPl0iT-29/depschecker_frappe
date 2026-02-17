"""Bench structure detection module."""

import json
import os
from pathlib import Path
from typing import Dict, List, Optional


class BenchDetector:
    """Detects and validates Frappe Bench structure."""

    BENCH_INDICATORS = [
        "sites",
        "apps",
        "Procfile",
        "common_site_config.json",
        "env",
    ]

    def __init__(self, bench_path: str):
        """Initialize bench detector.

        Args:
            bench_path: Path to potential bench directory
        """
        self.bench_path = Path(bench_path).resolve()
        self.is_bench = False
        self.bench_info: Dict = {}

    def detect(self) -> bool:
        """Detect if the path is a valid Frappe Bench.

        Returns:
            True if bench structure is detected
        """
        if not self.bench_path.exists():
            return False

        indicators_found = []
        for indicator in self.BENCH_INDICATORS:
            indicator_path = self.bench_path / indicator
            if indicator_path.exists():
                indicators_found.append(indicator)

        # Require at least 3 indicators to be confident
        self.is_bench = len(indicators_found) >= 3

        if self.is_bench:
            self._collect_bench_info(indicators_found)

        return self.is_bench

    def _collect_bench_info(self, indicators: List[str]) -> None:
        """Collect information about the bench structure."""
        self.bench_info = {
            "path": str(self.bench_path),
            "indicators_found": indicators,
            "apps_path": str(self.bench_path / "apps"),
            "sites_path": str(self.bench_path / "sites"),
            "env_path": str(self.bench_path / "env"),
        }

        # Read common_site_config.json if available
        config_path = self.bench_path / "common_site_config.json"
        if config_path.exists():
            try:
                with open(config_path, "r") as f:
                    self.bench_info["common_config"] = json.load(f)
            except (json.JSONDecodeError, IOError):
                self.bench_info["common_config"] = {}

        # Detect installed apps
        apps_txt_path = self.bench_path / "sites" / "apps.txt"
        if apps_txt_path.exists():
            try:
                with open(apps_txt_path, "r") as f:
                    self.bench_info["installed_apps"] = [
                        line.strip() for line in f if line.strip()
                    ]
            except IOError:
                self.bench_info["installed_apps"] = []
        else:
            self.bench_info["installed_apps"] = []

        # Detect apps directory contents
        apps_dir = self.bench_path / "apps"
        if apps_dir.exists():
            self.bench_info["available_apps"] = [
                d.name
                for d in apps_dir.iterdir()
                if d.is_dir() and not d.name.startswith(".")
            ]
        else:
            self.bench_info["available_apps"] = []

    def get_python_executable(self) -> Optional[str]:
        """Get path to bench Python executable.

        Returns:
            Path to Python executable or None
        """
        if not self.is_bench:
            return None

        env_path = self.bench_path / "env"
        if not env_path.exists():
            return None

        # Try common Python executable paths
        python_paths = [
            env_path / "bin" / "python",
            env_path / "bin" / "python3",
            env_path / "Scripts" / "python.exe",  # Windows
        ]

        for python_path in python_paths:
            if python_path.exists():
                return str(python_path)

        return None

    def get_info(self) -> Dict:
        """Get collected bench information.

        Returns:
            Dictionary with bench information
        """
        return self.bench_info.copy()

