"""Bench configuration risk analyzer."""

import json
from pathlib import Path
from typing import Dict, List


class ConfigAnalyzer:
    """Analyzes bench configuration for security risks."""

    def __init__(self, bench_path: str):
        """Initialize config analyzer.

        Args:
            bench_path: Path to bench directory
        """
        self.bench_path = Path(bench_path)
        self.sites_path = self.bench_path / "sites"

    def analyze(self) -> Dict:
        """Analyze bench configuration files.

        Returns:
            Dictionary with configuration risk analysis
        """
        risks = []

        # Analyze common_site_config.json
        common_config_path = self.bench_path / "common_site_config.json"
        if common_config_path.exists():
            common_risks = self._analyze_common_config(common_config_path)
            risks.extend(common_risks)

        # Analyze site-specific configs
        if self.sites_path.exists():
            for site_dir in self.sites_path.iterdir():
                if not site_dir.is_dir() or site_dir.name.startswith("."):
                    continue

                site_config_path = site_dir / "site_config.json"
                if site_config_path.exists():
                    site_risks = self._analyze_site_config(site_config_path, site_dir.name)
                    risks.extend(site_risks)

        return {
            "risks": risks,
            "total_count": len(risks),
            "critical_risks": [r for r in risks if r.get("severity") == "CRITICAL"],
            "high_risks": [r for r in risks if r.get("severity") == "HIGH"],
        }

    def _analyze_common_config(self, config_path: Path) -> List[Dict]:
        """Analyze common_site_config.json."""
        risks = []

        try:
            with open(config_path, "r") as f:
                config = json.load(f)

            # Check for debug mode
            if config.get("developer_mode") == 1 or config.get("developer_mode") == True:
                risks.append(
                    {
                        "type": "debug_mode_enabled",
                        "severity": "HIGH",
                        "file": str(config_path.relative_to(self.bench_path)),
                        "message": "Developer mode is enabled - security risk in production",
                    }
                )

            # Check for hardcoded passwords
            db_password = config.get("db_password")
            if db_password and self._looks_like_hardcoded_password(db_password):
                risks.append(
                    {
                        "type": "hardcoded_password",
                        "severity": "CRITICAL",
                        "file": str(config_path.relative_to(self.bench_path)),
                        "message": "Potential hardcoded database password detected",
                    }
                )

            # Check Redis configuration
            redis_cache = config.get("redis_cache")
            redis_queue = config.get("redis_queue")
            redis_socketio = config.get("redis_socketio")

            for redis_key, redis_config in [
                ("redis_cache", redis_cache),
                ("redis_queue", redis_queue),
                ("redis_socketio", redis_socketio),
            ]:
                if isinstance(redis_config, str):
                    # Check if Redis is exposed without password
                    if ":" in redis_config:
                        host, port = redis_config.split(":", 1)
                        if not config.get(f"{redis_key}_password"):
                            risks.append(
                                {
                                    "type": "insecure_redis",
                                    "severity": "MEDIUM",
                                    "file": str(config_path.relative_to(self.bench_path)),
                                    "message": f"{redis_key} configured without password",
                                }
                            )

            # Check socketio port
            socketio_port = config.get("webserver_port")
            if socketio_port and socketio_port < 1024:
                risks.append(
                    {
                        "type": "privileged_port",
                        "severity": "MEDIUM",
                        "file": str(config_path.relative_to(self.bench_path)),
                        "message": f"Webserver port {socketio_port} requires root privileges",
                    }
                )

        except (json.JSONDecodeError, IOError):
            risks.append(
                {
                    "type": "config_parse_error",
                    "severity": "LOW",
                    "file": str(config_path.relative_to(self.bench_path)),
                    "message": "Could not parse configuration file",
                }
            )

        return risks

    def _analyze_site_config(self, config_path: Path, site_name: str) -> List[Dict]:
        """Analyze site-specific site_config.json."""
        risks = []

        try:
            with open(config_path, "r") as f:
                config = json.load(f)

            # Check for maintenance mode
            maintenance_mode = config.get("maintenance_mode")
            if maintenance_mode == 1 or maintenance_mode == True:
                risks.append(
                    {
                        "type": "maintenance_mode",
                        "severity": "INFO",
                        "file": str(config_path.relative_to(self.bench_path)),
                        "site": site_name,
                        "message": "Site is in maintenance mode",
                    }
                )

            # Check for custom database credentials
            db_name = config.get("db_name")
            if db_name and db_name != site_name:
                risks.append(
                    {
                        "type": "custom_db_name",
                        "severity": "LOW",
                        "file": str(config_path.relative_to(self.bench_path)),
                        "site": site_name,
                        "message": f"Custom database name '{db_name}' differs from site name",
                    }
                )

        except (json.JSONDecodeError, IOError):
            pass

        return risks

    def _looks_like_hardcoded_password(self, password: str) -> bool:
        """Heuristic to detect potential hardcoded passwords."""
        # Simple heuristics - could be improved
        if len(password) < 8:
            return True
        if password.isdigit():
            return True
        if password.lower() in ["password", "admin", "root", "frappe"]:
            return True
        return False

