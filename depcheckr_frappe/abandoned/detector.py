"""Abandoned app detection based on repository activity."""

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

import requests


class AbandonedAppDetector:
    """Detects abandoned or inactive Frappe apps."""

    GITHUB_API_BASE = "https://api.github.com/repos"

    def __init__(self, offline: bool = False):
        """Initialize abandoned app detector.

        Args:
            offline: If True, skip API calls
        """
        self.offline = offline
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "DepCheckr-Frappe/0.1.0", "Accept": "application/vnd.github.v3+json"}
        )

    def analyze_apps(self, apps: Dict[str, Dict]) -> Dict:
        """Analyze apps for abandonment signals.

        Args:
            apps: Dictionary of app information

        Returns:
            Dictionary with abandonment analysis results
        """
        if self.offline:
            return {
                "abandoned_apps": [],
                "inactive_apps": [],
                "total_analyzed": 0,
            }

        abandoned = []
        inactive = []

        for app_name, app_info in apps.items():
            analysis = self._analyze_app(app_name, app_info)
            if analysis:
                if analysis.get("abandoned"):
                    abandoned.append(analysis)
                elif analysis.get("inactive"):
                    inactive.append(analysis)

        return {
            "abandoned_apps": abandoned,
            "inactive_apps": inactive,
            "total_analyzed": len(apps),
        }

    def _analyze_app(self, app_name: str, app_info: Dict) -> Optional[Dict]:
        """Analyze a single app for abandonment signals."""
        # Try to extract repository URL from app.json or hooks.py
        repo_url = self._extract_repo_url(app_info)

        if not repo_url:
            return None

        # Parse GitHub repository
        github_info = self._parse_github_url(repo_url)
        if not github_info:
            return None

        # Fetch repository information
        repo_data = self._fetch_repo_info(github_info["owner"], github_info["repo"])
        if not repo_data:
            return None

        # Analyze repository status
        analysis = {
            "app": app_name,
            "repository": repo_url,
            "abandoned": False,
            "inactive": False,
            "issues": [],
        }

        # Check if archived
        if repo_data.get("archived"):
            analysis["abandoned"] = True
            analysis["issues"].append(
                {
                    "type": "archived",
                    "severity": "HIGH",
                    "message": "Repository is archived",
                }
            )

        # Check last commit date
        last_commit = self._get_last_commit_date(github_info["owner"], github_info["repo"])
        if last_commit:
            days_since_commit = (datetime.now() - last_commit).days
            analysis["last_commit_days"] = days_since_commit

            if days_since_commit > 730:  # 2 years
                analysis["abandoned"] = True
                analysis["issues"].append(
                    {
                        "type": "no_commits",
                        "severity": "HIGH",
                        "message": f"No commits in {days_since_commit} days",
                    }
                )
            elif days_since_commit > 365:  # 1 year
                analysis["inactive"] = True
                analysis["issues"].append(
                    {
                        "type": "inactive",
                        "severity": "MEDIUM",
                        "message": f"Last commit was {days_since_commit} days ago",
                    }
                )

        # Check stars and activity
        stars = repo_data.get("stargazers_count", 0)
        if stars < 10 and analysis.get("last_commit_days", 0) > 180:
            analysis["inactive"] = True
            analysis["issues"].append(
                {
                    "type": "low_activity",
                    "severity": "MEDIUM",
                    "message": f"Low activity: {stars} stars, last commit {analysis.get('last_commit_days', 0)} days ago",
                }
            )

        return analysis

    def _extract_repo_url(self, app_info: Dict) -> Optional[str]:
        """Extract repository URL from app information."""
        # Try app.json
        app_path = Path(app_info.get("path", ""))
        app_json = app_path / "app.json"
        if app_json.exists():
            try:
                with open(app_json, "r") as f:
                    app_data = json.load(f)
                    repo_url = app_data.get("repository_url") or app_data.get("source")
                    if repo_url:
                        return repo_url
            except (json.JSONDecodeError, IOError):
                pass

        return None

    def _parse_github_url(self, url: str) -> Optional[Dict]:
        """Parse GitHub URL to extract owner and repo."""
        # Handle various GitHub URL formats
        patterns = [
            r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?/?$",
            r"git@github\.com:([^/]+)/([^/]+?)(?:\.git)?$",
        ]

        for pattern in patterns:
            match = re.search(pattern, url)
            if match:
                return {"owner": match.group(1), "repo": match.group(2)}

        return None

    def _fetch_repo_info(self, owner: str, repo: str) -> Optional[Dict]:
        """Fetch repository information from GitHub API."""
        try:
            url = f"{self.GITHUB_API_BASE}/{owner}/{repo}"
            response = self.session.get(url, timeout=10)

            if response.status_code == 200:
                return response.json()
            elif response.status_code == 404:
                return None
        except requests.RequestException:
            pass

        return None

    def _get_last_commit_date(self, owner: str, repo: str) -> Optional[datetime]:
        """Get the date of the last commit."""
        try:
            url = f"{self.GITHUB_API_BASE}/{owner}/{repo}/commits"
            response = self.session.get(url, params={"per_page": 1}, timeout=10)

            if response.status_code == 200:
                commits = response.json()
                if commits:
                    commit_date_str = commits[0]["commit"]["committer"]["date"]
                    return datetime.fromisoformat(commit_date_str.replace("Z", "+00:00"))
        except (requests.RequestException, KeyError, ValueError):
            pass

        return None

