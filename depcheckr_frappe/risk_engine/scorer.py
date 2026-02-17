"""Risk scoring engine."""

from typing import Dict, List


class RiskScorer:
    """Calculates composite risk scores."""

    # Severity weights
    SEVERITY_WEIGHTS = {
        "CRITICAL": 25,
        "HIGH": 15,
        "MEDIUM": 8,
        "LOW": 3,
        "INFO": 1,
    }

    # Category weights
    CATEGORY_WEIGHTS = {
        "python_vulnerabilities": 0.30,
        "app_security": 0.25,
        "compatibility": 0.20,
        "maintenance": 0.15,
        "configuration": 0.10,
    }

    def __init__(self):
        """Initialize risk scorer."""
        pass

    def calculate_score(self, analysis_results: Dict) -> Dict:
        """Calculate composite risk score.

        Args:
            analysis_results: Dictionary containing all analysis results

        Returns:
            Dictionary with risk score breakdown
        """
        scores = {}

        # Python vulnerabilities score
        python_score = self._score_python_vulnerabilities(
            analysis_results.get("python_vulnerabilities", [])
        )
        scores["python_vulnerabilities"] = python_score

        # App security score
        app_security_score = self._score_app_security(
            analysis_results.get("static_analysis", []),
            analysis_results.get("app_issues", []),
        )
        scores["app_security"] = app_security_score

        # Compatibility score
        compatibility_score = self._score_compatibility(
            analysis_results.get("erpnext_compatibility", {}),
            analysis_results.get("app_dependency_issues", []),
        )
        scores["compatibility"] = compatibility_score

        # Maintenance score
        maintenance_score = self._score_maintenance(
            analysis_results.get("abandoned_apps", []),
            analysis_results.get("patch_issues", []),
        )
        scores["maintenance"] = maintenance_score

        # Configuration score
        config_score = self._score_configuration(
            analysis_results.get("config_risks", [])
        )
        scores["configuration"] = config_score

        # Calculate weighted composite score
        composite_score = sum(
            scores[category] * self.CATEGORY_WEIGHTS.get(category, 0)
            for category in scores
        )

        # Normalize to 0-100
        composite_score = min(100, max(0, composite_score))

        # Determine severity level
        severity = self._determine_severity(composite_score)

        return {
            "composite_score": round(composite_score, 2),
            "severity": severity,
            "category_scores": scores,
            "breakdown": self._generate_breakdown(analysis_results),
        }

    def _score_python_vulnerabilities(self, vulnerabilities: List[Dict]) -> float:
        """Score Python vulnerabilities."""
        if not vulnerabilities:
            return 0

        score = 0
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        # Cap at 100
        return min(100, score)

    def _score_app_security(self, static_findings: List[Dict], app_issues: List[Dict]) -> float:
        """Score app security issues."""
        score = 0

        for finding in static_findings:
            severity = finding.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        for issue in app_issues:
            severity = issue.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        return min(100, score)

    def _score_compatibility(
        self, erpnext_compat: Dict, dependency_issues: List[Dict]
    ) -> float:
        """Score compatibility issues."""
        score = 0

        # ERPNext compatibility issues
        if erpnext_compat.get("compatibility_status") == "incompatible":
            score += 30

        for issue in erpnext_compat.get("issues", []):
            severity = issue.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        # Dependency issues
        for issue in dependency_issues:
            severity = issue.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        return min(100, score)

    def _score_maintenance(
        self, abandoned_apps: List[Dict], patch_issues: List[Dict]
    ) -> float:
        """Score maintenance issues."""
        score = 0

        # Abandoned apps
        for app in abandoned_apps:
            score += 20

        # Inactive apps
        for app in abandoned_apps:
            if app.get("inactive"):
                score += 10

        # Patch issues
        for issue in patch_issues:
            severity = issue.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        return min(100, score)

    def _score_configuration(self, config_risks: List[Dict]) -> float:
        """Score configuration risks."""
        score = 0

        for risk in config_risks:
            severity = risk.get("severity", "MEDIUM").upper()
            weight = self.SEVERITY_WEIGHTS.get(severity, 5)
            score += weight

        return min(100, score)

    def _determine_severity(self, score: float) -> str:
        """Determine severity level from score."""
        if score >= 71:
            return "CRITICAL"
        elif score >= 41:
            return "HIGH"
        elif score >= 21:
            return "MODERATE"
        else:
            return "LOW"

    def _generate_breakdown(self, analysis_results: Dict) -> Dict:
        """Generate detailed breakdown of risk factors."""
        return {
            "vulnerability_count": len(analysis_results.get("python_vulnerabilities", [])),
            "security_findings_count": len(analysis_results.get("static_analysis", [])),
            "compatibility_issues_count": len(
                analysis_results.get("erpnext_compatibility", {}).get("issues", [])
            ),
            "abandoned_apps_count": len(analysis_results.get("abandoned_apps", [])),
            "config_risks_count": len(analysis_results.get("config_risks", [])),
        }

