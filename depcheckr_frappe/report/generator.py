"""Report generator for multiple output formats."""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

from jinja2 import Template


class ReportGenerator:
    """Generates reports in multiple formats."""

    def __init__(self, analysis_results: Dict):
        """Initialize report generator.

        Args:
            analysis_results: Complete analysis results dictionary
        """
        self.results = analysis_results
        self.timestamp = datetime.now().isoformat()

    def generate_markdown(self, output_path: Optional[str] = None) -> str:
        """Generate Markdown report.

        Args:
            output_path: Optional path to save report

        Returns:
            Markdown report content
        """
        md = []
        md.append("# DepCheckr-Frappe Audit Report\n")
        md.append(f"Generated: {self.timestamp}\n\n")

        # Bench Summary
        md.append("## Bench Summary\n\n")
        bench_info = self.results.get("bench", {})
        md.append(f"- **Bench Path**: `{bench_info.get('path', 'N/A')}`\n")
        md.append(f"- **Apps Detected**: {len(bench_info.get('available_apps', []))}\n")
        md.append(f"- **Installed Apps**: {', '.join(bench_info.get('installed_apps', []))}\n\n")

        # Risk Score
        risk_score = self.results.get("risk_score", {})
        composite_score = risk_score.get("composite_score", 0)
        severity = risk_score.get("severity", "UNKNOWN")
        md.append("## Risk Score\n\n")
        md.append(f"**Composite Score**: {composite_score}/100\n")
        md.append(f"**Severity**: {severity}\n\n")

        # Python Dependency Risks
        md.append("## Python Dependency Risks\n\n")
        python_vulns = self.results.get("python_vulnerabilities", [])
        if python_vulns:
            md.append(f"Found {len(python_vulns)} vulnerabilities:\n\n")
            md.append("| Package | Version | Vulnerability | Severity |\n")
            md.append("|---------|---------|---------------|----------|\n")
            for vuln in python_vulns[:20]:  # Limit to first 20
                md.append(
                    f"| {vuln.get('package', 'N/A')} | {vuln.get('version', 'N/A')} | "
                    f"{vuln.get('vulnerability_id', 'N/A')} | {vuln.get('severity', 'N/A')} |\n"
                )
            if len(python_vulns) > 20:
                md.append(f"\n*... and {len(python_vulns) - 20} more*\n")
        else:
            md.append("No Python vulnerabilities detected.\n")
        md.append("\n")

        # App-Level Risks
        md.append("## App-Level Risks\n\n")
        app_graph = self.results.get("app_dependency_graph", {})
        circular_deps = app_graph.get("circular_dependencies", [])
        if circular_deps:
            md.append(f"**Circular Dependencies**: {len(circular_deps)} found\n\n")
            for cycle in circular_deps[:5]:
                md.append(f"- {' → '.join(cycle)}\n")
        else:
            md.append("No circular dependencies detected.\n")
        md.append("\n")

        # Static Analysis Findings
        md.append("## Security Findings\n\n")
        static_findings = self.results.get("static_analysis", [])
        if static_findings:
            md.append(f"Found {len(static_findings)} security issues:\n\n")
            for finding in static_findings[:10]:  # Limit to first 10
                md.append(
                    f"### {finding.get('pattern', 'Unknown')} - {finding.get('severity', 'N/A')}\n"
                )
                md.append(f"- **File**: `{finding.get('file', 'N/A')}`\n")
                md.append(f"- **Line**: {finding.get('line', 'N/A')}\n")
                md.append(f"- **Description**: {finding.get('description', 'N/A')}\n\n")
        else:
            md.append("No security issues detected.\n")
        md.append("\n")

        # ERPNext Compatibility
        md.append("## ERPNext Compatibility\n\n")
        erpnext_compat = self.results.get("erpnext_compatibility", {})
        if erpnext_compat.get("erpnext_detected"):
            md.append(f"- **ERPNext Version**: {erpnext_compat.get('erpnext_version', 'N/A')}\n")
            md.append(f"- **Frappe Version**: {erpnext_compat.get('frappe_version', 'N/A')}\n")
            md.append(
                f"- **Status**: {erpnext_compat.get('compatibility_status', 'unknown')}\n\n"
            )
            issues = erpnext_compat.get("issues", [])
            if issues:
                md.append("**Issues**:\n\n")
                for issue in issues:
                    md.append(
                        f"- [{issue.get('severity', 'N/A')}] {issue.get('message', 'N/A')}\n"
                    )
        else:
            md.append("ERPNext not detected.\n")
        md.append("\n")

        # Configuration Risks
        md.append("## Configuration Risks\n\n")
        config_risks = self.results.get("config_risks", [])
        if config_risks:
            md.append(f"Found {len(config_risks)} configuration issues:\n\n")
            for risk in config_risks:
                md.append(
                    f"- [{risk.get('severity', 'N/A')}] {risk.get('message', 'N/A')} "
                    f"(`{risk.get('file', 'N/A')}`)\n"
                )
        else:
            md.append("No configuration risks detected.\n")
        md.append("\n")

        # Patch Status
        md.append("## Patch Status\n\n")
        patch_analysis = self.results.get("patch_analysis", {})
        broken_patches = patch_analysis.get("broken_patches", [])
        missing_patches = patch_analysis.get("missing_patches", [])
        if broken_patches or missing_patches:
            md.append(f"- **Broken Patches**: {len(broken_patches)}\n")
            md.append(f"- **Missing Patches**: {len(missing_patches)}\n")
        else:
            md.append("All patches appear to be valid.\n")
        md.append("\n")

        # Abandoned Apps
        md.append("## Abandoned Apps\n\n")
        abandoned_analysis = self.results.get("abandoned_apps", {})
        abandoned = abandoned_analysis.get("abandoned_apps", [])
        inactive = abandoned_analysis.get("inactive_apps", [])
        if abandoned or inactive:
            md.append(f"- **Abandoned**: {len(abandoned)}\n")
            md.append(f"- **Inactive**: {len(inactive)}\n")
        else:
            md.append("No abandoned or inactive apps detected.\n")
        md.append("\n")

        content = "".join(md)

        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)

        return content

    def generate_html(self, output_path: Optional[str] = None) -> str:
        """Generate HTML report.

        Args:
            output_path: Optional path to save report

        Returns:
            HTML report content
        """
        # Simple HTML template
        html_template = """
<!DOCTYPE html>
<html>
<head>
    <title>DepCheckr-Frappe Audit Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }
        h1 { color: #333; }
        h2 { color: #555; border-bottom: 2px solid #ddd; padding-bottom: 10px; }
        .risk-score { font-size: 2em; font-weight: bold; padding: 20px; background: #f0f0f0; border-radius: 5px; margin: 20px 0; }
        .risk-critical { color: #d32f2f; }
        .risk-high { color: #f57c00; }
        .risk-moderate { color: #fbc02d; }
        .risk-low { color: #388e3c; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #4CAF50; color: white; }
        .severity-critical { color: #d32f2f; font-weight: bold; }
        .severity-high { color: #f57c00; font-weight: bold; }
        .severity-medium { color: #fbc02d; }
        .severity-low { color: #388e3c; }
        .card { background: #f9f9f9; padding: 15px; margin: 10px 0; border-radius: 5px; border-left: 4px solid #4CAF50; }
    </style>
</head>
<body>
    <div class="container">
        <h1>DepCheckr-Frappe Audit Report</h1>
        <p>Generated: {{ timestamp }}</p>
        
        <div class="risk-score risk-{{ severity.lower() }}">
            Risk Score: {{ composite_score }}/100<br>
            <span style="font-size: 0.6em;">Severity: {{ severity }}</span>
        </div>

        <h2>Bench Summary</h2>
        <div class="card">
            <p><strong>Bench Path:</strong> {{ bench_path }}</p>
            <p><strong>Apps Detected:</strong> {{ app_count }}</p>
        </div>

        <h2>Python Vulnerabilities</h2>
        {% if python_vulns %}
        <table>
            <tr>
                <th>Package</th>
                <th>Version</th>
                <th>Vulnerability</th>
                <th>Severity</th>
            </tr>
            {% for vuln in python_vulns %}
            <tr>
                <td>{{ vuln.package }}</td>
                <td>{{ vuln.version }}</td>
                <td>{{ vuln.vulnerability_id }}</td>
                <td class="severity-{{ vuln.severity.lower() }}">{{ vuln.severity }}</td>
            </tr>
            {% endfor %}
        </table>
        {% else %}
        <p>No Python vulnerabilities detected.</p>
        {% endif %}

        <h2>Security Findings</h2>
        {% if static_findings %}
        <table>
            <tr>
                <th>File</th>
                <th>Line</th>
                <th>Pattern</th>
                <th>Severity</th>
            </tr>
            {% for finding in static_findings %}
            <tr>
                <td>{{ finding.file }}</td>
                <td>{{ finding.line }}</td>
                <td>{{ finding.pattern }}</td>
                <td class="severity-{{ finding.severity.lower() }}">{{ finding.severity }}</td>
            </tr>
            {% endfor %}
        </table>
        {% else %}
        <p>No security issues detected.</p>
        {% endif %}

        <h2>ERPNext Compatibility</h2>
        {% if erpnext_detected %}
        <div class="card">
            <p><strong>ERPNext Version:</strong> {{ erpnext_version }}</p>
            <p><strong>Frappe Version:</strong> {{ frappe_version }}</p>
            <p><strong>Status:</strong> {{ compatibility_status }}</p>
        </div>
        {% else %}
        <p>ERPNext not detected.</p>
        {% endif %}
    </div>
</body>
</html>
        """

        template = Template(html_template)
        risk_score = self.results.get("risk_score", {})
        bench_info = self.results.get("bench", {})

        html = template.render(
            timestamp=self.timestamp,
            composite_score=risk_score.get("composite_score", 0),
            severity=risk_score.get("severity", "UNKNOWN"),
            bench_path=bench_info.get("path", "N/A"),
            app_count=len(bench_info.get("available_apps", [])),
            python_vulns=self.results.get("python_vulnerabilities", [])[:50],
            static_findings=self.results.get("static_analysis", [])[:50],
            erpnext_detected=self.results.get("erpnext_compatibility", {}).get(
                "erpnext_detected", False
            ),
            erpnext_version=self.results.get("erpnext_compatibility", {}).get(
                "erpnext_version", "N/A"
            ),
            frappe_version=self.results.get("erpnext_compatibility", {}).get(
                "frappe_version", "N/A"
            ),
            compatibility_status=self.results.get("erpnext_compatibility", {}).get(
                "compatibility_status", "unknown"
            ),
        )

        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html)

        return html

    def generate_json(self, output_path: Optional[str] = None) -> str:
        """Generate JSON report.

        Args:
            output_path: Optional path to save report

        Returns:
            JSON report content
        """
        # Add metadata
        report_data = {
            "metadata": {
                "generated_at": self.timestamp,
                "tool_version": "0.1.0",
            },
            **self.results,
        }

        json_content = json.dumps(report_data, indent=2, default=str)

        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(json_content)

        return json_content

