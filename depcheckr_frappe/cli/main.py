"""Main CLI entry point."""

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from depcheckr_frappe.abandoned.detector import AbandonedAppDetector
from depcheckr_frappe.apps.analyzer import AppAnalyzer
from depcheckr_frappe.apps.graph import AppDependencyGraph
from depcheckr_frappe.bench.detector import BenchDetector
from depcheckr_frappe.config.analyzer import ConfigAnalyzer
from depcheckr_frappe.doctypes.analyzer import DoctypeAnalyzer
from depcheckr_frappe.erpnext.analyzer import ERPNextAnalyzer
from depcheckr_frappe.patches.analyzer import PatchAnalyzer
from depcheckr_frappe.python.analyzer import PythonAnalyzer
from depcheckr_frappe.report.generator import ReportGenerator
from depcheckr_frappe.risk_engine.scorer import RiskScorer
from depcheckr_frappe.static_analysis.scanner import StaticAnalyzer
from depcheckr_frappe.vulnerability.scanner import VulnerabilityScanner

console = Console()


@click.command()
@click.argument("bench_path", type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option(
    "--doctype-graph",
    is_flag=True,
    help="Enable deep doctype parsing",
)
@click.option(
    "--no-python-scan",
    is_flag=True,
    help="Skip Python vulnerability scanning",
)
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "moderate", "low"], case_sensitive=False),
    help="Exit with non-zero code if risk severity is at or above this level",
)
@click.option(
    "--ci-mode",
    is_flag=True,
    help="JSON output only (for CI/CD)",
)
@click.option(
    "--include-dev",
    is_flag=True,
    help="Include development apps",
)
@click.option(
    "--offline",
    is_flag=True,
    help="Disable API calls (skip vulnerability and abandoned app checks)",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Output file path (auto-detects format from extension)",
)
def main(
    bench_path: str,
    doctype_graph: bool,
    no_python_scan: bool,
    fail_on: str,
    ci_mode: bool,
    include_dev: bool,
    offline: bool,
    output: str,
):
    """DepCheckr-Frappe: Dependency Graph & Risk Auditor for Python + Frappe/ERPNext Projects."""
    bench_path = str(Path(bench_path).resolve())

    # Detect bench structure
    with console.status("[bold green]Detecting bench structure..."):
        detector = BenchDetector(bench_path)
        if not detector.detect():
            console.print("[bold red]Error:[/bold red] Not a valid Frappe Bench structure")
            sys.exit(1)

        bench_info = detector.get_info()
        python_executable = detector.get_python_executable()

    console.print(f"[green]✓[/green] Bench detected: {bench_info['path']}")

    # Initialize analysis results
    analysis_results = {"bench": bench_info}

    # Python dependency analysis
    if not no_python_scan:
        with console.status("[bold green]Analyzing Python dependencies..."):
            python_analyzer = PythonAnalyzer(bench_path, python_executable)
            python_results = python_analyzer.analyze()
            analysis_results["python_dependencies"] = python_results

            # Vulnerability scanning
            if not offline:
                vuln_scanner = VulnerabilityScanner(offline=offline)
                packages = [
                    {"name": d.get("name"), "installed_version": d.get("installed_version")}
                    for d in python_results.get("dependencies", [])
                    if d.get("installed_version")
                ]
                vulnerabilities = vuln_scanner.scan_packages(packages)
                analysis_results["python_vulnerabilities"] = vulnerabilities
            else:
                analysis_results["python_vulnerabilities"] = []

        console.print(
            f"[green]✓[/green] Found {len(python_results.get('dependencies', []))} Python dependencies"
        )

    # App analysis
    with console.status("[bold green]Analyzing Frappe apps..."):
        app_analyzer = AppAnalyzer(bench_path)
        app_results = app_analyzer.analyze(include_dev=include_dev)
        apps = app_analyzer.get_apps()
        analysis_results["apps"] = app_results

        # Build dependency graph
        app_graph = AppDependencyGraph(apps)
        circular_deps = app_graph.find_circular_dependencies()
        missing_deps = app_graph.get_missing_dependencies()
        analysis_results["app_dependency_graph"] = {
            "circular_dependencies": circular_deps,
            "missing_dependencies": missing_deps,
            "orphan_apps": app_graph.get_orphan_apps(),
        }

    console.print(f"[green]✓[/green] Analyzed {len(apps)} apps")

    # Doctype analysis (if enabled)
    if doctype_graph:
        with console.status("[bold green]Analyzing doctypes..."):
            doctype_analyzer = DoctypeAnalyzer(bench_path)
            doctype_results = doctype_analyzer.analyze()
            analysis_results["doctypes"] = doctype_results
            analysis_results["doctype_issues"] = {
                "circular_references": doctype_analyzer.find_circular_references(),
                "broken_references": doctype_analyzer.find_broken_references(),
                "orphan_doctypes": doctype_analyzer.find_orphan_doctypes(),
            }

        console.print(
            f"[green]✓[/green] Analyzed {doctype_results.get('total_count', 0)} doctypes"
        )

    # Static analysis
    with console.status("[bold green]Scanning for security patterns..."):
        static_analyzer = StaticAnalyzer(bench_path)
        static_findings = static_analyzer.scan_apps(list(apps.keys()))
        analysis_results["static_analysis"] = static_findings

    console.print(f"[green]✓[/green] Found {len(static_findings)} security findings")

    # ERPNext compatibility
    with console.status("[bold green]Checking ERPNext compatibility..."):
        erpnext_analyzer = ERPNextAnalyzer(bench_path, apps)
        erpnext_results = erpnext_analyzer.analyze()
        analysis_results["erpnext_compatibility"] = erpnext_results

    # Patch analysis
    with console.status("[bold green]Analyzing patches..."):
        patch_analyzer = PatchAnalyzer(bench_path, apps)
        patch_results = patch_analyzer.analyze()
        analysis_results["patch_analysis"] = patch_results
        analysis_results["patch_issues"] = patch_results.get("issues", [])

    # Abandoned app detection
    if not offline:
        with console.status("[bold green]Checking app maintenance status..."):
            abandoned_detector = AbandonedAppDetector(offline=offline)
            abandoned_results = abandoned_detector.analyze_apps(apps)
            analysis_results["abandoned_apps"] = abandoned_results

    # Configuration analysis
    with console.status("[bold green]Analyzing configuration..."):
        config_analyzer = ConfigAnalyzer(bench_path)
        config_results = config_analyzer.analyze()
        analysis_results["config_risks"] = config_results.get("risks", [])

    # Calculate risk score
    with console.status("[bold green]Calculating risk score..."):
        risk_scorer = RiskScorer()
        risk_score = risk_scorer.calculate_score(analysis_results)
        analysis_results["risk_score"] = risk_score

    # Generate reports
    report_generator = ReportGenerator(analysis_results)

    # Determine output format
    if ci_mode:
        # CI mode: JSON only
        json_output = report_generator.generate_json()
        console.print(json_output)
        if output:
            report_generator.generate_json(output)
    else:
        # Interactive mode
        composite_score = risk_score.get("composite_score", 0)
        severity = risk_score.get("severity", "UNKNOWN")

        # Display summary table
        table = Table(title="Risk Summary")
        table.add_column("Category", style="cyan")
        table.add_column("Score", style="magenta")
        table.add_column("Status", style="green")

        for category, score in risk_score.get("category_scores", {}).items():
            status = "✓" if score < 20 else "⚠" if score < 50 else "✗"
            table.add_row(category.replace("_", " ").title(), f"{score:.1f}", status)

        console.print(table)
        console.print(f"\n[bold]Composite Risk Score:[/bold] {composite_score}/100")
        console.print(f"[bold]Severity:[/bold] {severity}")

        # Generate reports
        if output:
            output_path = Path(output)
            if output_path.suffix == ".html":
                report_generator.generate_html(output)
                console.print(f"\n[green]✓[/green] HTML report saved to {output}")
            elif output_path.suffix == ".json":
                report_generator.generate_json(output)
                console.print(f"\n[green]✓[/green] JSON report saved to {output}")
            else:
                # Default to markdown
                report_generator.generate_markdown(output)
                console.print(f"\n[green]✓[/green] Markdown report saved to {output}")
        else:
            # Generate markdown to console
            md_report = report_generator.generate_markdown()
            console.print("\n" + "=" * 80)
            console.print(md_report)

    # Check fail-on condition
    if fail_on:
        severity_levels = {"critical": 71, "high": 41, "moderate": 21, "low": 0}
        threshold = severity_levels.get(fail_on.lower(), 0)
        if composite_score >= threshold:
            console.print(f"\n[bold red]Risk score ({composite_score}) exceeds threshold ({threshold})[/bold red]")
            sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()

