#!/usr/bin/env python3
"""
Report aggregation module.

Combines security scan results into unified reports (text, HTML).
"""

import json
from pathlib import Path
from datetime import datetime
from importlib.resources import files as package_files

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from jinja2 import Environment, FileSystemLoader, BaseLoader

console = Console()


def load_json_report(file_path: Path) -> dict:
    """Load JSON report file, return empty dict if not found or invalid."""
    try:
        if file_path.exists():
            with open(file_path, "r") as f:
                return json.load(f)
        return {}
    except (json.JSONDecodeError, Exception) as e:
        console.print(f"[yellow]Warning: Could not parse {file_path.name}: {e}[/yellow]")
        return {}


def parse_trivy_report(data: dict) -> dict:
    """Parse Trivy vulnerability report."""
    if not data or "Results" not in data:
        return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "secrets": 0}

    counts = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "secrets": 0}

    for result in data.get("Results", []):
        vulns = result.get("Vulnerabilities", [])
        secrets = result.get("Secrets", [])

        counts["secrets"] += len(secrets)

        for vuln in vulns:
            severity = vuln.get("Severity", "").upper()
            counts["total"] += 1
            if severity == "CRITICAL":
                counts["critical"] += 1
            elif severity == "HIGH":
                counts["high"] += 1
            elif severity == "MEDIUM":
                counts["medium"] += 1
            elif severity == "LOW":
                counts["low"] += 1

    return counts


def parse_semgrep_report(data: dict) -> dict:
    """Parse Semgrep SAST report."""
    if not data or "results" not in data:
        return {"total": 0, "error": 0, "warning": 0, "info": 0}

    counts = {"total": 0, "error": 0, "warning": 0, "info": 0}
    results = data.get("results", [])

    for result in results:
        counts["total"] += 1
        severity = result.get("extra", {}).get("severity", "INFO").lower()
        if severity in counts:
            counts[severity] += 1

    return counts


def parse_gitleaks_report(data: dict) -> dict:
    """Parse GitLeaks secret detection report."""
    if not data:
        return {"secrets_found": 0}

    # GitLeaks returns array of findings
    if isinstance(data, list):
        return {"secrets_found": len(data)}
    return {"secrets_found": 0}


def parse_osv_report(data: dict) -> dict:
    """Parse OSV-Scanner report."""
    if not data or "results" not in data:
        return {"vulnerabilities": 0}

    vuln_count = 0
    for result in data.get("results", []):
        packages = result.get("packages", [])
        for pkg in packages:
            vuln_count += len(pkg.get("vulnerabilities", []))

    return {"vulnerabilities": vuln_count}


def parse_grype_report(data: dict) -> dict:
    """Parse Grype vulnerability report."""
    if not data or "matches" not in data:
        return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}

    counts = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}

    for match in data.get("matches", []):
        vuln = match.get("vulnerability", {})
        severity = vuln.get("severity", "").lower()
        counts["total"] += 1
        if severity in counts:
            counts[severity] += 1

    return counts


def parse_npm_audit(data: dict) -> dict:
    """Parse npm audit report."""
    if not data or "metadata" not in data:
        return {"total": 0, "critical": 0, "high": 0, "moderate": 0, "low": 0}

    vulns = data.get("metadata", {}).get("vulnerabilities", {})
    return {
        "total": vulns.get("total", 0),
        "critical": vulns.get("critical", 0),
        "high": vulns.get("high", 0),
        "moderate": vulns.get("moderate", 0),
        "low": vulns.get("low", 0),
    }


def parse_bandit_report(data: dict) -> dict:
    """Parse Bandit Python security report."""
    if not data or "results" not in data:
        return {"total": 0, "high": 0, "medium": 0, "low": 0}

    counts = {"total": 0, "high": 0, "medium": 0, "low": 0}

    for result in data.get("results", []):
        severity = result.get("issue_severity", "").lower()
        counts["total"] += 1
        if severity in counts:
            counts[severity] += 1

    return counts


class ReportAggregator:
    """Aggregates scan results and generates reports."""

    def __init__(self, report_dir: Path, repository: str):
        """
        Initialize the report aggregator.

        Args:
            report_dir: Directory containing scanner output files
            repository: Repository URL or path that was scanned
        """
        self.report_dir = Path(report_dir)
        self.repository = repository
        self.results: dict = {}

    def generate_report(self) -> int:
        """
        Generate all reports and return exit code.

        Returns:
            Exit code (0=low risk, 1=high risk, 2=critical)
        """
        console.print("\n[bold blue]📊 Aggregating scan results...[/bold blue]\n")

        # Load all reports
        self.results = {
            "trivy": parse_trivy_report(
                load_json_report(self.report_dir / "trivy-vulnerabilities.json")
            ),
            "semgrep": parse_semgrep_report(
                load_json_report(self.report_dir / "semgrep.json")
            ),
            "gitleaks": parse_gitleaks_report(
                load_json_report(self.report_dir / "gitleaks.json")
            ),
            "osv": parse_osv_report(
                load_json_report(self.report_dir / "osv-scanner.json")
            ),
            "grype": parse_grype_report(
                load_json_report(self.report_dir / "grype.json")
            ),
            "npm": parse_npm_audit(
                load_json_report(self.report_dir / "npm-audit.json")
            ),
            "bandit": parse_bandit_report(
                load_json_report(self.report_dir / "bandit.json")
            ),
        }

        # Display table
        table = self._generate_summary_table()
        console.print(table)
        console.print()

        # Calculate risk score
        risk_score, risk_level, risk_color = self._calculate_risk_score()

        # Display risk panel
        panel = Panel(
            f"[bold]Risk Score:[/bold] [{risk_color}]{risk_score}/100[/{risk_color}]\n"
            f"[bold]Risk Level:[/bold] [{risk_color}]{risk_level}[/{risk_color}]",
            title="Overall Security Assessment",
            border_style=risk_color,
        )
        console.print(panel)
        console.print()

        # Write text summary
        self._write_text_summary(risk_score, risk_level)

        # Generate HTML report
        try:
            self._generate_html_report(risk_score, risk_level)
        except Exception as e:
            console.print(f"[yellow]Warning: Could not generate HTML report: {e}[/yellow]")

        # Determine exit code
        if risk_score >= 70:
            exit_code = 2  # Critical
            console.print("[red]❌ Critical security issues detected![/red]")
        elif risk_score >= 40:
            exit_code = 1  # High
            console.print("[yellow]⚠ High severity issues detected[/yellow]")
        else:
            exit_code = 0
            console.print("[green]✅ No critical security issues detected[/green]")

        # Write exit code file
        (self.report_dir / "exit_code.txt").write_text(str(exit_code))

        return exit_code

    def _generate_summary_table(self) -> Table:
        """Generate Rich table with scan results."""
        table = Table(
            title="Security Scan Results",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold magenta",
        )

        table.add_column("Scanner", style="cyan", no_wrap=True)
        table.add_column("Status", justify="center")
        table.add_column("Findings", justify="right", style="yellow")
        table.add_column("Critical/High", justify="right", style="red")

        # Trivy
        trivy = self.results.get("trivy", {})
        table.add_row(
            "Trivy",
            "✓" if trivy else "⚠",
            str(trivy.get("total", 0)),
            f"{trivy.get('critical', 0)}/{trivy.get('high', 0)}",
        )

        # Semgrep
        semgrep = self.results.get("semgrep", {})
        table.add_row(
            "Semgrep",
            "✓" if semgrep else "⚠",
            str(semgrep.get("total", 0)),
            str(semgrep.get("error", 0)),
        )

        # GitLeaks
        gitleaks = self.results.get("gitleaks", {})
        secrets = gitleaks.get("secrets_found", 0)
        table.add_row(
            "GitLeaks",
            "✓" if gitleaks else "⚠",
            str(secrets),
            str(secrets) if secrets > 0 else "0",
        )

        # OSV-Scanner
        osv = self.results.get("osv", {})
        table.add_row(
            "OSV-Scanner",
            "✓" if osv else "⚠",
            str(osv.get("vulnerabilities", 0)),
            "-",
        )

        # Grype
        grype = self.results.get("grype", {})
        table.add_row(
            "Grype",
            "✓" if grype else "⚠",
            str(grype.get("total", 0)),
            f"{grype.get('critical', 0)}/{grype.get('high', 0)}",
        )

        # npm audit
        npm = self.results.get("npm", {})
        table.add_row(
            "npm audit",
            "✓" if npm else "⚠",
            str(npm.get("total", 0)),
            f"{npm.get('critical', 0)}/{npm.get('high', 0)}",
        )

        # Bandit
        bandit = self.results.get("bandit", {})
        table.add_row(
            "Bandit",
            "✓" if bandit else "⚠",
            str(bandit.get("total", 0)),
            str(bandit.get("high", 0)),
        )

        return table

    def _calculate_risk_score(self) -> tuple[int, str, str]:
        """Calculate overall risk score (0-100) and level."""
        score = 0

        # Trivy critical/high vulns
        trivy = self.results.get("trivy", {})
        score += trivy.get("critical", 0) * 10
        score += trivy.get("high", 0) * 5
        score += trivy.get("medium", 0) * 2

        # Secrets are critical
        score += trivy.get("secrets", 0) * 15
        score += self.results.get("gitleaks", {}).get("secrets_found", 0) * 15

        # Semgrep errors
        score += self.results.get("semgrep", {}).get("error", 0) * 8

        # Other scanners
        score += self.results.get("osv", {}).get("vulnerabilities", 0) * 3

        grype = self.results.get("grype", {})
        score += grype.get("critical", 0) * 10
        score += grype.get("high", 0) * 5

        npm = self.results.get("npm", {})
        score += npm.get("critical", 0) * 8
        score += npm.get("high", 0) * 4

        score += self.results.get("bandit", {}).get("high", 0) * 6

        # Cap at 100
        score = min(score, 100)

        # Determine level
        if score >= 70:
            level = "CRITICAL"
            color = "red"
        elif score >= 40:
            level = "HIGH"
            color = "yellow"
        elif score >= 20:
            level = "MEDIUM"
            color = "yellow"
        else:
            level = "LOW"
            color = "green"

        return score, level, color

    def _write_text_summary(self, risk_score: int, risk_level: str) -> None:
        """Write text summary file."""
        summary_file = self.report_dir / "summary.txt"
        with open(summary_file, "w") as f:
            f.write("Library Security Validator - Scan Report\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"Repository: {self.repository}\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Risk Score: {risk_score}/100\n")
            f.write(f"Risk Level: {risk_level}\n\n")

            f.write("Scanner Results:\n")
            f.write("-" * 50 + "\n")

            trivy = self.results.get("trivy", {})
            f.write(
                f"Trivy: {trivy.get('total', 0)} vulnerabilities "
                f"({trivy.get('critical', 0)} critical, {trivy.get('high', 0)} high)\n"
            )
            f.write(
                f"Secrets Found: {trivy.get('secrets', 0) + self.results.get('gitleaks', {}).get('secrets_found', 0)}\n"
            )
            f.write(f"Semgrep: {self.results.get('semgrep', {}).get('total', 0)} issues\n")
            f.write(
                f"OSV-Scanner: {self.results.get('osv', {}).get('vulnerabilities', 0)} vulnerabilities\n"
            )
            f.write(f"Grype: {self.results.get('grype', {}).get('total', 0)} vulnerabilities\n")
            f.write(f"npm audit: {self.results.get('npm', {}).get('total', 0)} vulnerabilities\n")
            f.write(f"Bandit: {self.results.get('bandit', {}).get('total', 0)} issues\n")

        console.print(f"[green]✓ Summary saved to: {summary_file}[/green]")

    def _extract_vulnerability_samples(self) -> dict[str, list[str]]:
        """Extract all vulnerabilities from each scanner for display."""
        samples: dict[str, list[str]] = {}

        # Trivy
        trivy_data = load_json_report(self.report_dir / "trivy-vulnerabilities.json")
        trivy_samples = []
        for result in trivy_data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []):
                trivy_samples.append(
                    f"[{vuln.get('Severity', 'UNKNOWN')}] {vuln.get('VulnerabilityID', 'N/A')} - "
                    f"{vuln.get('PkgName', 'unknown')}@{vuln.get('InstalledVersion', 'unknown')} "
                    f"(Fixed in: {vuln.get('FixedVersion', 'N/A')})"
                )
        samples["trivy"] = trivy_samples

        # Semgrep
        semgrep_data = load_json_report(self.report_dir / "semgrep.json")
        semgrep_samples = []
        for result in semgrep_data.get("results", []):
            semgrep_samples.append(
                f"[{result.get('extra', {}).get('severity', 'INFO')}] {result.get('check_id', 'N/A')} "
                f"in {result.get('path', 'unknown')}:{result.get('start', {}).get('line', '?')} - "
                f"{result.get('extra', {}).get('message', 'No message')[:100]}..."
            )
        samples["semgrep"] = semgrep_samples

        # GitLeaks
        gitleaks_data = load_json_report(self.report_dir / "gitleaks.json")
        gitleaks_samples = []
        if isinstance(gitleaks_data, list):
            for secret in gitleaks_data:
                gitleaks_samples.append(
                    f"{secret.get('Description', 'Secret detected')} in "
                    f"{secret.get('File', 'unknown')}:{secret.get('StartLine', '?')}"
                )
        samples["gitleaks"] = gitleaks_samples

        # Grype
        grype_data = load_json_report(self.report_dir / "grype.json")
        grype_samples = []
        for match in grype_data.get("matches", []):
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})
            fix_versions = vuln.get("fix", {}).get("versions", [])
            fix_str = fix_versions[0] if fix_versions else "N/A"
            grype_samples.append(
                f"[{vuln.get('severity', 'UNKNOWN').upper()}] {vuln.get('id', 'N/A')} - "
                f"{artifact.get('name', 'unknown')}@{artifact.get('version', 'unknown')} "
                f"(Fixed in: {fix_str})"
            )
        samples["grype"] = grype_samples

        # OSV
        osv_data = load_json_report(self.report_dir / "osv-scanner.json")
        osv_samples = []
        for result in osv_data.get("results", []):
            for pkg in result.get("packages", []):
                for vuln in pkg.get("vulnerabilities", []):
                    osv_samples.append(
                        f"{vuln.get('id', 'N/A')} - {vuln.get('summary', 'No summary')[:100]}..."
                    )
        samples["osv"] = osv_samples

        # npm audit
        npm_data = load_json_report(self.report_dir / "npm-audit.json")
        npm_samples = []
        if "vulnerabilities" in npm_data:
            for pkg_name, vuln_info in npm_data.get("vulnerabilities", {}).items():
                if isinstance(vuln_info, dict):
                    severity = vuln_info.get("severity", "UNKNOWN").upper()
                    via = vuln_info.get("via", [])
                    title = (
                        via[0].get("title", "No title")
                        if isinstance(via, list) and len(via) > 0 and isinstance(via[0], dict)
                        else "Vulnerability"
                    )
                    npm_samples.append(f"[{severity}] {pkg_name} - {title}")
        samples["npm"] = npm_samples

        # Bandit
        bandit_data = load_json_report(self.report_dir / "bandit.json")
        bandit_samples = []
        for result in bandit_data.get("results", []):
            bandit_samples.append(
                f"[{result.get('issue_severity', 'UNKNOWN').upper()}] {result.get('test_id', 'N/A')} - "
                f"{result.get('issue_text', 'No description')} in "
                f"{result.get('filename', 'unknown')}:{result.get('line_number', '?')}"
            )
        samples["bandit"] = bandit_samples

        return samples

    def _analyze_data_leakage(self) -> list[dict[str, str]]:
        """Analyze GitLeaks results for potential data leakage risks."""
        risks = []

        gitleaks_data = load_json_report(self.report_dir / "gitleaks.json")

        if not isinstance(gitleaks_data, list):
            return risks

        for secret in gitleaks_data:
            description = secret.get("Description", "")
            file_path = secret.get("File", "")
            line = secret.get("StartLine", 0)

            # Skip test files and documentation
            if any(
                x in file_path.lower()
                for x in ["/test", ".test.", "example", "docs/", "readme"]
            ):
                continue

            if "JWT" in description or "JSON Web Token" in description:
                risks.append(
                    {
                        "type": "JWT Token Detected",
                        "description": "A JSON Web Token was found which could provide unauthorized access.",
                        "file": file_path,
                        "line": line,
                    }
                )
            elif "API Key" in description and "Generic" not in description:
                risks.append(
                    {
                        "type": "API Key Exposure",
                        "description": "An API key was detected which could grant access to external services.",
                        "file": file_path,
                        "line": line,
                    }
                )
            elif any(x in description for x in ["Password", "Secret", "Token"]):
                risks.append(
                    {
                        "type": "Credentials Detected",
                        "description": description,
                        "file": file_path,
                        "line": line,
                    }
                )

        return risks

    def _prepare_scanner_data(self, samples: dict) -> list[dict]:
        """Prepare scanner data for HTML template."""
        scanners = []

        # Trivy
        trivy = self.results.get("trivy", {})
        scanners.append(
            {
                "name": "Trivy - Vulnerabilities & Secrets",
                "status": "success",
                "duration": "~15",
                "has_findings": trivy.get("total", 0) > 0 or trivy.get("secrets", 0) > 0,
                "findings_count": trivy.get("total", 0) + trivy.get("secrets", 0),
                "critical": trivy.get("critical", 0),
                "high": trivy.get("high", 0),
                "medium": trivy.get("medium", 0),
                "low": trivy.get("low", 0),
                "summary": f"Found {trivy.get('total', 0)} vulnerabilities and {trivy.get('secrets', 0)} secrets",
                "samples": samples.get("trivy", []),
            }
        )

        # Semgrep
        semgrep = self.results.get("semgrep", {})
        scanners.append(
            {
                "name": "Semgrep - Static Analysis",
                "status": "success",
                "duration": "~15",
                "has_findings": semgrep.get("total", 0) > 0,
                "findings_count": semgrep.get("total", 0),
                "critical": semgrep.get("error", 0),
                "summary": f"Detected {semgrep.get('total', 0)} code security issues",
                "samples": samples.get("semgrep", []),
            }
        )

        # GitLeaks
        gitleaks = self.results.get("gitleaks", {})
        secrets_count = gitleaks.get("secrets_found", 0)
        scanners.append(
            {
                "name": "GitLeaks - Secret Detection",
                "status": "success",
                "duration": "~15",
                "has_findings": secrets_count > 0,
                "findings_count": secrets_count,
                "critical": secrets_count,
                "summary": f"Found {secrets_count} potential secrets",
                "samples": samples.get("gitleaks", []),
            }
        )

        # OSV-Scanner
        osv = self.results.get("osv", {})
        scanners.append(
            {
                "name": "OSV-Scanner - Dependency Vulnerabilities",
                "status": "success",
                "duration": "~15",
                "has_findings": osv.get("vulnerabilities", 0) > 0,
                "findings_count": osv.get("vulnerabilities", 0),
                "summary": f"Identified {osv.get('vulnerabilities', 0)} dependency vulnerabilities",
                "samples": samples.get("osv", []),
            }
        )

        # Grype
        grype = self.results.get("grype", {})
        scanners.append(
            {
                "name": "Grype - Vulnerability Scanning",
                "status": "success",
                "duration": "~15",
                "has_findings": grype.get("total", 0) > 0,
                "findings_count": grype.get("total", 0),
                "critical": grype.get("critical", 0),
                "high": grype.get("high", 0),
                "medium": grype.get("medium", 0),
                "low": grype.get("low", 0),
                "summary": f"Discovered {grype.get('total', 0)} vulnerabilities",
                "samples": samples.get("grype", []),
            }
        )

        # npm audit
        npm = self.results.get("npm", {})
        scanners.append(
            {
                "name": "npm audit - Node.js Dependencies",
                "status": "success",
                "duration": "~15",
                "has_findings": npm.get("total", 0) > 0,
                "findings_count": npm.get("total", 0),
                "critical": npm.get("critical", 0),
                "high": npm.get("high", 0),
                "medium": npm.get("moderate", 0),
                "low": npm.get("low", 0),
                "summary": f"Found {npm.get('total', 0)} npm package vulnerabilities",
                "samples": samples.get("npm", []),
            }
        )

        # Bandit
        bandit = self.results.get("bandit", {})
        scanners.append(
            {
                "name": "Bandit - Python Security",
                "status": "success",
                "duration": "~15",
                "has_findings": bandit.get("total", 0) > 0,
                "findings_count": bandit.get("total", 0),
                "high": bandit.get("high", 0),
                "medium": bandit.get("medium", 0),
                "low": bandit.get("low", 0),
                "summary": f"Detected {bandit.get('total', 0)} Python security issues",
                "samples": samples.get("bandit", []),
            }
        )

        return scanners

    def _generate_html_report(self, risk_score: int, risk_level: str) -> None:
        """Generate HTML report using Jinja2 template."""
        samples = self._extract_vulnerability_samples()
        data_leakage = self._analyze_data_leakage()
        scanners = self._prepare_scanner_data(samples)

        # Calculate severity totals
        severity_data = {
            "critical": (
                self.results.get("trivy", {}).get("critical", 0)
                + self.results.get("grype", {}).get("critical", 0)
                + self.results.get("npm", {}).get("critical", 0)
            ),
            "high": (
                self.results.get("trivy", {}).get("high", 0)
                + self.results.get("grype", {}).get("high", 0)
                + self.results.get("npm", {}).get("high", 0)
                + self.results.get("bandit", {}).get("high", 0)
            ),
            "medium": (
                self.results.get("trivy", {}).get("medium", 0)
                + self.results.get("grype", {}).get("medium", 0)
                + self.results.get("npm", {}).get("moderate", 0)
                + self.results.get("bandit", {}).get("medium", 0)
            ),
            "low": (
                self.results.get("trivy", {}).get("low", 0)
                + self.results.get("grype", {}).get("low", 0)
                + self.results.get("npm", {}).get("low", 0)
                + self.results.get("bandit", {}).get("low", 0)
            ),
            "info": 0,
        }

        # Load template
        try:
            # Try loading from package resources
            template_content = (
                package_files("library_validator") / "templates" / "report.html.jinja2"
            ).read_text()
            env = Environment(loader=BaseLoader())
            template = env.from_string(template_content)
        except (FileNotFoundError, TypeError):
            # Fallback for development
            project_root = Path(__file__).parent.parent.parent
            template_dir = project_root / "templates"
            if not template_dir.exists():
                template_dir = Path(__file__).parent / "templates"
            env = Environment(loader=FileSystemLoader(str(template_dir)))
            template = env.get_template("report.html.jinja2")

        # Prepare template data
        now = datetime.now()
        template_data = {
            "scan_date": now.strftime("%Y-%m-%d"),
            "scan_time": now.strftime("%H:%M:%S"),
            "repo_url": self.repository,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "total_duration": 120,
            "scanners": scanners,
            "data_leakage_risks": data_leakage,
            "severity_data": severity_data,
        }

        # Render and save
        html_content = template.render(**template_data)
        html_file = self.report_dir / "report.html"
        html_file.write_text(html_content)

        console.print(f"[green]✓ HTML report generated: {html_file}[/green]")
