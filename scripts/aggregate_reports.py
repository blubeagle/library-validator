#!/usr/bin/env python3
"""
Library Validator - Report Aggregator
Combines security scan results into a unified report
"""

import json
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any
import os

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()


def load_json_report(file_path: Path) -> Dict:
    """Load JSON report file, return empty dict if not found or invalid"""
    try:
        if file_path.exists():
            with open(file_path, 'r') as f:
                return json.load(f)
        return {}
    except (json.JSONDecodeError, Exception) as e:
        console.print(f"[yellow]Warning: Could not parse {file_path.name}: {e}[/yellow]")
        return {}


def parse_trivy_report(data: Dict) -> Dict:
    """Parse Trivy vulnerability report"""
    if not data or 'Results' not in data:
        return {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'secrets': 0}

    counts = {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'secrets': 0}

    for result in data.get('Results', []):
        vulns = result.get('Vulnerabilities', [])
        secrets = result.get('Secrets', [])

        counts['secrets'] += len(secrets)

        for vuln in vulns:
            severity = vuln.get('Severity', '').upper()
            counts['total'] += 1
            if severity == 'CRITICAL':
                counts['critical'] += 1
            elif severity == 'HIGH':
                counts['high'] += 1
            elif severity == 'MEDIUM':
                counts['medium'] += 1
            elif severity == 'LOW':
                counts['low'] += 1

    return counts


def parse_semgrep_report(data: Dict) -> Dict:
    """Parse Semgrep SAST report"""
    if not data or 'results' not in data:
        return {'total': 0, 'error': 0, 'warning': 0, 'info': 0}

    counts = {'total': 0, 'error': 0, 'warning': 0, 'info': 0}
    results = data.get('results', [])

    for result in results:
        counts['total'] += 1
        severity = result.get('extra', {}).get('severity', 'INFO').lower()
        if severity in counts:
            counts[severity] += 1

    return counts


def parse_gitleaks_report(data: Dict) -> Dict:
    """Parse GitLeaks secret detection report"""
    if not data:
        return {'secrets_found': 0}

    # GitLeaks returns array of findings
    if isinstance(data, list):
        return {'secrets_found': len(data)}
    return {'secrets_found': 0}


def parse_osv_report(data: Dict) -> Dict:
    """Parse OSV-Scanner report"""
    if not data or 'results' not in data:
        return {'vulnerabilities': 0}

    vuln_count = 0
    for result in data.get('results', []):
        packages = result.get('packages', [])
        for pkg in packages:
            vuln_count += len(pkg.get('vulnerabilities', []))

    return {'vulnerabilities': vuln_count}


def parse_grype_report(data: Dict) -> Dict:
    """Parse Grype vulnerability report"""
    if not data or 'matches' not in data:
        return {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0}

    counts = {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0}

    for match in data.get('matches', []):
        vuln = match.get('vulnerability', {})
        severity = vuln.get('severity', '').lower()
        counts['total'] += 1
        if severity in counts:
            counts[severity] += 1

    return counts


def parse_npm_audit(data: Dict) -> Dict:
    """Parse npm audit report"""
    if not data or 'metadata' not in data:
        return {'total': 0, 'critical': 0, 'high': 0, 'moderate': 0, 'low': 0}

    vulns = data.get('metadata', {}).get('vulnerabilities', {})
    return {
        'total': vulns.get('total', 0),
        'critical': vulns.get('critical', 0),
        'high': vulns.get('high', 0),
        'moderate': vulns.get('moderate', 0),
        'low': vulns.get('low', 0)
    }


def parse_bandit_report(data: Dict) -> Dict:
    """Parse Bandit Python security report"""
    if not data or 'results' not in data:
        return {'total': 0, 'high': 0, 'medium': 0, 'low': 0}

    counts = {'total': 0, 'high': 0, 'medium': 0, 'low': 0}

    for result in data.get('results', []):
        severity = result.get('issue_severity', '').lower()
        counts['total'] += 1
        if severity in counts:
            counts[severity] += 1

    return counts


def generate_summary_table(results: Dict) -> Table:
    """Generate Rich table with scan results"""
    table = Table(title="Security Scan Results", box=box.ROUNDED, show_header=True, header_style="bold magenta")

    table.add_column("Scanner", style="cyan", no_wrap=True)
    table.add_column("Status", justify="center")
    table.add_column("Findings", justify="right", style="yellow")
    table.add_column("Critical/High", justify="right", style="red")

    # Trivy
    trivy = results.get('trivy', {})
    table.add_row(
        "Trivy",
        "✓" if trivy else "⚠",
        str(trivy.get('total', 0)),
        f"{trivy.get('critical', 0)}/{trivy.get('high', 0)}"
    )

    # Semgrep
    semgrep = results.get('semgrep', {})
    table.add_row(
        "Semgrep",
        "✓" if semgrep else "⚠",
        str(semgrep.get('total', 0)),
        str(semgrep.get('error', 0))
    )

    # GitLeaks
    gitleaks = results.get('gitleaks', {})
    secrets = gitleaks.get('secrets_found', 0)
    table.add_row(
        "GitLeaks",
        "✓" if gitleaks else "⚠",
        str(secrets),
        str(secrets) if secrets > 0 else "0"
    )

    # OSV-Scanner
    osv = results.get('osv', {})
    table.add_row(
        "OSV-Scanner",
        "✓" if osv else "⚠",
        str(osv.get('vulnerabilities', 0)),
        "-"
    )

    # Grype
    grype = results.get('grype', {})
    table.add_row(
        "Grype",
        "✓" if grype else "⚠",
        str(grype.get('total', 0)),
        f"{grype.get('critical', 0)}/{grype.get('high', 0)}"
    )

    # npm audit
    npm = results.get('npm', {})
    table.add_row(
        "npm audit",
        "✓" if npm else "⚠",
        str(npm.get('total', 0)),
        f"{npm.get('critical', 0)}/{npm.get('high', 0)}"
    )

    # Bandit
    bandit = results.get('bandit', {})
    table.add_row(
        "Bandit",
        "✓" if bandit else "⚠",
        str(bandit.get('total', 0)),
        str(bandit.get('high', 0))
    )

    return table


def calculate_risk_score(results: Dict) -> tuple[int, str]:
    """Calculate overall risk score (0-100) and level"""
    score = 0

    # Trivy critical/high vulns
    trivy = results.get('trivy', {})
    score += trivy.get('critical', 0) * 10
    score += trivy.get('high', 0) * 5
    score += trivy.get('medium', 0) * 2

    # Secrets are critical
    score += trivy.get('secrets', 0) * 15
    score += results.get('gitleaks', {}).get('secrets_found', 0) * 15

    # Semgrep errors
    score += results.get('semgrep', {}).get('error', 0) * 8

    # Other scanners
    score += results.get('osv', {}).get('vulnerabilities', 0) * 3

    grype = results.get('grype', {})
    score += grype.get('critical', 0) * 10
    score += grype.get('high', 0) * 5

    npm = results.get('npm', {})
    score += npm.get('critical', 0) * 8
    score += npm.get('high', 0) * 4

    score += results.get('bandit', {}).get('high', 0) * 6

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


def main():
    if len(sys.argv) < 2:
        console.print("[red]Error: Report directory not specified[/red]")
        sys.exit(1)

    report_dir = Path(sys.argv[1])
    repo_name = sys.argv[2] if len(sys.argv) > 2 else "Unknown"

    if not report_dir.exists():
        console.print(f"[red]Error: Report directory {report_dir} does not exist[/red]")
        sys.exit(1)

    console.print("\n[bold blue]📊 Aggregating scan results...[/bold blue]\n")

    # Load all reports
    results = {
        'trivy': parse_trivy_report(load_json_report(report_dir / 'trivy-vulnerabilities.json')),
        'semgrep': parse_semgrep_report(load_json_report(report_dir / 'semgrep.json')),
        'gitleaks': parse_gitleaks_report(load_json_report(report_dir / 'gitleaks.json')),
        'osv': parse_osv_report(load_json_report(report_dir / 'osv-scanner.json')),
        'grype': parse_grype_report(load_json_report(report_dir / 'grype.json')),
        'npm': parse_npm_audit(load_json_report(report_dir / 'npm-audit.json')),
        'bandit': parse_bandit_report(load_json_report(report_dir / 'bandit.json')),
    }

    # Display table
    table = generate_summary_table(results)
    console.print(table)
    console.print()

    # Calculate risk score
    risk_score, risk_level, risk_color = calculate_risk_score(results)

    panel = Panel(
        f"[bold]Risk Score:[/bold] [{risk_color}]{risk_score}/100[/{risk_color}]\n"
        f"[bold]Risk Level:[/bold] [{risk_color}]{risk_level}[/{risk_color}]",
        title="Overall Security Assessment",
        border_style=risk_color
    )
    console.print(panel)
    console.print()

    # Write text summary
    summary_file = report_dir / 'summary.txt'
    with open(summary_file, 'w') as f:
        f.write(f"Library Security Validator - Scan Report\n")
        f.write(f"{'=' * 50}\n\n")
        f.write(f"Repository: {repo_name}\n")
        f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Risk Score: {risk_score}/100\n")
        f.write(f"Risk Level: {risk_level}\n\n")

        f.write(f"Scanner Results:\n")
        f.write(f"{'-' * 50}\n")
        f.write(f"Trivy: {results['trivy'].get('total', 0)} vulnerabilities ")
        f.write(f"({results['trivy'].get('critical', 0)} critical, {results['trivy'].get('high', 0)} high)\n")
        f.write(f"Secrets Found: {results['trivy'].get('secrets', 0) + results['gitleaks'].get('secrets_found', 0)}\n")
        f.write(f"Semgrep: {results['semgrep'].get('total', 0)} issues\n")
        f.write(f"OSV-Scanner: {results['osv'].get('vulnerabilities', 0)} vulnerabilities\n")
        f.write(f"Grype: {results['grype'].get('total', 0)} vulnerabilities\n")
        f.write(f"npm audit: {results['npm'].get('total', 0)} vulnerabilities\n")
        f.write(f"Bandit: {results['bandit'].get('total', 0)} issues\n")

    console.print(f"[green]✓ Summary saved to: {summary_file}[/green]")

    # Determine exit code
    exit_code = 0
    if risk_score >= 70:
        exit_code = 2  # Critical
        console.print("[red]❌ Critical security issues detected![/red]")
    elif risk_score >= 40:
        exit_code = 1  # High
        console.print("[yellow]⚠ High severity issues detected[/yellow]")
    else:
        console.print("[green]✅ No critical security issues detected[/green]")

    # Write exit code for bash script
    (report_dir / 'exit_code.txt').write_text(str(exit_code))

    sys.exit(exit_code)


if __name__ == '__main__':
    main()
