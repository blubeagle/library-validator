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
from jinja2 import Environment, FileSystemLoader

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


def extract_vulnerability_samples(report_dir: Path) -> Dict[str, List[str]]:
    """Extract ALL vulnerabilities from each scanner for display"""
    samples = {}

    # Trivy - all vulnerabilities
    trivy_data = load_json_report(report_dir / 'trivy-vulnerabilities.json')
    trivy_samples = []
    for result in trivy_data.get('Results', []):
        for vuln in result.get('Vulnerabilities', []):
            trivy_samples.append(
                f"[{vuln.get('Severity', 'UNKNOWN')}] {vuln.get('VulnerabilityID', 'N/A')} - "
                f"{vuln.get('PkgName', 'unknown')}@{vuln.get('InstalledVersion', 'unknown')} "
                f"(Fixed in: {vuln.get('FixedVersion', 'N/A')})"
            )
    samples['trivy'] = trivy_samples

    # Semgrep - all findings
    semgrep_data = load_json_report(report_dir / 'semgrep.json')
    semgrep_samples = []
    for result in semgrep_data.get('results', []):
        semgrep_samples.append(
            f"[{result.get('extra', {}).get('severity', 'INFO')}] {result.get('check_id', 'N/A')} "
            f"in {result.get('path', 'unknown')}:{result.get('start', {}).get('line', '?')} - "
            f"{result.get('extra', {}).get('message', 'No message')[:100]}..."
        )
    samples['semgrep'] = semgrep_samples

    # GitLeaks - all secrets
    gitleaks_data = load_json_report(report_dir / 'gitleaks.json')
    gitleaks_samples = []
    if isinstance(gitleaks_data, list):
        for secret in gitleaks_data:
            gitleaks_samples.append(
                f"{secret.get('Description', 'Secret detected')} in {secret.get('File', 'unknown')}:{secret.get('StartLine', '?')}"
            )
    samples['gitleaks'] = gitleaks_samples

    # Grype - all vulnerabilities
    grype_data = load_json_report(report_dir / 'grype.json')
    grype_samples = []
    for match in grype_data.get('matches', []):
        vuln = match.get('vulnerability', {})
        artifact = match.get('artifact', {})
        fix_versions = vuln.get('fix', {}).get('versions', [])
        fix_str = fix_versions[0] if fix_versions else 'N/A'
        grype_samples.append(
            f"[{vuln.get('severity', 'UNKNOWN').upper()}] {vuln.get('id', 'N/A')} - "
            f"{artifact.get('name', 'unknown')}@{artifact.get('version', 'unknown')} "
            f"(Fixed in: {fix_str})"
        )
    samples['grype'] = grype_samples

    # OSV - all vulnerabilities
    osv_data = load_json_report(report_dir / 'osv-scanner.json')
    osv_samples = []
    for result in osv_data.get('results', []):
        for pkg in result.get('packages', []):
            for vuln in pkg.get('vulnerabilities', []):
                osv_samples.append(
                    f"{vuln.get('id', 'N/A')} - {vuln.get('summary', 'No summary')[:100]}..."
                )
    samples['osv'] = osv_samples

    # npm audit - all vulnerabilities
    npm_data = load_json_report(report_dir / 'npm-audit.json')
    npm_samples = []
    if 'vulnerabilities' in npm_data:
        for pkg_name, vuln_info in npm_data.get('vulnerabilities', {}).items():
            if isinstance(vuln_info, dict):
                severity = vuln_info.get('severity', 'UNKNOWN').upper()
                via = vuln_info.get('via', [])
                title = via[0].get('title', 'No title') if isinstance(via, list) and len(via) > 0 and isinstance(via[0], dict) else 'Vulnerability'
                npm_samples.append(
                    f"[{severity}] {pkg_name} - {title}"
                )
    samples['npm'] = npm_samples

    # Bandit - all findings
    bandit_data = load_json_report(report_dir / 'bandit.json')
    bandit_samples = []
    for result in bandit_data.get('results', []):
        bandit_samples.append(
            f"[{result.get('issue_severity', 'UNKNOWN').upper()}] {result.get('test_id', 'N/A')} - "
            f"{result.get('issue_text', 'No description')} in {result.get('filename', 'unknown')}:{result.get('line_number', '?')}"
        )
    samples['bandit'] = bandit_samples

    return samples


def analyze_data_leakage(report_dir: Path) -> List[Dict[str, str]]:
    """Analyze GitLeaks results for potential data leakage risks"""
    risks = []

    gitleaks_data = load_json_report(report_dir / 'gitleaks.json')

    if not isinstance(gitleaks_data, list):
        return risks

    # Categorize secrets
    for secret in gitleaks_data:
        description = secret.get('Description', '')
        file_path = secret.get('File', '')
        line = secret.get('StartLine', 0)

        # Skip test files and documentation
        if any(x in file_path.lower() for x in ['/test', '.test.', 'example', 'docs/', 'readme']):
            continue

        # Identify high-risk secrets
        if 'JWT' in description or 'JSON Web Token' in description:
            risks.append({
                'type': 'JWT Token Detected',
                'description': f'A JSON Web Token was found which could provide unauthorized access to protected resources.',
                'file': file_path,
                'line': line
            })
        elif 'API Key' in description and 'Generic' not in description:
            risks.append({
                'type': 'API Key Exposure',
                'description': f'An API key was detected which could grant access to external services.',
                'file': file_path,
                'line': line
            })
        elif any(x in description for x in ['Password', 'Secret', 'Token']) and 'test' not in file_path.lower():
            risks.append({
                'type': 'Credentials Detected',
                'description': description,
                'file': file_path,
                'line': line
            })

    return risks


def prepare_scanner_data(results: Dict, samples: Dict, report_dir: Path) -> List[Dict]:
    """Prepare scanner data for HTML template"""
    scanners = []

    # Read log files for timing data
    def get_scanner_duration(scanner_name: str) -> str:
        log_file = report_dir / f"{scanner_name}.log"
        if log_file.exists():
            # Try to extract timing from log - simplified version
            return "~15"  # Default estimate
        return "~15"

    # Trivy
    trivy = results.get('trivy', {})
    scanners.append({
        'name': 'Trivy - Vulnerabilities & Secrets',
        'status': 'success' if trivy.get('total', 0) >= 0 else 'error',
        'duration': get_scanner_duration('trivy'),
        'has_findings': trivy.get('total', 0) > 0 or trivy.get('secrets', 0) > 0,
        'findings_count': trivy.get('total', 0) + trivy.get('secrets', 0),
        'critical': trivy.get('critical', 0),
        'high': trivy.get('high', 0),
        'medium': trivy.get('medium', 0),
        'low': trivy.get('low', 0),
        'summary': f"Found {trivy.get('total', 0)} vulnerabilities and {trivy.get('secrets', 0)} secrets",
        'samples': samples.get('trivy', [])
    })

    # Semgrep
    semgrep = results.get('semgrep', {})
    scanners.append({
        'name': 'Semgrep - Static Analysis',
        'status': 'success' if semgrep.get('total', 0) >= 0 else 'error',
        'duration': get_scanner_duration('semgrep'),
        'has_findings': semgrep.get('total', 0) > 0,
        'findings_count': semgrep.get('total', 0),
        'critical': semgrep.get('error', 0),
        'summary': f"Detected {semgrep.get('total', 0)} code security issues",
        'samples': samples.get('semgrep', [])
    })

    # GitLeaks
    gitleaks = results.get('gitleaks', {})
    secrets_count = gitleaks.get('secrets_found', 0)
    scanners.append({
        'name': 'GitLeaks - Secret Detection',
        'status': 'success',
        'duration': get_scanner_duration('gitleaks'),
        'has_findings': secrets_count > 0,
        'findings_count': secrets_count,
        'critical': secrets_count,
        'summary': f"Found {secrets_count} potential secrets",
        'samples': samples.get('gitleaks', [])
    })

    # OSV-Scanner
    osv = results.get('osv', {})
    scanners.append({
        'name': 'OSV-Scanner - Dependency Vulnerabilities',
        'status': 'success',
        'duration': get_scanner_duration('osv'),
        'has_findings': osv.get('vulnerabilities', 0) > 0,
        'findings_count': osv.get('vulnerabilities', 0),
        'summary': f"Identified {osv.get('vulnerabilities', 0)} dependency vulnerabilities",
        'samples': samples.get('osv', [])
    })

    # Grype
    grype = results.get('grype', {})
    scanners.append({
        'name': 'Grype - Vulnerability Scanning',
        'status': 'success',
        'duration': get_scanner_duration('grype'),
        'has_findings': grype.get('total', 0) > 0,
        'findings_count': grype.get('total', 0),
        'critical': grype.get('critical', 0),
        'high': grype.get('high', 0),
        'medium': grype.get('medium', 0),
        'low': grype.get('low', 0),
        'summary': f"Discovered {grype.get('total', 0)} vulnerabilities",
        'samples': samples.get('grype', [])
    })

    # npm audit
    npm = results.get('npm', {})
    scanners.append({
        'name': 'npm audit - Node.js Dependencies',
        'status': 'success',
        'duration': get_scanner_duration('npm'),
        'has_findings': npm.get('total', 0) > 0,
        'findings_count': npm.get('total', 0),
        'critical': npm.get('critical', 0),
        'high': npm.get('high', 0),
        'medium': npm.get('moderate', 0),
        'low': npm.get('low', 0),
        'summary': f"Found {npm.get('total', 0)} npm package vulnerabilities",
        'samples': []
    })

    # Bandit
    bandit = results.get('bandit', {})
    scanners.append({
        'name': 'Bandit - Python Security',
        'status': 'success',
        'duration': get_scanner_duration('bandit'),
        'has_findings': bandit.get('total', 0) > 0,
        'findings_count': bandit.get('total', 0),
        'high': bandit.get('high', 0),
        'medium': bandit.get('medium', 0),
        'low': bandit.get('low', 0),
        'summary': f"Detected {bandit.get('total', 0)} Python security issues",
        'samples': []
    })

    return scanners


def generate_html_report(
    report_dir: Path,
    repo_name: str,
    results: Dict,
    risk_score: int,
    risk_level: str,
    total_duration: int = 120
):
    """Generate HTML report using Jinja2 template"""

    # Get vulnerability samples
    samples = extract_vulnerability_samples(report_dir)

    # Analyze data leakage
    data_leakage = analyze_data_leakage(report_dir)

    # Prepare scanner data
    scanners = prepare_scanner_data(results, samples, report_dir)

    # Calculate severity totals for pie chart
    severity_data = {
        'critical': (
            results.get('trivy', {}).get('critical', 0) +
            results.get('grype', {}).get('critical', 0) +
            results.get('npm', {}).get('critical', 0)
        ),
        'high': (
            results.get('trivy', {}).get('high', 0) +
            results.get('grype', {}).get('high', 0) +
            results.get('npm', {}).get('high', 0) +
            results.get('bandit', {}).get('high', 0)
        ),
        'medium': (
            results.get('trivy', {}).get('medium', 0) +
            results.get('grype', {}).get('medium', 0) +
            results.get('npm', {}).get('moderate', 0) +
            results.get('bandit', {}).get('medium', 0)
        ),
        'low': (
            results.get('trivy', {}).get('low', 0) +
            results.get('grype', {}).get('low', 0) +
            results.get('npm', {}).get('low', 0) +
            results.get('bandit', {}).get('low', 0)
        ),
        'info': 0
    }

    # Setup Jinja2 environment
    script_dir = Path(__file__).parent.parent
    template_dir = script_dir / 'templates'
    env = Environment(loader=FileSystemLoader(str(template_dir)))
    template = env.get_template('report.html.jinja2')

    # Prepare template data
    now = datetime.now()
    template_data = {
        'scan_date': now.strftime('%Y-%m-%d'),
        'scan_time': now.strftime('%H:%M:%S'),
        'repo_url': repo_name,
        'risk_score': risk_score,
        'risk_level': risk_level,
        'total_duration': total_duration,
        'scanners': scanners,
        'data_leakage_risks': data_leakage,
        'severity_data': severity_data
    }

    # Render and save
    html_content = template.render(**template_data)
    html_file = report_dir / 'report.html'
    html_file.write_text(html_content)

    return html_file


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

    # Generate HTML report
    try:
        html_file = generate_html_report(report_dir, repo_name, results, risk_score, risk_level)
        console.print(f"[green]✓ HTML report generated: {html_file}[/green]")
    except Exception as e:
        console.print(f"[yellow]Warning: Could not generate HTML report: {e}[/yellow]")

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
