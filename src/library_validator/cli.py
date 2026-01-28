#!/usr/bin/env python3
"""
CLI entry point for library-validator.

Usage:
    validate <repository>
    validate https://github.com/user/repo
    validate /path/to/local/repo
"""

import sys
import subprocess
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel

console = Console()


def check_docker() -> tuple[bool, str]:
    """
    Verify Docker is installed and running.
    
    Returns:
        Tuple of (success, error_message)
    """
    # Check if docker command exists
    try:
        result = subprocess.run(
            ["docker", "--version"],
            capture_output=True,
            timeout=5,
        )
        if result.returncode != 0:
            return False, "Docker is not installed. Please install Docker: https://docs.docker.com/get-docker/"
    except FileNotFoundError:
        return False, "Docker is not installed. Please install Docker: https://docs.docker.com/get-docker/"
    except subprocess.TimeoutExpired:
        return False, "Docker command timed out. Please check your Docker installation."

    # Check if docker daemon is running
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            timeout=10,
        )
        if result.returncode != 0:
            stderr = result.stderr.decode() if result.stderr else ""
            if "Cannot connect to the Docker daemon" in stderr or "Is the docker daemon running" in stderr:
                return False, "Docker daemon is not running. Please start Docker Desktop or run: sudo systemctl start docker"
            return False, f"Docker error: {stderr[:200]}"
    except subprocess.TimeoutExpired:
        return False, "Docker daemon is not responding. Please restart Docker."

    return True, ""


@click.command()
@click.argument("repository")
@click.option(
    "--output", "-o",
    default="./reports",
    type=click.Path(),
    help="Output directory for reports (default: ./reports)",
)
@click.option(
    "--format", "-f",
    type=click.Choice(["html", "text", "all"]),
    default="all",
    help="Report format (default: all)",
)
@click.option(
    "--scanners", "-s",
    multiple=True,
    help="Specific scanners to run (default: all). Can be specified multiple times.",
)
@click.option(
    "--timeout", "-t",
    default=300,
    type=int,
    help="Timeout per scanner in seconds (default: 300)",
)
@click.option(
    "--parallel", "-p",
    default=4,
    type=int,
    help="Max parallel scanners (default: 4)",
)
@click.version_option(package_name="library-validator")
def main(
    repository: str,
    output: str,
    format: str,
    scanners: tuple,
    timeout: int,
    parallel: int,
):
    """
    Scan a repository for security vulnerabilities.

    REPOSITORY can be a Git URL (https://github.com/user/repo) or a local path.

    \b
    Examples:
        validate https://github.com/OWASP/NodeGoat
        validate /path/to/local/repo
        validate https://github.com/user/repo -o ./my-reports
        validate https://github.com/user/repo -s trivy -s semgrep
    """
    # Print header
    console.print()
    console.print(Panel.fit(
        "[bold blue]Library Security Validator[/bold blue]\n"
        "[dim]Comprehensive security scanning pipeline[/dim]",
        border_style="blue",
    ))
    console.print()

    # Check Docker is available
    docker_ok, docker_error = check_docker()
    if not docker_ok:
        console.print(f"[red]Error: {docker_error}[/red]")
        sys.exit(1)

    # Import here to avoid slow startup for --help
    from .scanner import SecurityScanner
    from .aggregator import ReportAggregator

    # Initialize scanner
    scanner = SecurityScanner(
        repository=repository,
        output_dir=Path(output),
        scanners=list(scanners) if scanners else None,
        timeout=timeout,
        max_parallel=parallel,
    )

    try:
        # Run scans
        report_dir = scanner.run()

        # Aggregate results
        console.print("\n[blue]📊 Generating report...[/blue]")
        aggregator = ReportAggregator(report_dir, repository)
        exit_code = aggregator.generate_report()

        # Print completion message
        console.print()
        console.print(Panel.fit(
            f"[green]✓ Scan Complete![/green]\n\n"
            f"[bold]Repository:[/bold] {repository}\n"
            f"[bold]Reports:[/bold] {report_dir}/\n\n"
            f"[dim]View HTML report:[/dim] open {report_dir}/report.html\n"
            f"[dim]View summary:[/dim] cat {report_dir}/summary.txt",
            border_style="green",
        ))

        sys.exit(exit_code)

    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        sys.exit(130)
    except Exception as e:
        console.print(f"\n[red]Error: {e}[/red]")
        if "--verbose" in sys.argv or "-v" in sys.argv:
            console.print_exception()
        sys.exit(1)


if __name__ == "__main__":
    main()
