#!/usr/bin/env python3
"""
Scanner orchestration module.

Handles cloning/copying repositories and running Docker-based security scanners.
"""

import os
import subprocess
import shutil
import tempfile
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib.resources import files as package_files

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

console = Console()


class SecurityScanner:
    """Orchestrates security scanning using Docker containers."""

    # Available scanners and their descriptions
    AVAILABLE_SCANNERS = {
        "trivy": "Vulnerabilities & Secrets",
        "semgrep": "Static Analysis (SAST)",
        "gitleaks": "Secret Detection",
        "osv-scanner": "Dependency Vulnerabilities",
        "syft": "SBOM Generation",
        "grype": "Vulnerability Scanning",
        "npm-audit": "Node.js Dependencies",
        "bandit": "Python Security",
    }

    # Docker images used by each scanner
    SCANNER_IMAGES = {
        "trivy": "aquasec/trivy:latest",
        "semgrep": "semgrep/semgrep:latest",
        "gitleaks": "zricethezav/gitleaks:latest",
        "osv-scanner": "ghcr.io/google/osv-scanner:latest",
        "syft": "anchore/syft:latest",
        "grype": "anchore/grype:latest",
        "npm-audit": "node:20-alpine",
        "bandit": "python:3.11-alpine",
    }

    def __init__(
        self,
        repository: str,
        output_dir: Path,
        scanners: list[str] | None = None,
        timeout: int = 300,
        max_parallel: int = 4,
    ):
        """
        Initialize the security scanner.

        Args:
            repository: Git URL or local path to scan
            output_dir: Directory to store reports
            scanners: List of scanners to run (default: all)
            timeout: Timeout per scanner in seconds
            max_parallel: Maximum parallel scanner processes
        """
        self.repository = repository
        self.output_dir = Path(output_dir)
        self.timeout = timeout
        self.max_parallel = max_parallel

        # Validate and set scanners
        if scanners:
            invalid = set(scanners) - set(self.AVAILABLE_SCANNERS.keys())
            if invalid:
                raise ValueError(
                    f"Invalid scanners: {invalid}. "
                    f"Available: {list(self.AVAILABLE_SCANNERS.keys())}"
                )
            self.scanners = scanners
        else:
            self.scanners = list(self.AVAILABLE_SCANNERS.keys())

        # Setup directories
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.report_dir = self.output_dir / self.timestamp
        self.target_dir: Path | None = None
        self._temp_dir: str | None = None

    def run(self) -> Path:
        """
        Run all configured scanners.

        Returns:
            Path to the report directory containing all scan results.
        """
        try:
            # Create report directory
            self.report_dir.mkdir(parents=True, exist_ok=True)

            # Check and pull required Docker images
            self._check_and_pull_images()

            # Create temp directory for target repo
            self._temp_dir = tempfile.mkdtemp(prefix="libval-")
            self.target_dir = Path(self._temp_dir) / "target-repo"
            self.target_dir.mkdir()

            # Prepare repository
            self._prepare_repository()

            # Setup docker-compose
            compose_file = self._setup_compose_file()

            # Run scanners
            self._run_scanners(compose_file)

            return self.report_dir

        finally:
            # Cleanup temp directory
            if self._temp_dir and Path(self._temp_dir).exists():
                shutil.rmtree(self._temp_dir, ignore_errors=True)

    def _check_image_exists(self, image: str) -> bool:
        """Check if a Docker image exists locally."""
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
        )
        return result.returncode == 0

    def _check_and_pull_images(self) -> None:
        """Check for required Docker images and pull any that are missing."""
        # Get unique images needed for selected scanners
        required_images = {
            self.SCANNER_IMAGES[scanner]
            for scanner in self.scanners
            if scanner in self.SCANNER_IMAGES
        }

        # Check which images are missing
        missing_images = [
            img for img in required_images
            if not self._check_image_exists(img)
        ]

        if not missing_images:
            console.print("[green]✓ All required Docker images are available[/green]\n")
            return

        # Notify user about missing images
        console.print(f"[yellow]📦 {len(missing_images)} Docker image(s) need to be downloaded:[/yellow]")
        for img in missing_images:
            console.print(f"   [dim]• {img}[/dim]")
        console.print()
        console.print("[cyan]Pulling images (this may take a few minutes on first run)...[/cyan]\n")

        # Pull missing images
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:

            def pull_image(image: str) -> tuple[str, bool, str]:
                task = progress.add_task(f"Pulling {image}...", total=None)
                try:
                    result = subprocess.run(
                        ["docker", "pull", image],
                        capture_output=True,
                        text=True,
                        timeout=600,  # 10 min timeout for large images
                    )
                    if result.returncode == 0:
                        progress.update(task, description=f"[green]✓ {image}[/green]")
                        return image, True, ""
                    else:
                        progress.update(task, description=f"[red]✗ {image}[/red]")
                        return image, False, result.stderr
                except subprocess.TimeoutExpired:
                    progress.update(task, description=f"[red]✗ {image} (timeout)[/red]")
                    return image, False, "Timeout"
                except Exception as e:
                    progress.update(task, description=f"[red]✗ {image}[/red]")
                    return image, False, str(e)

            # Pull images in parallel (but limit concurrency to avoid overwhelming)
            with ThreadPoolExecutor(max_workers=3) as executor:
                futures = {executor.submit(pull_image, img): img for img in missing_images}
                failed = []
                for future in as_completed(futures):
                    image, success, error = future.result()
                    if not success:
                        failed.append((image, error))

        if failed:
            console.print()
            console.print("[red]Failed to pull some images:[/red]")
            for image, error in failed:
                console.print(f"   [red]• {image}: {error[:100]}[/red]")
            console.print()
            console.print("[yellow]Scanners using these images will be skipped.[/yellow]")
        else:
            console.print()
            console.print("[green]✓ All images pulled successfully[/green]\n")

    def _prepare_repository(self) -> None:
        """Clone or copy the target repository."""
        console.print("[yellow]📦 Preparing repository...[/yellow]")

        if self.repository.startswith(("http://", "https://", "git://")):
            console.print(f"[dim]Cloning from: {self.repository}[/dim]")
            result = subprocess.run(
                ["git", "clone", "--depth", "1", self.repository, str(self.target_dir)],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                raise RuntimeError(f"Failed to clone repository: {result.stderr}")
        else:
            source = Path(self.repository)
            if not source.exists():
                raise FileNotFoundError(f"Directory does not exist: {self.repository}")

            console.print(f"[dim]Copying from: {self.repository}[/dim]")
            # Copy everything except .git
            shutil.copytree(
                source,
                self.target_dir,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns(".git"),
            )

        console.print("[green]✓ Repository prepared[/green]\n")

    def _setup_compose_file(self) -> Path:
        """
        Setup docker-compose.yml in the temp directory.

        Returns:
            Path to the docker-compose.yml file.
        """
        # Get docker-compose.yml from package resources
        try:
            compose_content = (
                package_files("library_validator") / "docker-compose.yml"
            ).read_text()
        except (FileNotFoundError, TypeError):
            # Fallback for development: look in project root
            project_root = Path(__file__).parent.parent.parent
            compose_path = project_root / "docker-compose.yml"
            if compose_path.exists():
                compose_content = compose_path.read_text()
            else:
                raise FileNotFoundError(
                    "docker-compose.yml not found in package or project root"
                )

        # Write to temp directory
        compose_file = Path(self._temp_dir) / "docker-compose.yml"
        compose_file.write_text(compose_content)

        return compose_file

    def _run_scanners(self, compose_file: Path) -> None:
        """Run all scanners in parallel using Docker Compose."""
        console.print("[blue]🔍 Running security scanners...[/blue]\n")

        # Setup environment
        env = os.environ.copy()
        env["REPORT_DIR"] = str(self.report_dir)

        # Track results
        results: dict[str, tuple[bool, str]] = {}
        start_time = datetime.now()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            # Create tasks for all scanners
            tasks = {
                scanner: progress.add_task(
                    f"[cyan]{scanner}[/cyan] - {self.AVAILABLE_SCANNERS[scanner]}",
                    total=None,
                )
                for scanner in self.scanners
            }

            def run_single_scanner(scanner_name: str) -> tuple[str, bool, str]:
                """Run a single scanner and return result."""
                log_file = self.report_dir / f"{scanner_name}.log"

                try:
                    result = subprocess.run(
                        [
                            "docker",
                            "compose",
                            "-f",
                            str(compose_file),
                            "run",
                            "--rm",
                            scanner_name,
                        ],
                        env=env,
                        cwd=str(self._temp_dir),
                        capture_output=True,
                        text=True,
                        timeout=self.timeout,
                    )

                    # Write log
                    with open(log_file, "w") as f:
                        f.write(f"=== {scanner_name} ===\n")
                        f.write(f"Exit code: {result.returncode}\n\n")
                        f.write("=== STDOUT ===\n")
                        f.write(result.stdout or "(empty)\n")
                        f.write("\n=== STDERR ===\n")
                        f.write(result.stderr or "(empty)\n")

                    # Exit codes 0 and 1 are considered success
                    # (1 often means "findings detected")
                    success = result.returncode <= 1
                    return scanner_name, success, ""

                except subprocess.TimeoutExpired:
                    return scanner_name, False, "Timeout"
                except Exception as e:
                    return scanner_name, False, str(e)

            # Run scanners in parallel
            with ThreadPoolExecutor(max_workers=self.max_parallel) as executor:
                futures = {
                    executor.submit(run_single_scanner, scanner): scanner
                    for scanner in self.scanners
                }

                for future in as_completed(futures):
                    scanner_name, success, error = future.result()

                    if success:
                        progress.update(
                            tasks[scanner_name],
                            description=f"[green]✓ {scanner_name}[/green] - {self.AVAILABLE_SCANNERS[scanner_name]}",
                        )
                    else:
                        error_msg = f" ({error})" if error else ""
                        progress.update(
                            tasks[scanner_name],
                            description=f"[red]✗ {scanner_name}[/red] - {self.AVAILABLE_SCANNERS[scanner_name]}{error_msg}",
                        )

                    results[scanner_name] = (success, error)

        # Print summary
        elapsed = (datetime.now() - start_time).total_seconds()
        success_count = sum(1 for s, _ in results.values() if s)

        console.print()
        console.print(
            f"[green]✓ Completed {success_count}/{len(self.scanners)} scanners in {elapsed:.1f}s[/green]"
        )
