# Library Validator

A comprehensive Docker-based security validation pipeline that scans repositories for vulnerabilities, secrets, and security issues using open-source tools.

## Features

- **11 Security Scanners** running in parallel
- **Automated Report Generation** with risk scoring
- **Multi-language Support** (JavaScript, Python, Go, etc.)
- **Easy Setup** with Docker Compose
- **Beautiful Terminal Output** with Rich library
- **Exit Codes** for CI/CD integration

## Security Scanners

| Scanner | Purpose | Coverage |
|---------|---------|----------|
| **Trivy** | Vulnerabilities, secrets, misconfigurations | All languages |
| **Semgrep** | Static Application Security Testing (SAST) | 30+ languages |
| **GitLeaks** | Secret detection in code | All files |
| **OSV-Scanner** | Open Source vulnerability database | Dependencies |
| **Syft** | Software Bill of Materials (SBOM) generator | All packages |
| **Grype** | Vulnerability scanner | All packages |
| **npm audit** | Node.js dependency vulnerabilities | JavaScript/Node.js |
| **Safety** | Python dependency vulnerabilities | Python |
| **Bandit** | Python security linter | Python |
| **Checkov** | Infrastructure as Code (IaC) security | Terraform, K8s, etc. |

## Prerequisites

- **Docker** and **Docker Compose** installed
- **Python 3.13+** (managed via pyenv)
- **Git** for cloning repositories
- **macOS/Linux** (Windows with WSL2)

## Installation

1. **Clone this repository:**
   ```bash
   cd /path/to/library-validator
   ```

2. **Ensure pyenv is configured** (should already be in your `.zshrc`):
   ```bash
   pyenv local 3.13.9
   ```

3. **Activate virtual environment:**
   ```bash
   source venv/bin/activate
   ```

4. **Install dependencies** (if not already done):
   ```bash
   pip install -r requirements.txt
   ```

5. **Pull Docker images** (optional, will auto-pull on first run):
   ```bash
   docker compose pull
   ```

## Usage

### Basic Scan

Scan a remote Git repository:
```bash
./validate.sh https://github.com/user/repo
```

Scan a local directory:
```bash
./validate.sh /path/to/local/repo
```

### Output

The scanner will:
1. Clone/copy the target repository
2. Run all security scanners in parallel
3. Generate consolidated reports in `reports/TIMESTAMP/`
4. Display a summary table with findings
5. Calculate an overall risk score (0-100)
6. Exit with appropriate code for CI/CD

### Exit Codes

- `0` - No critical issues (Risk Score < 40)
- `1` - High severity issues (Risk Score 40-69)
- `2` - Critical issues (Risk Score ≥ 70)

### Reports

After scanning, you'll find:
- `reports/TIMESTAMP/summary.txt` - Text summary
- `reports/TIMESTAMP/*.json` - Raw JSON reports from each scanner
- `reports/TIMESTAMP/*.log` - Scanner logs

View the summary:
```bash
cat reports/TIMESTAMP/summary.txt
```

## Project Structure

```
library-validator/
├── docker-compose.yml       # All scanner definitions
├── validate.sh              # Main orchestration script
├── requirements.txt         # Python dependencies
├── .python-version          # Python version (3.13.9)
├── .gitignore              # Git ignore rules
├── README.md               # This file
├── PROGRESS.md             # Development progress tracker
├── venv/                   # Python virtual environment
├── scripts/
│   └── aggregate_reports.py # Report aggregation script
├── target-repo/            # Temporary repo storage (gitignored)
└── reports/                # Scan results (gitignored)
```

## Example Output

```
================================
  Library Security Validator
================================

📦 Preparing repository...
Cloning from: https://github.com/user/example-repo
✓ Repository prepared

🔍 Running security scanners...

[1/8] Trivy - Vulnerabilities & Secrets
[2/8] Semgrep - Static Analysis
[3/8] GitLeaks - Secret Detection
[4/8] OSV-Scanner - Dependency Vulnerabilities
[5/8] Syft - SBOM Generation
[6/8] Grype - Vulnerability Scanning
[7/8] npm audit - Node.js Dependencies
[8/8] Bandit - Python Security

⏳ Waiting for scanners to complete...
✓ Trivy complete
✓ Semgrep complete
✓ GitLeaks complete
...

✓ All scanners completed in 45s

📊 Generating report...

┌─────────────────────────────────────────┐
│       Security Scan Results             │
├─────────────┬────────┬──────────┬───────┤
│ Scanner     │ Status │ Findings │ Crit/H│
├─────────────┼────────┼──────────┼───────┤
│ Trivy       │   ✓    │    12    │  2/5  │
│ Semgrep     │   ✓    │     8    │  3    │
│ GitLeaks    │   ✓    │     0    │  0    │
│ OSV-Scanner │   ✓    │     5    │  -    │
│ Grype       │   ✓    │    15    │  1/7  │
│ npm audit   │   ✓    │    10    │  0/4  │
│ Bandit      │   ✓    │     3    │  1    │
└─────────────┴────────┴──────────┴───────┘

╭─ Overall Security Assessment ─╮
│ Risk Score: 52/100             │
│ Risk Level: HIGH               │
╰────────────────────────────────╯

⚠ High severity issues detected

Reports: reports/20251113_170530/
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Run Library Validator
        run: |
          git clone https://github.com/your/library-validator
          cd library-validator
          ./validate.sh $GITHUB_WORKSPACE

      - name: Upload Reports
        if: always()
        uses: actions/upload-artifact@v3
        with:
          name: security-reports
          path: library-validator/reports/
```

### GitLab CI

```yaml
security_scan:
  image: docker:latest
  services:
    - docker:dind
  script:
    - apk add --no-cache git python3 py3-pip
    - git clone https://github.com/your/library-validator
    - cd library-validator
    - ./validate.sh $CI_PROJECT_DIR
  artifacts:
    paths:
      - library-validator/reports/
    when: always
```

## Configuration

### Running Individual Scanners

To run only specific scanners:

```bash
docker compose run --rm trivy
docker compose run --rm semgrep
docker compose run --rm gitleaks
```

### Customizing Scanners

Edit `docker-compose.yml` to modify scanner configurations:
- Change severity thresholds
- Add/remove scanning rules
- Adjust timeouts
- Configure output formats

## Development

### Adding a New Scanner

1. Add scanner service to `docker-compose.yml`
2. Add parser function in `scripts/aggregate_reports.py`
3. Update `validate.sh` to run the new scanner
4. Update documentation

### Testing

Test the pipeline on a sample vulnerable repository:

```bash
# Clone a test repository with known vulnerabilities
./validate.sh https://github.com/OWASP/NodeGoat
```

## Troubleshooting

### Docker Issues

If scanners fail to start:
```bash
docker compose pull
docker system prune -af
```

### Python Issues

If the report aggregator fails:
```bash
source venv/bin/activate
pip install --upgrade -r requirements.txt
```

### Permission Denied

Make scripts executable:
```bash
chmod +x validate.sh
chmod +x scripts/aggregate_reports.py
```

## License

MIT License - Feel free to use and modify

## Contributing

Contributions welcome! Please open an issue or PR.

## Credits

Built with:
- [Trivy](https://github.com/aquasecurity/trivy)
- [Semgrep](https://github.com/returntocorp/semgrep)
- [GitLeaks](https://github.com/gitleaks/gitleaks)
- [OSV-Scanner](https://github.com/google/osv-scanner)
- [Syft](https://github.com/anchore/syft)
- [Grype](https://github.com/anchore/grype)
- [Rich](https://github.com/Textualize/rich)

## Support

For issues, please open a GitHub issue or contact the maintainers.

---

**Built with ❤️ by the Security Team**
