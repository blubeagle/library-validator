# Library Validator

A comprehensive security validation pipeline that scans repositories for vulnerabilities, secrets, and security issues using open-source tools.

## Features

- **8 Security Scanners** running in parallel
- **Automated Report Generation** with HTML and text summaries
- **Risk Scoring** (0-100) with severity levels
- **Multi-language Support** (JavaScript, Python, Go, etc.)
- **Simple CLI** - just `validate <repo>`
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
| **Bandit** | Python security linter | Python |

## Prerequisites

- **Docker** - Required for running security scanners
- **Python 3.10+** - For the CLI tool
- **Git** - For cloning remote repositories

## Installation

### Using pip (recommended)

```bash
pip install library-validator
```

Or with pipx for isolated installation:

```bash
pipx install library-validator
```

### From source

```bash
git clone https://github.com/yourname/library-validator
cd library-validator
pip install -e .
```

## Usage

### Basic Scan

Scan a remote Git repository:

```bash
validate https://github.com/user/repo
```

Scan a local directory:

```bash
validate /path/to/local/repo
```

### Options

```bash
validate <repository> [OPTIONS]

Options:
  -o, --output PATH          Output directory for reports (default: ./reports)
  -f, --format [html|text|all]  Report format (default: all)
  -s, --scanners TEXT        Specific scanners to run (can be repeated)
  -t, --timeout INTEGER      Timeout per scanner in seconds (default: 300)
  -p, --parallel INTEGER     Max parallel scanners (default: 4)
  --version                  Show version
  --help                     Show help message
```

### Examples

```bash
# Scan a GitHub repository
validate https://github.com/OWASP/NodeGoat

# Scan with custom output directory
validate https://github.com/user/repo -o ./security-reports

# Run only specific scanners
validate https://github.com/user/repo -s trivy -s semgrep -s gitleaks

# Scan local project
validate ./my-project
```

## Output

The scanner will:

1. Check Docker is running and pull any missing images
2. Clone/copy the target repository
3. Run all security scanners in parallel
4. Generate consolidated reports
5. Display a summary table with findings
6. Calculate an overall risk score (0-100)
7. Exit with appropriate code for CI/CD

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Low risk (Score < 40) |
| `1` | High risk (Score 40-69) |
| `2` | Critical risk (Score >= 70) |

### Reports

After scanning, you'll find in the output directory:

- `report.html` - Interactive HTML report with charts
- `summary.txt` - Text summary
- `*.json` - Raw JSON reports from each scanner
- `*.log` - Scanner logs

## Example Output

```
╭──────────────────────────────────────────╮
│ Library Security Validator               │
│ Comprehensive security scanning pipeline │
╰──────────────────────────────────────────╯

✓ All required Docker images are available

📦 Preparing repository...
Cloning from: https://github.com/user/example-repo
✓ Repository prepared

🔍 Running security scanners...

✓ trivy - Vulnerabilities & Secrets        0:00:15
✓ semgrep - Static Analysis (SAST)         0:00:12
✓ gitleaks - Secret Detection              0:00:03
✓ osv-scanner - Dependency Vulnerabilities 0:00:05
✓ syft - SBOM Generation                   0:00:08
✓ grype - Vulnerability Scanning           0:00:10
✓ npm-audit - Node.js Dependencies         0:00:04
✓ bandit - Python Security                 0:00:06

✓ Completed 8/8 scanners in 18.2s

📊 Generating report...

               Security Scan Results               
╭─────────────┬────────┬──────────┬───────────────╮
│ Scanner     │ Status │ Findings │ Critical/High │
├─────────────┼────────┼──────────┼───────────────┤
│ Trivy       │   ✓    │       12 │           2/5 │
│ Semgrep     │   ✓    │        8 │             3 │
│ GitLeaks    │   ✓    │        0 │             0 │
│ OSV-Scanner │   ✓    │        5 │             - │
│ Grype       │   ✓    │       15 │           1/7 │
│ npm audit   │   ✓    │       10 │           0/4 │
│ Bandit      │   ✓    │        3 │             1 │
╰─────────────┴────────┴──────────┴───────────────╯

╭─────────── Overall Security Assessment ───────────╮
│ Risk Score: 52/100                                │
│ Risk Level: HIGH                                  │
╰───────────────────────────────────────────────────╯

⚠ High severity issues detected

╭─────────────────────────────────────────────────╮
│ ✓ Scan Complete!                                │
│                                                 │
│ Repository: https://github.com/user/example-repo│
│ Reports: reports/20260128_170530/               │
╰─────────────────────────────────────────────────╯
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
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install Library Validator
        run: pip install library-validator

      - name: Run Security Scan
        run: validate . -o ./security-reports

      - name: Upload Reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-reports
          path: security-reports/
```

### GitLab CI

```yaml
security_scan:
  image: python:3.11
  services:
    - docker:dind
  variables:
    DOCKER_HOST: tcp://docker:2375
  before_script:
    - pip install library-validator
  script:
    - validate . -o ./security-reports
  artifacts:
    paths:
      - security-reports/
    when: always
```

## Troubleshooting

### Docker not running

If you see "Docker daemon is not running":

```bash
# macOS
open -a Docker

# Linux
sudo systemctl start docker
```

### First run is slow

On first run, Docker images need to be downloaded (~2GB total). Subsequent runs use cached images.

### Scanner timeout

Increase timeout for large repositories:

```bash
validate https://github.com/large/repo -t 600
```

## Development

### Running from source

```bash
git clone https://github.com/yourname/library-validator
cd library-validator
python -m venv venv
source venv/bin/activate
pip install -e .
validate --help
```

### Running tests

```bash
# Test on a known vulnerable repository
validate https://github.com/OWASP/NodeGoat
```

## License

MIT License - Feel free to use and modify

## Credits

Built with:

- [Trivy](https://github.com/aquasecurity/trivy)
- [Semgrep](https://github.com/returntocorp/semgrep)
- [GitLeaks](https://github.com/gitleaks/gitleaks)
- [OSV-Scanner](https://github.com/google/osv-scanner)
- [Syft](https://github.com/anchore/syft)
- [Grype](https://github.com/anchore/grype)
- [Rich](https://github.com/Textualize/rich)
- [Click](https://github.com/pallets/click)
