#!/bin/bash
set -e

# Library Validator - Security Scanning Pipeline
# Usage: ./validate.sh <repo_url_or_path>

REPO_INPUT="${1}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
SCAN_DIR="./scans/${TIMESTAMP}"
TARGET_DIR="./target-repo"
REPORT_DIR="./reports/${TIMESTAMP}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${BLUE}================================${NC}"
echo -e "${BLUE}  Library Security Validator${NC}"
echo -e "${BLUE}================================${NC}"
echo ""

# Check if repo argument provided
if [ -z "${REPO_INPUT}" ]; then
    echo -e "${RED}Error: No repository specified${NC}"
    echo "Usage: ./validate.sh <repo_url_or_path>"
    echo ""
    echo "Examples:"
    echo "  ./validate.sh https://github.com/user/repo"
    echo "  ./validate.sh /path/to/local/repo"
    exit 1
fi

# Create directories
mkdir -p "${TARGET_DIR}"
mkdir -p "${REPORT_DIR}"

# Export REPORT_DIR for docker-compose
export REPORT_DIR

# Clone or copy repository
echo -e "${YELLOW}📦 Preparing repository...${NC}"
rm -rf "${TARGET_DIR}"/*

if [[ "${REPO_INPUT}" =~ ^(https?|git):// ]]; then
    echo -e "${CYAN}Cloning from: ${REPO_INPUT}${NC}"
    git clone --depth 1 "${REPO_INPUT}" "${TARGET_DIR}" || {
        echo -e "${RED}Failed to clone repository${NC}"
        exit 1
    }
else
    if [ ! -d "${REPO_INPUT}" ]; then
        echo -e "${RED}Error: Directory ${REPO_INPUT} does not exist${NC}"
        exit 1
    fi
    echo -e "${CYAN}Copying from: ${REPO_INPUT}${NC}"
    rsync -a --exclude='.git' "${REPO_INPUT}/" "${TARGET_DIR}/" 2>/dev/null || \
    find "${REPO_INPUT}" -mindepth 1 -maxdepth 1 ! -name '.git' -exec cp -r {} "${TARGET_DIR}/" \;
fi

echo -e "${GREEN}✓ Repository prepared${NC}"
echo ""

# Run scanners
echo -e "${BLUE}🔍 Running security scanners...${NC}"
echo ""

SCAN_START=$(date +%s)

# Run all scanners in parallel using Docker Compose
echo -e "${YELLOW}[1/8] Trivy - Vulnerabilities & Secrets${NC}"
docker compose run --rm trivy > "${REPORT_DIR}/trivy.log" 2>&1 &
TRIVY_PID=$!

echo -e "${YELLOW}[2/8] Semgrep - Static Analysis${NC}"
docker compose run --rm semgrep > "${REPORT_DIR}/semgrep.log" 2>&1 &
SEMGREP_PID=$!

echo -e "${YELLOW}[3/8] GitLeaks - Secret Detection${NC}"
docker compose run --rm gitleaks > "${REPORT_DIR}/gitleaks.log" 2>&1 &
GITLEAKS_PID=$!

echo -e "${YELLOW}[4/8] OSV-Scanner - Dependency Vulnerabilities${NC}"
docker compose run --rm osv-scanner > "${REPORT_DIR}/osv.log" 2>&1 &
OSV_PID=$!

echo -e "${YELLOW}[5/8] Syft - SBOM Generation${NC}"
docker compose run --rm syft > "${REPORT_DIR}/syft.log" 2>&1 &
SYFT_PID=$!

echo -e "${YELLOW}[6/8] Grype - Vulnerability Scanning${NC}"
docker compose run --rm grype > "${REPORT_DIR}/grype.log" 2>&1 &
GRYPE_PID=$!

echo -e "${YELLOW}[7/8] npm audit - Node.js Dependencies${NC}"
docker compose run --rm npm-audit > "${REPORT_DIR}/npm.log" 2>&1 &
NPM_PID=$!

echo -e "${YELLOW}[8/8] Bandit - Python Security${NC}"
docker compose run --rm bandit > "${REPORT_DIR}/bandit.log" 2>&1 &
BANDIT_PID=$!

echo ""
echo -e "${CYAN}⏳ Waiting for scanners to complete...${NC}"

# Wait for all background processes
# Note: Exit code 0 = clean, Exit code 1 = found issues (success!), Exit code 2+ = error
wait $TRIVY_PID 2>/dev/null; TRIVY_EXIT=$?
[[ $TRIVY_EXIT -le 1 ]] && echo -e "${GREEN}✓ Trivy complete${NC}" || echo -e "${RED}✗ Trivy failed (exit $TRIVY_EXIT)${NC}"

wait $SEMGREP_PID 2>/dev/null; SEMGREP_EXIT=$?
[[ $SEMGREP_EXIT -le 1 ]] && echo -e "${GREEN}✓ Semgrep complete${NC}" || echo -e "${RED}✗ Semgrep failed (exit $SEMGREP_EXIT)${NC}"

wait $GITLEAKS_PID 2>/dev/null; GITLEAKS_EXIT=$?
[[ $GITLEAKS_EXIT -le 1 ]] && echo -e "${GREEN}✓ GitLeaks complete${NC}" || echo -e "${RED}✗ GitLeaks failed (exit $GITLEAKS_EXIT)${NC}"

wait $OSV_PID 2>/dev/null; OSV_EXIT=$?
[[ $OSV_EXIT -le 1 ]] && echo -e "${GREEN}✓ OSV-Scanner complete${NC}" || echo -e "${RED}✗ OSV-Scanner failed (exit $OSV_EXIT)${NC}"

wait $SYFT_PID 2>/dev/null; SYFT_EXIT=$?
[[ $SYFT_EXIT -le 1 ]] && echo -e "${GREEN}✓ Syft complete${NC}" || echo -e "${RED}✗ Syft failed (exit $SYFT_EXIT)${NC}"

wait $GRYPE_PID 2>/dev/null; GRYPE_EXIT=$?
[[ $GRYPE_EXIT -le 1 ]] && echo -e "${GREEN}✓ Grype complete${NC}" || echo -e "${RED}✗ Grype failed (exit $GRYPE_EXIT)${NC}"

wait $NPM_PID 2>/dev/null; NPM_EXIT=$?
[[ $NPM_EXIT -le 1 ]] && echo -e "${GREEN}✓ npm audit complete${NC}" || echo -e "${RED}✗ npm audit failed (exit $NPM_EXIT)${NC}"

wait $BANDIT_PID 2>/dev/null; BANDIT_EXIT=$?
[[ $BANDIT_EXIT -le 1 ]] && echo -e "${GREEN}✓ Bandit complete${NC}" || echo -e "${RED}✗ Bandit failed (exit $BANDIT_EXIT)${NC}"

SCAN_END=$(date +%s)
SCAN_DURATION=$((SCAN_END - SCAN_START))

echo ""
echo -e "${GREEN}✓ All scanners completed in ${SCAN_DURATION}s${NC}"
echo ""

# Generate aggregated report
echo -e "${BLUE}📊 Generating report...${NC}"

# Activate virtual environment and run Python aggregator
source venv/bin/activate
python scripts/aggregate_reports.py "${REPORT_DIR}" "${REPO_INPUT}"

echo ""
echo -e "${GREEN}================================${NC}"
echo -e "${GREEN}  Scan Complete!${NC}"
echo -e "${GREEN}================================${NC}"
echo ""
echo -e "Repository: ${CYAN}${REPO_INPUT}${NC}"
echo -e "Reports: ${CYAN}${REPORT_DIR}/${NC}"
echo ""
echo -e "View summary: ${YELLOW}cat ${REPORT_DIR}/summary.txt${NC}"
echo -e "View HTML report: ${YELLOW}open ${REPORT_DIR}/report.html${NC}"
echo ""

# Check for critical findings and exit accordingly
if [ -f "${REPORT_DIR}/exit_code.txt" ]; then
    EXIT_CODE=$(cat "${REPORT_DIR}/exit_code.txt")
    exit $EXIT_CODE
fi

exit 0
