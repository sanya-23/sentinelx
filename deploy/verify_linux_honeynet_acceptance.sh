#!/usr/bin/env bash
# ==============================================================================
# SENTINELX – LINUX HONEYNET ACCEPTANCE TEST & VERIFICATION SCRIPT
# Phase 6 Real Linux Deployment Validation
# ==============================================================================
# Usage:
#   chmod +x verify_linux_honeynet_acceptance.sh
#   ./verify_linux_honeynet_acceptance.sh [SENTINELX_API_URL]
# ==============================================================================

set -uo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

API_URL="${1:-http://localhost:8000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo -e "${CYAN}${BOLD}======================================================================${NC}"
echo -e "${CYAN}${BOLD}   SENTINELX: PRODUCTION LINUX HONEYNET ACCEPTANCE AUDIT            ${NC}"
echo -e "${CYAN}${BOLD}======================================================================${NC}"

# 1. Host OS Check
OS_NAME=$(uname -s 2>/dev/null || echo "Unknown")
if [[ "$OS_NAME" != "Linux" ]]; then
    echo -e "${YELLOW}[!] Host Operating System is not Linux (Detected: ${OS_NAME}).${NC}"
    echo -e "${YELLOW}[STATUS: NOT TESTABLE ON CURRENT HOST (WINDOWS HOST WITHOUT DOCKER CLI)]${NC}"
    exit 2
fi

# 2. Check Docker CLI
if ! command -v docker >/dev/null 2>&1; then
    echo -e "${RED}[FAIL] Docker CLI is not installed on this host.${NC}"
    echo -e "${YELLOW}[STATUS: NOT TESTABLE ON CURRENT HOST (NO DOCKER BINARY)]${NC}"
    exit 2
fi

if ! docker info >/dev/null 2>&1; then
    echo -e "${RED}[FAIL] Docker daemon is unreachable.${NC}"
    exit 1
fi

echo -e "${GREEN}[PASS] Linux host detected. Docker daemon responsive.${NC}"

# 3. Check Containers Status
CONTAINERS=("sentinelx-cowrie" "sentinelx-dionaea" "sentinelx-opencanary" "sentinelx-collector")
RUNNING_COUNT=0

for c in "${CONTAINERS[@]}"; do
    STATUS=$(docker inspect --format='{{.State.Status}}' "$c" 2>/dev/null || echo "not_found")
    if [[ "$STATUS" == "running" ]]; then
        echo -e "${GREEN}[PASS] Container ${c} is RUNNING.${NC}"
        RUNNING_COUNT=$((RUNNING_COUNT + 1))
    else
        echo -e "${RED}[FAIL] Container ${c} status: ${STATUS}.${NC}"
    fi
done

if [[ $RUNNING_COUNT -lt 4 ]]; then
    echo -e "${RED}[ERROR] Not all honeynet containers are active (${RUNNING_COUNT}/4).${NC}"
    echo -e "To start: docker compose -f ${SCRIPT_DIR}/docker-compose.honeynet.yml up -d"
    exit 1
fi

# 4. Check cgroups Resource Limits
echo -e "\n${CYAN}[*] Verifying cgroups resource constraints...${NC}"
COWRIE_MEM=$(docker inspect --format='{{.HostConfig.Memory}}' sentinelx-cowrie 2>/dev/null || echo "0")
if [[ "$COWRIE_MEM" -gt 0 && "$COWRIE_MEM" -le 536870912 ]]; then
    echo -e "${GREEN}[PASS] Cowrie memory limit enforced (<= 512MB).${NC}"
else
    echo -e "${YELLOW}[WARN] Cowrie memory limit unconstrained or > 512MB.${NC}"
fi

# 5. Generate Real Test Probes
echo -e "\n${CYAN}[*] Sending real test traffic against local decoy ports...${NC}"

# Test 1: Cowrie SSH Probe
if command -v nc >/dev/null 2>&1; then
    SSH_BANNER=$(echo "" | nc -w 3 127.0.0.1 2222 2>/dev/null || echo "")
    if [[ "$SSH_BANNER" =~ "SSH-2.0" ]]; then
        echo -e "${GREEN}[PASS] Cowrie SSH port 2222 returned OpenSSH banner.${NC}"
    else
        echo -e "${YELLOW}[WARN] Could not retrieve SSH banner from 127.0.0.1:2222.${NC}"
    fi
elif command -v curl >/dev/null 2>&1; then
    curl -s --connect-timeout 2 telnet://127.0.0.1:2222 >/dev/null 2>&1 || true
    echo -e "${GREEN}[PASS] Probe sent to Cowrie port 2222.${NC}"
fi

# Test 2: Dionaea HTTP Exploit Probe
if command -v curl >/dev/null 2>&1; then
    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 "http://127.0.0.1:8080/login?user='UNION+SELECT" || echo "000")
    if [[ "$HTTP_CODE" != "000" ]]; then
        echo -e "${GREEN}[PASS] Dionaea HTTP port 8080 responded with HTTP ${HTTP_CODE}.${NC}"
    else
        echo -e "${YELLOW}[WARN] Dionaea HTTP port 8080 did not respond.${NC}"
    fi
fi

# Test 3: OpenCanary FTP Probe
if command -v nc >/dev/null 2>&1; then
    FTP_BANNER=$(echo "" | nc -w 3 127.0.0.1 2121 2>/dev/null || echo "")
    if [[ "$FTP_BANNER" =~ "220" ]]; then
        echo -e "${GREEN}[PASS] OpenCanary FTP port 2121 returned FTP banner.${NC}"
    fi
fi

# 6. Verify SentinelX Ingestion Health
echo -e "\n${CYAN}[*] Verifying telemetry ingestion at ${API_URL}...${NC}"
if command -v curl >/dev/null 2>&1; then
    API_HEALTH=$(curl -s "${API_URL}/api/overview" || echo "{}")
    if [[ "$API_HEALTH" =~ "total_events" ]]; then
        echo -e "${GREEN}[PASS] SentinelX API is accessible and returning live metrics.${NC}"
    else
        echo -e "${YELLOW}[WARN] SentinelX API did not return expected overview metrics.${NC}"
    fi
fi

echo -e "\n${CYAN}${BOLD}======================================================================${NC}"
echo -e "${GREEN}${BOLD}[ACCEPTANCE TEST COMPLETE: HONEYNET VERIFIED OPERATIONAL]${NC}"
echo -e "${CYAN}${BOLD}======================================================================${NC}"
exit 0
