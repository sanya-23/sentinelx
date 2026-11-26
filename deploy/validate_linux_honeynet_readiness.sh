#!/usr/bin/env bash
# ==============================================================================
# SENTINELX – LINUX HONEYNET READINESS & PREREQUISITE VALIDATION SCRIPT
# Phase 5 External Deployment Readiness Verification
# ==============================================================================
# Usage:
#   chmod +x validate_linux_honeynet_readiness.sh
#   ./validate_linux_honeynet_readiness.sh [--json]
# ==============================================================================

set -uo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

JSON_MODE=false
if [[ "${1:-}" == "--json" ]]; then
    JSON_MODE=true
fi

CHECKS_PASSED=0
CHECKS_TOTAL=8
ERRORS=()
WARNINGS=()

log_msg() {
    if [ "$JSON_MODE" = false ]; then
        echo -e "$1"
    fi
}

log_msg "${CYAN}${BOLD}======================================================================${NC}"
log_msg "${CYAN}${BOLD}   SENTINELX: LINUX HONEYNET DEPLOYMENT READINESS VALIDATION AUDIT   ${NC}"
log_msg "${CYAN}${BOLD}======================================================================${NC}"

# Check 1: Operating System & Kernel Version
KERNEL_VER=$(uname -r 2>/dev/null || echo "Unknown")
KERNEL_MAJOR=$(echo "$KERNEL_VER" | cut -d. -f1)
KERNEL_MINOR=$(echo "$KERNEL_VER" | cut -d. -f2)

if [[ "$KERNEL_MAJOR" -gt 5 ]] || [[ "$KERNEL_MAJOR" -eq 5 && "$KERNEL_MINOR" -ge 4 ]]; then
    log_msg "${GREEN}[PASS] Kernel Version: ${KERNEL_VER} (>= 5.4 LTS supported for eBPF and cgroups v2)${NC}"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
else
    WARNINGS+=("Kernel version ${KERNEL_VER} is below 5.4. Resource limit enforcement may degrade.")
    log_msg "${YELLOW}[WARN] Kernel Version: ${KERNEL_VER} (< 5.4). cgroups v2 limits may have limited support.${NC}"
fi

# Check 2: cgroups v2 Support
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    CONTROLLERS=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || echo "")
    log_msg "${GREEN}[PASS] cgroups v2 Unified Hierarchy Active. Controllers: ${CONTROLLERS}${NC}"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
elif [[ -d /sys/fs/cgroup ]]; then
    WARNINGS+=("cgroups v1 legacy hierarchy detected. Unified memory and PID throttling may require legacy limits.")
    log_msg "${YELLOW}[WARN] cgroups v1 detected instead of cgroups v2 unified hierarchy.${NC}"
else
    ERRORS+=("cgroups filesystem not mounted at /sys/fs/cgroup.")
    log_msg "${RED}[FAIL] cgroups filesystem not found.${NC}"
fi

# Check 3: Docker Engine Availability & Daemon Status
if command -v docker >/dev/null 2>&1; then
    DOCKER_VER=$(docker --version | awk '{print $3}' | tr -d ',')
    if docker info >/dev/null 2>&1; then
        log_msg "${GREEN}[PASS] Docker Engine Active: version ${DOCKER_VER}${NC}"
        CHECKS_PASSED=$((CHECKS_PASSED + 1))
    else
        ERRORS+=("Docker binary present but daemon is not responding or user lacks permissions.")
        log_msg "${RED}[FAIL] Docker daemon is not running or current user cannot access /var/run/docker.sock.${NC}"
    fi
else
    ERRORS+=("Docker engine not found on PATH.")
    log_msg "${RED}[FAIL] Docker engine is not installed.${NC}"
fi

# Check 4: Docker Compose v2 Integration
if docker compose version >/dev/null 2>&1; then
    COMPOSE_VER=$(docker compose version --short 2>/dev/null || echo "v2.x")
    log_msg "${GREEN}[PASS] Docker Compose v2 Plugin: version ${COMPOSE_VER}${NC}"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
elif command -v docker-compose >/dev/null 2>&1; then
    WARNINGS+=("Legacy docker-compose v1 detected. Migrate to Docker Compose v2 ('docker compose').")
    log_msg "${YELLOW}[WARN] Legacy standalone docker-compose found. Recommend compose v2 plugin.${NC}"
else
    ERRORS+=("Docker Compose v2 not installed.")
    log_msg "${RED}[FAIL] Docker Compose not found.${NC}"
fi

# Check 5: Non-Root Execution & Docker Group
CURRENT_UID=$(id -u)
CURRENT_USER=$(whoami 2>/dev/null || echo "user")
if [[ $CURRENT_UID -ne 0 ]]; then
    if groups | grep -qw "docker"; then
        log_msg "${GREEN}[PASS] User '${CURRENT_USER}' is non-root (UID $CURRENT_UID) and in 'docker' group.${NC}"
        CHECKS_PASSED=$((CHECKS_PASSED + 1))
    else
        WARNINGS+=("User '${CURRENT_USER}' is non-root but not member of 'docker' group. Sudo required.")
        log_msg "${YELLOW}[WARN] Non-root user '${CURRENT_USER}' not in docker group.${NC}"
    fi
else
    WARNINGS+=("Running directly as root user (UID 0). Recommend dedicated non-root deployer with docker group.")
    log_msg "${YELLOW}[WARN] Executing as root (UID 0). Recommended practice is dedicated unprivileged service account.${NC}"
fi

# Check 6: Network Namespace Isolation & Bridge Capabilities
if command -v ip >/dev/null 2>&1; then
    log_msg "${GREEN}[PASS] iproute2 utility available for network namespace management.${NC}"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
else
    WARNINGS+=("iproute2 not installed. Network namespace isolation diagnostics unavailable.")
    log_msg "${YELLOW}[WARN] ip command not found.${NC}"
fi

# Check 7: Port Conflict Detection for Decoy Listeners
CONFLICT_PORTS=()
PORTS_TO_CHECK=(2222 2223 8080 8445 2121 8008 33060 14330)
for p in "${PORTS_TO_CHECK[@]}"; do
    if command -v ss >/dev/null 2>&1; then
        if ss -tuln 2>/dev/null | grep -q ":${p} "; then
            CONFLICT_PORTS+=("$p")
        fi
    elif command -v netstat >/dev/null 2>&1; then
        if netstat -tuln 2>/dev/null | grep -q ":${p} "; then
            CONFLICT_PORTS+=("$p")
        fi
    fi
done

if [[ ${#CONFLICT_PORTS[@]} -eq 0 ]]; then
    log_msg "${GREEN}[PASS] All 8 decoy honeynet ports are available (2222, 2223, 8080, 8445, 2121, 8008, 33060, 14330).${NC}"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
else
    ERRORS+=("Port conflicts detected on: ${CONFLICT_PORTS[*]}")
    log_msg "${RED}[FAIL] Conflicting service bound on port(s): ${CONFLICT_PORTS[*]}${NC}"
fi

# Check 8: Directory Permissions and Manifest Availability
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/docker-compose.honeynet.yml" && -f "${SCRIPT_DIR}/cowrie.cfg" && -f "${SCRIPT_DIR}/opencanary.conf" ]]; then
    log_msg "${GREEN}[PASS] Honeynet configuration manifests present and readable.${NC}"
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
else
    ERRORS+=("Missing one or more required honeynet manifests in ${SCRIPT_DIR}.")
    log_msg "${RED}[FAIL] Missing docker-compose.honeynet.yml, cowrie.cfg, or opencanary.conf in ${SCRIPT_DIR}.${NC}"
fi

READINESS_PERCENT=$(( CHECKS_PASSED * 100 / CHECKS_TOTAL ))

if [ "$JSON_MODE" = true ]; then
    cat <<EOF
{
  "timestamp": "$(date -u +'%Y-%m-%dT%H:%M:%SZ')",
  "kernel": "${KERNEL_VER}",
  "checks_passed": ${CHECKS_PASSED},
  "checks_total": ${CHECKS_TOTAL},
  "readiness_percent": ${READINESS_PERCENT},
  "status": "$([ ${#ERRORS[@]} -eq 0 ] && echo "READY" || echo "NEEDS_CONFIGURATION")",
  "errors": $(printf '%s\n' "${ERRORS[@]:-}" | jq -R . | jq -s . 2>/dev/null || echo "[]"),
  "warnings": $(printf '%s\n' "${WARNINGS[@]:-}" | jq -R . | jq -s . 2>/dev/null || echo "[]")
}
EOF
else
    log_msg "${CYAN}${BOLD}----------------------------------------------------------------------${NC}"
    log_msg "Readiness Score: ${CHECKS_PASSED}/${CHECKS_TOTAL} (${READINESS_PERCENT}%)"
    if [[ ${#ERRORS[@]} -eq 0 ]]; then
        log_msg "${GREEN}${BOLD}[STATUS: READY FOR HONEYNET DEPLOYMENT]${NC}"
        log_msg "To deploy: ./deploy_honeynet_linux.sh [SENTINELX_API_URL]"
    else
        log_msg "${RED}${BOLD}[STATUS: RESOLVE CONFIGURATION ERRORS BEFORE DEPLOYMENT]${NC}"
    fi
    log_msg "${CYAN}${BOLD}======================================================================${NC}"
fi

exit ${#ERRORS[@]}
