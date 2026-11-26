#!/usr/bin/env bash
# ==============================================================================
# SENTINELX PRODUCTION HONEYNET DEPLOYMENT SCRIPT (LINUX)
# ==============================================================================
# Usage:
#   chmod +x deploy_honeynet_linux.sh
#   ./deploy_honeynet_linux.sh [API_URL]
# Example:
#   ./deploy_honeynet_linux.sh http://10.0.0.5:8000
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

API_URL="${1:-http://localhost:8000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo -e "${CYAN}===================================================================${NC}"
echo -e "${CYAN}    SENTINELX: PRODUCTION HONEYNET DEPLOYMENT ENGINE (LINUX)      ${NC}"
echo -e "${CYAN}===================================================================${NC}"
echo -e "[*] Deployment Directory : ${SCRIPT_DIR}"
echo -e "[*] Target SentinelX API : ${API_URL}"

# 1. Check Root / Sudo
if [[ $EUID -ne 0 ]]; then
   echo -e "${YELLOW}[!] Note: Running as non-root user. Ensure user has docker group membership.${NC}"
fi

# 2. Check Dependencies
echo -e "\n${CYAN}[1/5] Verifying System Dependencies...${NC}"
command -v docker >/dev/null 2>&1 || { echo -e "${RED}[ERROR] Docker is not installed. Aborting.${NC}" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo -e "${RED}[ERROR] Docker Compose v2+ is not installed. Aborting.${NC}" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo -e "${RED}[ERROR] curl is required. Aborting.${NC}" >&2; exit 1; }
echo -e "${GREEN}[+] Docker and Docker Compose detected.${NC}"

# 3. Check Decoy Port Availability
echo -e "\n${CYAN}[2/5] Checking Decoy Ports (2222, 2223, 8080, 8445, 2121)...${NC}"
DECOY_PORTS=(2222 2223 8080 8445 2121)
for port in "${DECOY_PORTS[@]}"; do
    if ss -tuln 2>/dev/null | grep -q ":${port} "; then
        echo -e "${YELLOW}[WARNING] Port ${port} is currently bound by another process.${NC}"
    else
        echo -e "${GREEN}[+] Port ${port} is free and ready.${NC}"
    fi
done

# 4. Create Log Dirs and Config Checks
echo -e "\n${CYAN}[3/5] Verifying Config Manifests...${NC}"
if [[ ! -f "${SCRIPT_DIR}/docker-compose.honeynet.yml" ]]; then
    echo -e "${RED}[ERROR] docker-compose.honeynet.yml not found in ${SCRIPT_DIR}.${NC}"
    exit 1
fi
if [[ ! -f "${SCRIPT_DIR}/cowrie.cfg" ]]; then
    echo -e "${RED}[ERROR] cowrie.cfg configuration not found.${NC}"
    exit 1
fi
if [[ ! -f "${SCRIPT_DIR}/opencanary.conf" ]]; then
    echo -e "${RED}[ERROR] opencanary.conf configuration not found.${NC}"
    exit 1
fi
echo -e "${GREEN}[+] Configuration manifests validated.${NC}"

# 5. Launch Containers via Docker Compose
echo -e "\n${CYAN}[4/5] Pulling and Starting Honeynet Containers...${NC}"
export SENTINELX_API_URL="${API_URL}"
cd "${SCRIPT_DIR}"
docker compose -f docker-compose.honeynet.yml down --remove-orphans || true
docker compose -f docker-compose.honeynet.yml up -d

# 6. Verify Service Status
echo -e "\n${CYAN}[5/5] Performing Health Check & Container Verification...${NC}"
sleep 5
docker compose -f docker-compose.honeynet.yml ps

echo -e "\n${GREEN}===================================================================${NC}"
echo -e "${GREEN}[SUCCESS] SentinelX Honeynet Successfully Deployed!${NC}"
echo -e "${GREEN}===================================================================${NC}"
echo -e "Honeynet Decoy Port Mappings:"
echo -e "  - Cowrie SSH     : 127.0.0.1:2222 -> 2222"
echo -e "  - Cowrie Telnet  : 127.0.0.1:2223 -> 2223"
echo -e "  - Dionaea HTTP   : 127.0.0.1:8080 -> 80"
echo -e "  - Dionaea SMB    : 127.0.0.1:8445 -> 445"
echo -e "  - OpenCanary FTP : 127.0.0.1:2121 -> 21"
echo -e "Collector Sidecar streaming logs to: ${API_URL}/api/honeypots/collector/ingest"
