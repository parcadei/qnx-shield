#!/bin/sh
# launch_qnx_shield.sh — Launch the full QNX-Shield 6-primitive stack on QNX 8.0 target
#
# Usage on QNX 8.0 target:
#   sh launch_qnx_shield.sh <HOST_DASHBOARD_IP>
# Example (QEMU user-mode networking -> host macOS is 10.0.2.2):
#   sh launch_qnx_shield.sh 10.0.2.2

set -e
HOST_IP="${1:-10.0.2.2}"
BIN_DIR="${2:-/tmp/qnx_shield}"

echo "=== QNX-Shield 8.0 Launch (Dashboard -> ${HOST_IP}:9876) ==="

# 1. Ensure slogger2 and HAM daemons are running
pidin | grep -q slogger2 || (slogger2 -s 4096k & sleep 1)
pidin | grep -q "ham "   || (ham & sleep 1)

# 2. Configure Adaptive Partitioning Scheduler (if aps module is present in IFS)
HAS_APS=0
if command -v aps >/dev/null 2>&1; then
    sh "$(dirname "$0")/aps_setup.sh" && HAS_APS=1 || true
fi

# Clean up any stale instances
slay -f plant_sim ham_guardian ai_planner_untrusted cbf_shield_resmgr 2>/dev/null || true
sleep 1

# 3. Launch /dev/cbf_shield Resource Manager at high RT priority 50r
if [ "${HAS_APS}" = "1" ]; then
    on -X aps=safety -p 50r "${BIN_DIR}/cbf_shield_resmgr" &
else
    on -p 50r "${BIN_DIR}/cbf_shield_resmgr" &
fi
sleep 1
ls -l /dev/cbf_shield
cat /dev/cbf_shield

# 4. Launch QNX Guardian / HAM at RT priority 30r (spawns ai_planner_untrusted at low RT priority 10r)
on -p 30r "${BIN_DIR}/ham_guardian" "${BIN_DIR}/ai_planner_untrusted" &
sleep 1

# 5. Launch deterministic 200 Hz pulse-timer plant_sim at RT priority 40r
if [ "${HAS_APS}" = "1" ]; then
    on -X aps=safety -p 40r "${BIN_DIR}/plant_sim" "${HOST_IP}" 9876 9877 &
else
    on -p 40r "${BIN_DIR}/plant_sim" "${HOST_IP}" 9876 9877 &
fi

echo "=== QNX-Shield QNX 8.0 RT STACK ACTIVE (50r /dev/cbf_shield | 40r plant_sim | 30r ham_guardian | 10r ai_planner) ==="
echo "  - Inspect live stats:      cat /dev/cbf_shield"
echo "  - Tail slog2 audit stream: slog2info -w"
echo "  - Test HAM crash recovery: slay -9 ai_planner_untrusted && pidin | grep ai_planner"
echo "  - Test APS CPU starvation: on -X aps=ai_untrusted ${BIN_DIR}/ai_planner_untrusted --cpu-bomb &"
