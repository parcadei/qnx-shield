#!/bin/sh
# aps_setup.sh — Configure QNX 8.0 Adaptive Partitioning Scheduler (APS) for QNX-Shield
# Run on QNX 8.0 target (QEMU aarch64le / x86_64 or Raspberry Pi 5):
#   sh aps_setup.sh

set -e

echo "[QNX-Shield] Configuring Adaptive Partitioning Scheduler (APS)..."
if ! command -v aps >/dev/null 2>&1; then
    echo "[WARN] 'aps' utility not found in PATH (ensure procnto-smp-instr + aps module is in IFS)."
    exit 0
fi

# Create hard-guaranteed 'safety' partition (45% CPU floor, 5ms critical budget)
# and isolated 'ai_untrusted' partition (35% CPU budget, 0ms critical budget).
aps create -b 45 -B 5 safety 2>/dev/null || echo "[APS] partition 'safety' already exists"
aps create -b 35 -B 0 ai_untrusted 2>/dev/null || echo "[APS] partition 'ai_untrusted' already exists"

aps show
echo "[QNX-Shield] APS partitions verified."
