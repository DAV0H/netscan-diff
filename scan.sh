#!/usr/bin/env bash
# scan.sh - Scan your network, save the result, and diff it against the last scan.
#
# Usage:   ./scan.sh 192.168.1.0/24
# Cron:    0 2 * * 0  /path/to/netscan-diff/scan.sh 192.168.1.0/24 >> ~/netscan.log 2>&1
#
# Only scan networks you own or have permission to scan.

set -euo pipefail

TARGET="${1:?usage: ./scan.sh <network, e.g. 192.168.1.0/24>}"
DIR="$(cd "$(dirname "$0")" && pwd)"
SCANS="$DIR/scans"
mkdir -p "$SCANS"

OUT="$SCANS/scan_$(date +%Y-%m-%d_%H%M).xml"
echo "[*] Scanning $TARGET -> $OUT"
# -sV: detect service versions   -T4: faster timing   --open: only open ports
# Run with sudo to also get MAC addresses and vendors.
nmap -sV -T4 --open "$TARGET" -oX "$OUT" > /dev/null

COUNT=$(ls "$SCANS"/*.xml 2>/dev/null | wc -l)
if [ "$COUNT" -lt 2 ]; then
    echo "[*] First scan saved. Run again later to see changes."
    python3 "$DIR/netscan_diff.py" --summary "$OUT"
else
    python3 "$DIR/netscan_diff.py" --latest "$SCANS" || true
fi
