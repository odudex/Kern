#!/bin/bash

# Render UI screenshots of the simulator, one folder of PNGs per board, into site/screens or the directory given.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="${1:-$REPO_ROOT/site/screens}"
# A small, a tall, a square and a landscape panel
BOARDS="${BOARDS:-wave_35 wave_5 wave_4b crowpanel}"
BUILD="$REPO_ROOT/simulator/build"

cmake -S "$REPO_ROOT/simulator" -B "$BUILD" -DCMAKE_BUILD_TYPE=Debug
cmake --build "$BUILD" --target kern_sim_screenshots -- -j"$(nproc)"

board() { python3 "$REPO_ROOT/tools/boards.py" get "$1" "$2"; }

DATA="$(mktemp -d)"
trap 'rm -rf "$DATA"' EXIT

for b in $BOARDS; do
    mkdir -p "$OUT/$b" "$DATA/$b"
    rm -f "$OUT/$b"/*.png
    "$BUILD/kern_sim_screenshots" "$(board "$b" width)" "$(board "$b" height)" \
        "$(board "$b" pmic)" "$(board "$b" can_power_off)" "$DATA/$b" "$OUT/$b"
    echo "$b: $(ls "$OUT/$b" | wc -l) screenshots in $OUT/$b"
done
