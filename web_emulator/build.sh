#!/usr/bin/env bash
# Build the Kern web emulator into web_emulator/generated/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT/web_emulator/build"
OUT_ROOT="$ROOT/web_emulator/generated"

if ! command -v emcc >/dev/null 2>&1; then
  if [ -f "$HOME/emsdk/emsdk_env.sh" ]; then
    # shellcheck disable=SC1091
    source "$HOME/emsdk/emsdk_env.sh"
  else
    echo "emcc not found. Install the Emscripten SDK and retry." >&2
    exit 1
  fi
fi

JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

build_board() {
  local board="$1"
  local width height out_dir
  width="$(python3 "$ROOT/tools/boards.py" get "$board" width)"
  height="$(python3 "$ROOT/tools/boards.py" get "$board" height)"
  out_dir="$OUT_ROOT/${width}x${height}"

  mkdir -p "$BUILD_DIR" "$out_dir"
  emcmake cmake -S "$ROOT/web_emulator" -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DSIM_BOARD="$board" \
    -DSIM_LCD_H_RES="$width" \
    -DSIM_LCD_V_RES="$height"
  cmake --build "$BUILD_DIR" --target kern_web -- -j"$JOBS"

  cp "$BUILD_DIR/kern.js" "$out_dir/kern.js"
  cp "$BUILD_DIR/kern.wasm" "$out_dir/kern.wasm"
  if [ -f "$BUILD_DIR/kern.worker.js" ]; then
    cp "$BUILD_DIR/kern.worker.js" "$out_dir/kern.worker.js"
  fi
  echo "Wrote $out_dir/kern.js and $out_dir/kern.wasm"
}

if [ "$#" -gt 0 ]; then
  build_board "$1"
else
  built=""
  for board in $(python3 "$ROOT/tools/boards.py" list); do
    width="$(python3 "$ROOT/tools/boards.py" get "$board" width)"
    height="$(python3 "$ROOT/tools/boards.py" get "$board" height)"
    key="${width}x${height}"
    case " $built " in
      *" $key "*) continue ;;
    esac
    build_board "$board"
    built="$built $key"
  done
fi

echo "Serve with: python3 $ROOT/web_emulator/serve.py"
