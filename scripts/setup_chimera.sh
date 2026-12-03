#!/usr/bin/env bash
# Build and stage local Chimera headless runner + first-byte patch in .build/local/
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
LOCAL_DIR="$ROOT_DIR/.build/local"
UPSTREAM_DIR="$ROOT_DIR/.build/chimera-upstream"
CORE_DIR="$ROOT_DIR/.build/quickernes-upstream"

CHIMERA_REPO="https://github.com/ToolAssisted-run/chimera.git"
CHIMERA_COMMIT="89ff7b02da5408197896cec8cea9465b45c71df0"
QUICKERNES_REPO="https://github.com/ToolAssisted-run/chimera-core-quickernes.git"
QUICKERNES_COMMIT="f2774248c7d818a0c14f92359c64bfecfb3db833"

echo "[RetroTAS] Staging directory: $LOCAL_DIR"
mkdir -p "$LOCAL_DIR"

if [[ ! -d "$UPSTREAM_DIR/.git" ]]; then
  echo "[RetroTAS] Cloning pinned Chimera commit ($CHIMERA_COMMIT)..."
  git clone --recursive "$CHIMERA_REPO" "$UPSTREAM_DIR"
fi

pushd "$UPSTREAM_DIR" >/dev/null
git checkout "$CHIMERA_COMMIT"
git submodule update --init --recursive

if git apply --check "$ROOT_DIR/patches/0001-chimera-first-byte.patch" >/dev/null 2>&1; then
  echo "[RetroTAS] Applying 0001-chimera-first-byte.patch..."
  git apply "$ROOT_DIR/patches/0001-chimera-first-byte.patch"
else
  echo "[RetroTAS] Patch already applied or tree modified; continuing build check..."
fi

cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target chimera-run -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"

if [[ -f build/chimera-run ]]; then
  cp build/chimera-run "$LOCAL_DIR/chimera-run"
elif [[ -f build/source/engine/tools/chimera-run ]]; then
  cp build/source/engine/tools/chimera-run "$LOCAL_DIR/chimera-run"
fi
find build -maxdepth 4 \( -name "*.dylib" -o -name "*.so" \) -exec cp {} "$LOCAL_DIR/" \; || true
popd >/dev/null

echo ""
echo "[RetroTAS] Runner staged (if build succeeded) into .build/local/"
echo "[RetroTAS] Next, build or copy your quickerNES core package from:"
echo "  Repo:   $QUICKERNES_REPO"
echo "  Commit: $QUICKERNES_COMMIT"
echo "  Target: $LOCAL_DIR/quickernes-aarch64.chimeraCore (or configure ChimeraAdapter(core=...))"
echo ""
echo "Verify everything with:"
echo "  bash demo/check.sh"
