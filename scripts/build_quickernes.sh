#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM="${ROOT}/.build/quickernes-upstream"
BUILD_OBJ="${ROOT}/.build/quickernes-obj"
OUT_DIR="${ROOT}/.build/local"
EXT="so"
SHARED_FLAG="-shared"
if [[ "$(uname -s)" == "Darwin" ]]; then
  EXT="dylib"
  SHARED_FLAG="-dynamiclib"
fi
OUT_LIB="${OUT_DIR}/libquickerNES.${EXT}"
QUICKERNES_COMMIT="f2774248c7d818a0c14f92359c64bfecfb3db833"

if [[ ! -d "${UPSTREAM}/source/quickerNES/core" ]]; then
  echo "Cloning ToolAssisted-run/chimera-core-quickernes (${QUICKERNES_COMMIT}) into ${UPSTREAM}..."
  git clone --recursive https://github.com/ToolAssisted-run/chimera-core-quickernes.git "${UPSTREAM}"
  git -C "${UPSTREAM}" checkout "${QUICKERNES_COMMIT}"
  git -C "${UPSTREAM}" submodule update --init --recursive
fi

mkdir -p "${BUILD_OBJ}" "${OUT_DIR}"

if [[ -z "${CXX:-}" ]]; then
  if command -v clang++ >/dev/null 2>&1; then
    CXX="clang++"
  elif command -v g++ >/dev/null 2>&1; then
    CXX="g++"
  else
    echo "ERROR: No C++20 compiler found (install clang++ or g++)." >&2
    exit 1
  fi
fi
COMMON_FLAGS=(
  -std=c++20
  -O3
  -fPIC
  -fno-strict-aliasing
  -D_QUICKERNES_ENABLE_TRACEBACK_SUPPORT
  -D_QUICKERNES_SUPPORT_ARKANOID_INPUTS
  -D_QUICKERNES_DETECT_JOYPAD_READS
  -D_QUICKERNES_DETECT_BAD_ACCESS
  "-D__JAFFAR_COMMON_INLINE__=__attribute__((__used__)) inline"
  "-I${UPSTREAM}/source"
  "-I${UPSTREAM}/source/quickerNES"
  "-I${UPSTREAM}/source/quickerNES/core"
  "-I${UPSTREAM}/extern/jaffarCommon/include"
  "-I${UPSTREAM}/extern/jaffarCommon/third_party"
)

SRCS=(
  "${UPSTREAM}/source/quickerNES/core/apu/apu.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/oscs.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/buffer.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/blipBuffer.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/NESEffectsBuffer.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/effectsBuffer.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/multiBuffer.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/namco/apu_namco.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/vrc6/apu_vrc6.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/vrc7/emu2413.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/vrc7/emu2413_state.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/vrc7/apu_vrc7.cpp"
  "${UPSTREAM}/source/quickerNES/core/apu/fme7/apu_fme7.cpp"
  "${UPSTREAM}/source/quickerNES/core/ppu/ppu.cpp"
  "${UPSTREAM}/source/quickerNES/core/ppu/ppuImpl.cpp"
  "${UPSTREAM}/source/quickerNES/core/ppu/ppuRendering.cpp"
  "${UPSTREAM}/source/quickerNES/core/mappers/mapper.cpp"
  "${UPSTREAM}/source/quickerNES/core/emu.cpp"
  "${UPSTREAM}/source/quickerNES/core/cpuPaged.cpp"
  "${UPSTREAM}/source/quickerNES/core/cpuFlat.cpp"
  "${UPSTREAM}/extern/jaffarCommon/third_party/metrohash128/metrohash128.cpp"
)

OBJS=()
for src in "${SRCS[@]}"; do
  rel="${src#"${UPSTREAM}/"}"
  obj="${BUILD_OBJ}/${rel//\//_}.o"
  if [[ ! -f "${obj}" || "${src}" -nt "${obj}" ]]; then
    "${CXX}" "${COMMON_FLAGS[@]}" -Wno-unused-parameter -Wno-deprecated-declarations -c "${src}" -o "${obj}" &
  fi
  OBJS+=("${obj}")
done
wait

BRIDGE_OBJ="${BUILD_OBJ}/quickernes_bridge.o"
"${CXX}" "${COMMON_FLAGS[@]}" -Wall -Wextra -c "${ROOT}/retrotas/native/quickernes_bridge.cpp" -o "${BRIDGE_OBJ}"

"${CXX}" "${SHARED_FLAG}" -O3 "${BRIDGE_OBJ}" "${OBJS[@]}" -lpthread -o "${OUT_LIB}"
echo "Built ${OUT_LIB} ($(wc -c < "${OUT_LIB}") bytes)"
