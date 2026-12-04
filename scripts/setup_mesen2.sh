#!/usr/bin/env bash
# Download and stage headless-capable Mesen2 (v2.1.1) into .build/tools/mesen2/ (macOS ARM64/x64 & Linux ARM64/x64).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DEST_DIR="${ROOT_DIR}/.build/tools/mesen2"
MESEN_VERSION="2.1.1"

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"

case "${OS_NAME}:${ARCH_NAME}" in
  Darwin:arm64)
    ASSET="Mesen_${MESEN_VERSION}_macOS_ARM64_AppleSilicon.zip"
    ;;
  Darwin:x86_64)
    ASSET="Mesen_${MESEN_VERSION}_macOS_x64_Intel.zip"
    ;;
  Linux:aarch64|Linux:arm64)
    ASSET="Mesen_${MESEN_VERSION}_Linux_ARM64.zip"
    ;;
  Linux:x86_64)
    ASSET="Mesen_${MESEN_VERSION}_Linux_x64.zip"
    ;;
  *)
    echo "Unsupported OS/arch for Mesen2 prebuilt setup: ${OS_NAME}/${ARCH_NAME}" >&2
    exit 1
    ;;
esac

URL="https://github.com/SourMesen/Mesen2/releases/download/${MESEN_VERSION}/${ASSET}"
ZIP_PATH="${DEST_DIR}/${ASSET}"

mkdir -p "${DEST_DIR}"
echo "[RetroTAS] Staging Mesen2 (${MESEN_VERSION}) for ${OS_NAME}/${ARCH_NAME}..."
if [[ ! -f "${ZIP_PATH}" ]]; then
  if command -v curl >/dev/null 2>&1; then
    curl -fSL -C - --retry 3 --connect-timeout 20 --max-time 300 -o "${ZIP_PATH}" "${URL}"
  elif command -v gh >/dev/null 2>&1; then
    gh release download "${MESEN_VERSION}" --repo SourMesen/Mesen2 --pattern "${ASSET}" --dir "${DEST_DIR}" --clobber
  else
    echo "ERROR: Neither curl nor gh found to download ${URL}" >&2
    exit 1
  fi
fi

if [[ "${OS_NAME}" == "Darwin" ]]; then
  if ! ditto -x -k "${ZIP_PATH}" "${DEST_DIR}" 2>/dev/null; then
    unzip -oq "${ZIP_PATH}" -d "${DEST_DIR}"
  fi
  if [[ -f "${DEST_DIR}/Mesen.app.zip" && ! -x "${DEST_DIR}/Mesen.app/Contents/MacOS/Mesen" ]]; then
    ditto -x -k "${DEST_DIR}/Mesen.app.zip" "${DEST_DIR}"
  fi
  MESEN_BIN="${DEST_DIR}/Mesen.app/Contents/MacOS/Mesen"
  if [[ -d "${DEST_DIR}/Mesen.app" ]]; then
    xattr -cr "${DEST_DIR}/Mesen.app" >/dev/null 2>&1 || true
  fi
else
  unzip -oq "${ZIP_PATH}" -d "${DEST_DIR}"
  MESEN_BIN="$(find "${DEST_DIR}" -maxdepth 3 -type f \( -name "Mesen" -o -name "Mesen2" \) | head -n 1)"
fi

if [[ -z "${MESEN_BIN:-}" || ! -f "${MESEN_BIN}" ]]; then
  echo "ERROR: Mesen2 executable not found after extracting ${ZIP_PATH}" >&2
  exit 1
fi
chmod +x "${MESEN_BIN}"

# Portable config next to Mesen binary skips interactive SetupWizardWindow and permits --testRunner Lua RAM output + P1 joypad
CFG_PATH="$(dirname "${MESEN_BIN}")/settings.json"
cat > "${CFG_PATH}" <<'JSON'
{
  "Debug": {
    "ScriptWindow": {
      "AllowIoOsAccess": true
    }
  },
  "Nes": {
    "Port1": {
      "Type": "NesController"
    },
    "AutoConfigureInput": false
  }
}
JSON

echo "[RetroTAS] Mesen2 binary: ${MESEN_BIN}"
echo "[RetroTAS] Portable settings: ${CFG_PATH}"

SAMPLE_ROM="${ROOT_DIR}/results/timing-race/timing-race.nes"
if [[ -f "${SAMPLE_ROM}" ]]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "${TMP_DIR}"' EXIT
  cat > "${TMP_DIR}/smoke.lua" <<LUA
local done = false
emu.addEventCallback(function()
    if done then return end
    if (emu.getState()["ppu.frameCount"] or 0) >= 2 then
        done = true
        local f = assert(io.open("${TMP_DIR}/ok.txt", "w"))
        f:write("ok")
        f:close()
        emu.stop(0)
    end
end, emu.eventType.endFrame)
LUA
  if "${MESEN_BIN}" --testRunner --timeout=10 --doNotSaveSettings "${TMP_DIR}/smoke.lua" "${SAMPLE_ROM}" >/dev/null 2>&1 && [[ -f "${TMP_DIR}/ok.txt" ]]; then
    echo "[RetroTAS] Mesen2 --testRunner smoke check: PASS"
  else
    echo "[RetroTAS] WARNING: Mesen2 binary staged, but headless --testRunner smoke check did not produce output." >&2
  fi
fi
