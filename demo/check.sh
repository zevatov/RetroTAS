#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
runner=${1:-${RETROTAS_RUNNER:-.build/local/chimera-run}}
if [[ -n "${2:-}" ]]; then
  core="$2"
elif [[ -n "${RETROTAS_CORE:-}" ]]; then
  core="$RETROTAS_CORE"
else
  arch_norm="$(uname -m)"
  case "$arch_norm" in
    arm64) arch_norm="aarch64" ;;
    amd64) arch_norm="x86_64" ;;
  esac
  if [[ -f ".build/local/quickernes-${arch_norm}.chimeraCore" ]]; then
    core=".build/local/quickernes-${arch_norm}.chimeraCore"
  else
    core="$(find .build/local -maxdepth 1 -name 'quickernes*.chimeraCore' 2>/dev/null | head -n 1 || true)"
    core="${core:-.build/local/quickernes-${arch_norm}.chimeraCore}"
  fi
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 demo/make_fixture.py "$work"
python3 timing_sweep.py --runner "$runner" --core "$core" \
  --game "$work/timing-race.nes" --movie "$work/baseline.txt" \
  --goal RAM:16:1 --column 1 --start 32 --length 2 --radius 5 --out "$work/result"
python3 - "$work/result/report.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
assert report["baseline_finish_frame"] == 65, report
assert report["verified_offsets"] == [0, -2, 1, 2, 3], report
assert report["cold_runs_per_verified_offset"] == 10, report
assert len(report["measured_offsets"]) == 11, report
fast, wide = (report["selections"][key] for key in ("fastest", "most_forgiving"))
assert (fast["finish_frame"], fast["window"], fast["minimum_savings_in_window"]) == (48, [-2, -2], 17), fast
assert (wide["finish_frame"], wide["window"], wide["minimum_savings_in_window"]) == (57, [1, 3], 8), wide
PY
cp "$work/timing-race.nes" "$work/result/"
run() {
  "$runner" --project "$work/result/fastest.chimeraProject" "$core" "$@" --meta "$work/marker.meta"
}
# The marker is sticky after finishing. Starting observation at 50 must return 50, not 48.
run --first-byte RAM:16:1 --first-byte-from 50
grep -qx 'first_byte_frame=50' "$work/marker.meta"
run --first-byte RAM:16:2
grep -qx 'first_byte_frame=none' "$work/marker.meta"
if run --first-byte RAM:2048:1; then
  echo "out-of-bounds marker was incorrectly accepted" >&2
  exit 1
fi
grep -qx 'detail=--first-byte: offset is outside RAM' "$work/marker.meta"
echo "Timing sweep and marker checks passed."
