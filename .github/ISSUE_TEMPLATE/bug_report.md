---
name: Bug Report
about: Report a bug, false positive, type failure, or verification discrepancy in RetroTAS
title: "[BUG] "
labels: ["bug"]
assignees: ''
---

### Summary
Describe what happened and what you expected instead.

### Reproduction Steps
1. Command or MCP tool call (without attaching proprietary ROMs):
   ```bash
   retrotas ...
   ```
2. Expected behavior:
3. Actual behavior / output:

### Environment
- **RetroTAS version**: e.g., `0.9.0` (`retrotas --version`)
- **OS & Architecture**: e.g., macOS 15 arm64 / Ubuntu 24.04 x86_64
- **Python version**: e.g., `3.13`
- **`retrotas doctor --json` output** *(optional, omit local ROM names)*:

### Verification Checks
- Does this reproduce on synthetic fixtures (`results/timing-race/timing-race.nes` or `benchmarks/nes_glitch_roms.py`)?
- Relevant traceback or sanitized JSON snippet:
