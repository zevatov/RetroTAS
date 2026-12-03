## Summary

Briefly describe the generic improvement, fix, or new capability.

## Checklist

- [ ] No game-specific hardcoding, per-ROM overrides, or controller-illegal cheats (`socd_used` accurately tracked)
- [ ] No commercial/third-party ROMs (`.nes`, `.sfc`, `.gb`, `.gba`) or external movie files (`.fm2`, `.bk2`) committed
- [ ] No hardcoded personal home directory paths (use `Path.home()`, `$HOME`, or repo-relative paths)
- [ ] `mypy --strict retrotas timing_sweep.py benchmarks tests` passes cleanly
- [ ] `python3 -m unittest discover -s tests -v` passes
- [ ] `bash demo/check.sh` passes (when local Chimera runner is available)
