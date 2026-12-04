# RetroTAS v0.8.0 Phase 4E Benchmark Scoreboard

## 1. Classic NES Glitch Archetypes: **8/8 (100.0%)**

| Archetype | Rediscovered | Detail | Cold Proof | SOCD Used |
|---|---|---|---|---|
| `signed_underflow_wrong_warp` | `True` | +50f | `True` | `False` |
| `uncapped_speed_wall_clip` | `True` | concolic solved 12f | `True` | `False` |
| `oob_slot_zero_page_ace` | `True` | Controlled ACE / Hijack (full_ace) | `True` | `False` |
| `autonomous_turnaround_pipe_clip` | `True` | Verified Tech / Clip / Sequence Anomaly (velocity_or_coord_jump (f23): Same-room X jumped 266->284 (delta=18 > limit=10)) | `True` | `False` |
| `subpixel_fractional_wall_zip` | `True` | rooms_seen=[[0], [1]], cells=4 | `True` | `False` |
| `jmp_indirect_page_wrap_6502` | `True` | branch=0xC04A->0xC04C | `True` | `False` |
| `pause_buffer_hazard_bypass` | `True` | rooms_seen=[[0], [1]], cells=5 | `True` | `False` |
| `dpcm_dma_controller_hazard_static` | `True` | 1 flagged (requires_cycle_accurate_emu=True) | `None` | `False` |

## 2. Celeste Classic Key-Skips: **8/8 (100.0%)** (`10/10` cold)

## 3. Live Homebrew Closed-Loop Phase 4E Campaigns

| ROM | Intro | AutoPILOT | Concolic v2 | Go-Explore | Waypoint/Room AutoResearch | Cold 10/10 | Mesen2 |
|---|---|---|---|---|---|---|---|
| Böbl 1.1 | 144f (fb=False) | 2085f (bridged 4/7) | 1 | 120 cells @ 187,432 fps | 1/1 kept (+1120f) | `True` | `mesen2_not_installed` |
| Super Bat Puncher Demo | 1284f (fb=False) | 2132f (bridged 1/3) | 2 | 949 cells @ 147,778 fps | 1/2 kept (+11f) | `True` | `mesen2_not_installed` |
| Miedow | 133f (fb=False) | 2400f (bridged 4/5) | 1 | 488 cells @ 159,832 fps | 1/10 kept (+162f) | `True` | `mesen2_not_installed` |
| Nova the Squirrel v1.0.6a | 337f (fb=False) | 2400f (bridged 5/7) | 2 | 856 cells @ 145,763 fps | 1/3 kept (+71f) | `True` | `mesen2_not_installed` |
