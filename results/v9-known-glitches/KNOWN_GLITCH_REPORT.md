# RetroTAS v0.9.0 Phase 4F Benchmark Scoreboard

## 1. Classic NES Glitch Archetypes: **8/8 (100.0%)**

| Archetype | Rediscovered | Detail | Cold Proof | SOCD Used |
|---|---|---|---|---|
| `signed_underflow_wrong_warp` | `True` | +49f | `True` | `False` |
| `uncapped_speed_wall_clip` | `True` | concolic solved 12f | `True` | `False` |
| `oob_slot_zero_page_ace` | `True` | Controlled ACE / Hijack (full_ace) | `True` | `False` |
| `autonomous_turnaround_pipe_clip` | `True` | Verified Tech / Clip / Sequence Anomaly (velocity_or_coord_jump (f23): Same-room X jumped 266->284 (delta=18 > limit=10)) | `True` | `False` |
| `subpixel_fractional_wall_zip` | `True` | rooms_seen=[[0], [1]], cells=4 | `True` | `False` |
| `jmp_indirect_page_wrap_6502` | `True` | branch=0xC04A->0xC04C | `True` | `False` |
| `pause_buffer_hazard_bypass` | `True` | rooms_seen=[[0], [1]], cells=5 | `True` | `False` |
| `dpcm_dma_controller_hazard_static` | `True` | 1 flagged; Mesen2 DPCM $4016 corrupted_reads=2 (mismatch_pad=0x03) vs libquickerNES=0; parity_clip=True | `True` | `False` |

## 2. Celeste Classic Key-Skips: **8/8 (100.0%)** (`10/10` cold)

## 3. Live Homebrew Closed-Loop Phase 4F Campaigns

| ROM | Intro | AutoPILOT | Concolic v2.5 | Go-Explore | Waypoint/Room AutoResearch | Cold 10/10 | Mesen2 |
|---|---|---|---|---|---|---|---|
| Böbl 1.1 | 144f (fb=False) | 1600f (bridged 4/5) | 2 | 121 cells @ 182,150 fps | 1/1 kept (+12f) | `True` | `mesen2_ok (sha256=42ed96a488de6022, ram_match=False, addrs_ok=True, sim=98.44%)` |
| Super Bat Puncher Demo | 1284f (fb=False) | 1600f (bridged 1/2) | 2 | 1649 cells @ 109,775 fps | 2/5 kept (+14f) | `True` | `mesen2_ok (sha256=4ae2e06360035b61, ram_match=False, addrs_ok=True, sim=89.11%)` |
| Miedow | 133f (fb=False) | 1600f (bridged 2/2) | 1 | 456 cells @ 152,426 fps | 1/7 kept (+151f) | `True` | `mesen2_ram_mismatch (sha256=49fb856a917725ec, addrs_ok=False, sim=97.56%)` |
| Nova the Squirrel v1.0.6a | 337f (fb=False) | 1600f (bridged 2/3) | 2 | 206 cells @ 161,850 fps | 4/7 kept (+33f) | `True` | `mesen2_ok (sha256=f95f7778fa67954e, ram_match=False, addrs_ok=True, sim=97.07%)` |
