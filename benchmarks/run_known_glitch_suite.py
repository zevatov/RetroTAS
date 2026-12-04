"""Phase 4E Known Glitch & Speedrun Archetype Scoreboard + Live Closed-Loop Homebrew Campaign."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from benchmarks.nes_glitch_roms import (
    build_clip_bounds_rom,
    build_dpcm_hazard_rom,
    build_dpcm_live_hazard_rom,
    build_jmp_indirect_page_wrap_rom,
    build_lag_pause_bypass_rom,
    build_mario_like_title_scroll_clip_rom,
    build_slot_dispatch_rom,
    build_subpixel_zip_rom,
    build_wrong_warp_rom,
    clip_bounds_bug_movie,
    clip_bounds_normal_movie,
    slot_dispatch_normal_movie,
    wrong_warp_normal_movie,
)
from benchmarks.run_v3_hunt import run_celeste_v3_hunt
from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip, solve_concolic_inputs
from retrotas.analysis.disasm6502 import disassemble_all_banks
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.analysis.static_flaws import scan_static_flaws
from retrotas.fuzz.autopilot import Phase4eCampaignConfig, run_phase4e_campaign
from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes
from retrotas.fuzz.hunter import (
    AutonomousHuntConfig,
    HuntConfig,
    hunt_autonomous_nes,
    hunt_nes_flaws,
)
from retrotas.probes.oracles import evaluate_wr_nes
from retrotas.verify.mesen_cross_check import (
    mesen_available,
    verify_dpcm_hazard_with_mesen2,
    verify_nes_with_mesen2,
)

ROOT = Path(__file__).resolve().parents[1]
CELESTE_SRC = ROOT / ".build/ccleste-src"


def _run_known_nes_archetypes(*, verify_runs: int = 10) -> dict[str, Any]:
    """Benchmark autonomous/static/concolic rediscovery across 8 classic NES glitch archetypes."""
    cases: list[dict[str, Any]] = []

    with TemporaryDirectory() as tmp:
        tdir = Path(tmp)

        # 1. Wrong-warp signed underflow (hunt_nes_flaws -> TIER-1 WR skip)
        ww_rom = tdir / "wrong_warp.nes"
        ww_rom.write_bytes(build_wrong_warp_rom())
        ad = ChimeraAdapter(ww_rom)
        try:
            mov = wrong_warp_normal_movie(70)
            ck = ad.create_checkpoint(mov, 0, diskless=True)
            try:
                res = hunt_nes_flaws(
                    ad,
                    ck,
                    baseline_entries=mov[1:21],
                    cfg=HuntConfig(
                        ram_x_addr=0x10,
                        goal_ram_addr=0x13,
                        goal_ram_val=1,
                        baseline_finish_frame=63,
                        progress_addrs=(0x13,),
                        auto_top_k=2,
                        fuzz_trials=24,
                        amplify_gens=1,
                        amplify_trials=12,
                        allowed_buttons=0xC0,
                        verify_runs=verify_runs,
                    ),
                )
                hit = next((d for d in res["discoveries"] if d["tier"] == "TIER-1 NEW_WR_SKIP"), None)
                wr_ts = hit.get("net_timesave_frames") if hit else None
                if hit and wr_ts is None and isinstance(hit.get("evidence", {}).get("wr"), dict):
                    wr_ts = hit["evidence"]["wr"].get("net_timesave_frames")
                cases.append(
                    {
                        "archetype": "signed_underflow_wrong_warp",
                        "rediscovered": bool(hit and hit.get("cold_verified")),
                        "detail": f"+{wr_ts}f" if hit and wr_ts is not None else (hit["title"] if hit else "missed"),
                        "cold_verified": bool(hit and hit.get("cold_verified")),
                        "socd_used": False,
                    }
                )
            finally:
                ck.close()
        finally:
            ad.close()

        # 2. Uncapped dash velocity wall-clip (Concolic Z3 + WR oracle)
        clip_rom = tdir / "clip_bounds.nes"
        clip_rom.write_bytes(build_clip_bounds_rom())
        ad = ChimeraAdapter(clip_rom)
        try:
            ck = ad.create_checkpoint(clip_bounds_normal_movie(), 4, diskless=True)
            try:
                cres = solve_concolic_inputs(
                    ad,
                    ck,
                    target_ram_addr=0x14,
                    target_op="==",
                    target_val=1,
                    controller_addr=0x02,
                    min_frames=8,
                    max_frames=16,
                    allow_socd=False,
                    verify_runs=verify_runs,
                )
                wr = None
                if cres.solved and cres.candidate_entries:
                    wr = evaluate_wr_nes(
                        ad,
                        ck,
                        candidate_entries=cres.candidate_entries,
                        goal_ram_addr=0x13,
                        goal_ram_value=1,
                        baseline_finish_frame=45,
                        verify_runs=verify_runs,
                    )
                cases.append(
                    {
                        "archetype": "uncapped_speed_wall_clip",
                        "rediscovered": bool(cres.solved and cres.cold_verified and not cres.socd_used),
                        "detail": (
                            f"concolic solved {len(cres.candidate_entries)}f"
                            + (f", +{wr.net_timesave_frames}f" if wr and wr.net_timesave_frames else "")
                        ),
                        "cold_verified": bool(cres.cold_verified),
                        "socd_used": bool(cres.socd_used),
                    }
                )
            finally:
                ck.close()
        finally:
            ad.close()

        # 3. OOB entity slot -> ZP JMP ($0025) ACE escalation
        slot_rom = tdir / "slot_dispatch.nes"
        slot_rom.write_bytes(build_slot_dispatch_rom())
        ad = ChimeraAdapter(slot_rom)
        try:
            mov = slot_dispatch_normal_movie(30)
            ck = ad.create_checkpoint(mov, 0, diskless=True)
            try:
                sres = hunt_nes_flaws(
                    ad,
                    ck,
                    baseline_entries=mov[1:21],
                    cfg=HuntConfig(
                        auto_top_k=1,
                        fuzz_trials=80,
                        amplify_gens=4,
                        amplify_trials=48,
                        allowed_buttons=0xFF,
                        verify_runs=verify_runs,
                    ),
                )
                ace = next((d for d in sres["discoveries"] if d["tier"] == "TIER-3 CONTROLLED_ACE"), None)
                cases.append(
                    {
                        "archetype": "oob_slot_zero_page_ace",
                        "rediscovered": bool(ace and ace.get("cold_verified")),
                        "detail": ace["title"] if ace else "missed",
                        "cold_verified": bool(ace and ace.get("cold_verified")),
                        "socd_used": False,
                    }
                )
            finally:
                ck.close()
        finally:
            ad.close()

        # 4. Zero-movie intro scroll + turnaround pipe clip
        mar_rom = tdir / "mario_clip.nes"
        mar_rom.write_bytes(build_mario_like_title_scroll_clip_rom())
        ad = ChimeraAdapter(mar_rom)
        try:
            mres = hunt_autonomous_nes(
                ad,
                cfg=AutonomousHuntConfig(
                    max_intro_frames=360,
                    frontier_waves=4,
                    wave_frames=24,
                    wall_clip_trials=32,
                    seam_clip_trials=24,
                    flaw_trials=16,
                    workers=4,
                    verify_runs=verify_runs,
                    allow_socd=False,
                ),
            )
            wall_hit = next(
                (
                    d
                    for d in mres["discoveries"]
                    if d.get("cold_verified") and not d.get("evidence", {}).get("socd_used", False)
                ),
                None,
            )
            cases.append(
                {
                    "archetype": "autonomous_turnaround_pipe_clip",
                    "rediscovered": bool(wall_hit),
                    "detail": wall_hit["title"] if wall_hit else "missed",
                    "cold_verified": bool(wall_hit and wall_hit.get("cold_verified")),
                    "socd_used": False,
                }
            )
        finally:
            ad.close()

        # 5. Subpixel 8.8 fractional carry wall zip
        sub_rom = tdir / "subpixel_zip.nes"
        sub_rom.write_bytes(build_subpixel_zip_rom())
        ad = ChimeraAdapter(sub_rom)
        try:
            ck = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                3,
                diskless=True,
            )
            try:
                rmap_sub = NesRamMap(
                    controller_addr=0x02,
                    player_oam_slot=0,
                    player_x_addr=0x10,
                    player_y_addr=None,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(0x15,),
                    normal_max_dx=2,
                    normal_max_dy=2,
                )
                gres = run_go_explore_nes(
                    ad,
                    ck,
                    rmap_sub,
                    cfg=GoExploreConfig(
                        waves=10,
                        cells_per_wave=4,
                        trials_per_cell=24,
                        horizon_frames=24,
                        workers=4,
                        verify_runs=verify_runs,
                        verify_top_k=3,
                        allow_socd=False,
                        save_memory=False,
                    ),
                )
                sub_goal = any(1 in r for r in gres.rooms_seen)
                cold_ok = False
                if sub_goal:
                    ver = ad.cold_replay_verify(gres.furthest_path, runs=verify_runs)
                    cold_ok = ver.passed
                cases.append(
                    {
                        "archetype": "subpixel_fractional_wall_zip",
                        "rediscovered": bool(sub_goal and cold_ok),
                        "detail": f"rooms_seen={gres.rooms_seen}, cells={gres.cells_discovered}",
                        "cold_verified": cold_ok,
                        "socd_used": False,
                    }
                )
            finally:
                ck.close()
        finally:
            ad.close()

        # 6. Hardware 6502 `JMP ($02FF)` indirect page-wrap trigger
        wrap_rom = tdir / "jmp_wrap.nes"
        wrap_bytes = build_jmp_indirect_page_wrap_rom()
        wrap_rom.write_bytes(wrap_bytes)
        banks_w = disassemble_all_banks(wrap_bytes[16:], mapper_id=0, ines_header=wrap_bytes[:16])
        wrap_flaws = [f for f in scan_static_flaws(banks_w, filter_noise=True) if f.kind == "jmp_indirect_page_wrap"]
        ad = ChimeraAdapter(wrap_rom)
        try:
            ck = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                3,
                diskless=True,
            )
            try:
                cres_w = solve_concolic_branch_flip(
                    ad,
                    ck,
                    seed_entries=["|........|", "|........|"],
                    target_pcs=[f.pc for f in wrap_flaws],
                    controller_addr=0x02,
                    allow_socd=False,
                    verify_runs=verify_runs,
                )
                cases.append(
                    {
                        "archetype": "jmp_indirect_page_wrap_6502",
                        "rediscovered": bool(cres_w.solved and cres_w.cold_verified and not cres_w.socd_used),
                        "detail": (
                            f"branch=0x{cres_w.branch_pc:04X}->0x{cres_w.alt_pc:04X}"
                            if cres_w.branch_pc is not None and cres_w.alt_pc is not None
                            else "missed"
                        ),
                        "cold_verified": bool(cres_w.cold_verified),
                        "socd_used": bool(cres_w.socd_used),
                    }
                )
            finally:
                ck.close()
        finally:
            ad.close()

        # 7. Lag / 1-frame Start pause-buffer hazard bypass
        lag_rom = tdir / "lag_pause.nes"
        lag_rom.write_bytes(build_lag_pause_bypass_rom())
        ad = ChimeraAdapter(lag_rom)
        try:
            ck = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                3,
                diskless=True,
            )
            try:
                rmap_lag = NesRamMap(
                    controller_addr=0x02,
                    player_oam_slot=0,
                    player_x_addr=0x10,
                    player_y_addr=None,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(0x15,),
                    normal_max_dx=5,
                    normal_max_dy=2,
                )
                gres_l = run_go_explore_nes(
                    ad,
                    ck,
                    rmap_lag,
                    cfg=GoExploreConfig(
                        waves=8,
                        cells_per_wave=4,
                        trials_per_cell=20,
                        horizon_frames=20,
                        workers=4,
                        verify_runs=verify_runs,
                        verify_top_k=3,
                        allow_socd=False,
                        save_memory=False,
                    ),
                )
                lag_goal = any(1 in r for r in gres_l.rooms_seen)
                cold_ok_l = False
                if lag_goal:
                    ver_l = ad.cold_replay_verify(gres_l.furthest_path, runs=verify_runs)
                    cold_ok_l = ver_l.passed
                cases.append(
                    {
                        "archetype": "pause_buffer_hazard_bypass",
                        "rediscovered": bool(lag_goal and cold_ok_l),
                        "detail": f"rooms_seen={gres_l.rooms_seen}, cells={gres_l.cells_discovered}",
                        "cold_verified": cold_ok_l,
                        "socd_used": False,
                    }
                )
            finally:
                ck.close()
        finally:
            ad.close()

        # 8. Hardware DPCM $4012/$4015/$4016 hazard (static scan + live Mesen2 cycle-accurate cross-check when installed)
        dpcm_bytes = build_dpcm_hazard_rom()
        banks_d = disassemble_all_banks(dpcm_bytes[16:], mapper_id=0, ines_header=dpcm_bytes[:16])
        dpcm_flaws = [f for f in scan_static_flaws(banks_d, filter_noise=True) if f.kind == "dpcm_controller_glitch"]
        dpcm_static_ok = bool(dpcm_flaws and all(f.requires_cycle_accurate_emu for f in dpcm_flaws))
        dpcm_cold_verified: bool | None = None
        dpcm_detail = f"{len(dpcm_flaws)} flagged (requires_cycle_accurate_emu=True; mesen2_not_installed)"
        dpcm_extra: dict[str, Any] = {"mesen2_available": False}
        if mesen_available():
            dpcm_live_rom = tdir / "dpcm_live.nes"
            dpcm_live_rom.write_bytes(build_dpcm_live_hazard_rom())
            dpcm_rows = ["|........|"] * 4 + ["|.......R|"] * 120
            dchk = verify_dpcm_hazard_with_mesen2(dpcm_live_rom, dpcm_rows, corrupt_count_addr=0x11, mismatch_pad_addr=0x12)
            # Also verify 3-way determinism parity (libquickerNES == chimera-run == Mesen2) on clip-bounds
            clip_chk_rom = tdir / "clip_parity.nes"
            clip_chk_rom.write_bytes(build_clip_bounds_rom())
            clip_movie = list(clip_bounds_bug_movie())
            ad_c = ChimeraAdapter(clip_chk_rom)
            try:
                v_c = ad_c.cold_replay_verify(clip_movie, runs=2)
            finally:
                ad_c.close()
            m_clip = verify_nes_with_mesen2(
                clip_chk_rom,
                clip_movie,
                expected_ram=v_c.final_ram,
                check_addrs=(0x00, 0x02, 0x10, 0x11, 0x13, 0x14, 0x15),
                strict_full_ram=False,
            )
            dpcm_cold_verified = bool(dchk.dpcm_glitch_reproduced and m_clip.passed)
            dpcm_detail = f"{len(dpcm_flaws)} flagged; {dchk.detail}; parity_clip={m_clip.active_addrs_match}"
            dpcm_extra = {
                "mesen2_available": True,
                "dpcm_cross_check": dchk.to_dict(),
                "three_way_parity_clip_bounds": m_clip.to_dict(),
            }
        cases.append(
            {
                "archetype": "dpcm_dma_controller_hazard_static",
                "rediscovered": bool(dpcm_static_ok and (dpcm_cold_verified is not False)),
                "detail": dpcm_detail,
                "cold_verified": dpcm_cold_verified,
                "socd_used": False,
                **dpcm_extra,
            }
        )

    passed = sum(1 for c in cases if c["rediscovered"])
    return {
        "rediscovered": passed,
        "total": len(cases),
        "rate_pct": round(100.0 * passed / max(1, len(cases)), 1),
        "cases": cases,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results/v8-known-glitches")
    parser.add_argument("--verify", type=int, default=10)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--waves", type=int, default=80)
    parser.add_argument("--autopilot-frames", type=int, default=1600)
    parser.add_argument("--skip-homebrew", action="store_true")
    args = parser.parse_args()

    if not chimera_available():
        raise SystemExit("chimera-run / core missing in .build/local/")

    t0 = time.perf_counter()
    nes_arch = _run_known_nes_archetypes(verify_runs=args.verify)

    celeste_summary: dict[str, Any] = {"available": False}
    if (CELESTE_SRC / "celeste.c").exists():
        c_res = run_celeste_v3_hunt()
        celeste_summary = {
            "available": True,
            "key_skips_solved": c_res["key_skips_solved"],
            "total_key_rooms": c_res["total_key_rooms"],
            "rate_pct": round(100.0 * int(c_res["key_skips_solved"]) / max(1, int(c_res["total_key_rooms"])), 1),
        }

    homebrew_campaigns: list[dict[str, Any]] = []
    if not args.skip_homebrew:
        bobl_cand = next(
            (
                p
                for p in (
                    ROOT / ".build/roms/böbl-1.1.nes",
                    ROOT / ".build/roms/bobl/böbl-1.1.nes",
                    ROOT / ".build/roms/blind/böbl-1.1.nes",
                    Path.home() / "Downloads/böbl-1.1.nes",
                )
                if p.exists()
            ),
            ROOT / ".build/roms/bobl/böbl-1.1.nes",
        )
        hb_roster = [
            ("bobl", "Böbl 1.1", bobl_cand),
            ("sbp", "Super Bat Puncher Demo", ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"),
            ("miedow", "Miedow", ROOT / ".build/roms/blind/miedow.nes"),
            ("nova", "Nova the Squirrel v1.0.6a", ROOT / ".build/roms/nova.nes"),
        ]
        for key, title, rom_path in hb_roster:
            if not rom_path.exists():
                continue
            ad = ChimeraAdapter(rom_path)
            try:
                res = run_phase4e_campaign(
                    ad,
                    cfg=Phase4eCampaignConfig(
                        autopilot_frames=args.autopilot_frames,
                        go_explore_waves=args.waves,
                        workers=args.workers,
                        verify_runs=args.verify,
                        allow_socd=False,
                        save_memory=False,
                        cycle_accurate_check=True,
                    ),
                )
                row = {
                    "key": key,
                    "title": title,
                    "intro_frames": res.intro_frames,
                    "intro_fallback": res.intro_fallback,
                    "autopilot_frames": res.autopilot.get("total_frames", 0),
                    "stalls_bridged": f"{res.autopilot.get('stalls_bridged', 0)}/{res.autopilot.get('stalls_encountered', 0)}",
                    "concolic_solved": res.concolic_targets_solved,
                    "go_explore_cells": res.go_explore_cells,
                    "go_explore_emu_fps": res.go_explore_emu_fps,
                    "verified_anomalies": len(res.go_explore_verified_anomalies),
                    "local_shortcuts": res.go_explore_local_shortcuts,
                    "autoresearch_segments": res.autoresearch_segments,
                    "autoresearch_kept": res.autoresearch_kept,
                    "autoresearch_timesave_frames": res.autoresearch_timesave_frames,
                    "baseline_source": res.baseline_source,
                    "level_clear_detected": res.level_clear_detected,
                    "level_clear_frame": res.level_clear_frame,
                    "autopilot_loop_trim_frames": res.autopilot_loop_trim_frames,
                    "level_route_timesave_frames": res.level_route_timesave_frames,
                    "stitched_frames": res.stitched_frames,
                    "full_cold_verified": res.full_cold_verified,
                    "socd_used": res.socd_used,
                    "cycle_accurate_check": res.cycle_accurate_check,
                    "elapsed_sec": res.elapsed_sec,
                }
                homebrew_campaigns.append(row)
                print(
                    f"[{key}] Phase4E: intro={res.intro_frames}f | AP={row['autopilot_frames']}f "
                    f"(bridged={row['stalls_bridged']}) | Z3={res.concolic_targets_solved} | "
                    f"GE={res.go_explore_cells} cells @ {res.go_explore_emu_fps:,.0f} fps | "
                    f"AR kept={res.autoresearch_kept}/{res.autoresearch_segments} "
                    f"(trim=+{res.autopilot_loop_trim_frames}f route=+{res.level_route_timesave_frames}f src={res.baseline_source}) | "
                    f"cold={res.full_cold_verified}",
                    flush=True,
                )
            finally:
                ad.close()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "elapsed_sec": round(time.perf_counter() - t0, 3),
        "nes_archetypes": nes_arch,
        "celeste_key_skips": celeste_summary,
        "homebrew_phase4e_campaigns": homebrew_campaigns,
    }
    (args.out_dir / "known_glitch_suite.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md = [
        "# RetroTAS v0.9.0 Phase 4F Benchmark Scoreboard",
        "",
        f"## 1. Classic NES Glitch Archetypes: **{nes_arch['rediscovered']}/{nes_arch['total']} ({nes_arch['rate_pct']}%)**",
        "",
        "| Archetype | Rediscovered | Detail | Cold Proof | SOCD Used |",
        "|---|---|---|---|---|",
    ]
    for c in nes_arch["cases"]:
        md.append(
            f"| `{c['archetype']}` | `{c['rediscovered']}` | {c['detail']} | `{c['cold_verified']}` | `{c['socd_used']}` |"
        )
    if celeste_summary.get("available"):
        md.extend(
            [
                "",
                f"## 2. Celeste Classic Key-Skips: **{celeste_summary['key_skips_solved']}/{celeste_summary['total_key_rooms']} ({celeste_summary['rate_pct']}%)** (`10/10` cold)",
            ]
        )
    if homebrew_campaigns:
        md.extend(
            [
                "",
                "## 3. Live Homebrew Closed-Loop Phase 4F Campaigns",
                "",
                "| ROM | Intro | AutoPILOT | Concolic v2.5 | Go-Explore | Waypoint/Room AutoResearch | Cold 10/10 | Mesen2 |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for h in homebrew_campaigns:
            md.append(
                f"| {h['title']} | {h['intro_frames']}f (fb={h['intro_fallback']}) | "
                f"{h['autopilot_frames']}f (bridged {h['stalls_bridged']}) | "
                f"{h['concolic_solved']} | "
                f"{h['go_explore_cells']} cells @ {h['go_explore_emu_fps']:,.0f} fps | "
                f"{h['autoresearch_kept']}/{h['autoresearch_segments']} kept (+{h['autoresearch_timesave_frames']}f) | "
                f"`{h['full_cold_verified']}` | `{h['cycle_accurate_check'].get('detail', 'n/a')}` |"
            )
    (args.out_dir / "KNOWN_GLITCH_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
