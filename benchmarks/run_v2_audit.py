"""End-to-end RetroTAS v2 (Machine-Code-First) multi-game audit & tool comparison benchmark."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

from benchmarks.nes_glitch_roms import (
    build_clip_bounds_rom,
    build_slot_dispatch_rom,
    build_wrong_warp_rom,
    clip_bounds_normal_movie,
    slot_dispatch_ace_movie,
    slot_dispatch_normal_movie,
    wrong_warp_normal_movie,
)
from retrotas import mcp_server
from retrotas.analysis.static_flaws import analyze_with_radare2
from retrotas.probes.oracles import evaluate_wr_nes

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "results/v2-code-first-audit"


def run_celeste_v2_audit() -> dict[str, Any]:
    src_flaws = mcp_server.scan_celeste_source_flaws()
    key_rooms = [4, 12, 14, 18, 24, 25, 27, 29]
    key_skip_results: list[dict[str, Any]] = []

    for lvl in key_rooms:
        sess = mcp_server.open_celeste_session(level_index=lvl)
        sid = sess["session_id"]
        cmap = mcp_server.inspect_celeste_map(sid)

        # Normal baseline (may pick up key) vs key-skip (forbid_key=True)
        norm_nav = mcp_server.reach_celeste_target(
            sid,
            goal_kind="next_room",
            forbid_key=False,
            max_frames=260,
            beam_width=48,
        )
        skip_nav = mcp_server.reach_celeste_target(
            sid,
            goal_kind="next_room",
            forbid_key=True,
            max_frames=260,
            beam_width=48,
        )
        baseline_f = norm_nav["frames_used"] if norm_nav["reached"] else 260
        wr: dict[str, Any] | None = None
        if skip_nav["reached"]:
            wr = mcp_server.evaluate_wr_candidate(
                sid,
                baseline_finish_frame=baseline_f,
                candidate_celeste_inputs=skip_nav["inputs"],
                rta_radius=8,
                verify_runs=10,
            )
        key_skip_results.append(
            {
                "level_index": lvl,
                "meters": (lvl + 1) * 100,
                "objects": [o["type"] for o in cmap["objects"] if o["type"] not in ("PLAYER", "SMOKE", "ROOM_TITLE")],
                "normal_reached": norm_nav["reached"],
                "normal_frames": norm_nav["frames_used"] if norm_nav["reached"] else None,
                "skip_reached": skip_nav["reached"],
                "skip_frames": skip_nav["frames_used"] if skip_nav["reached"] else None,
                "skip_elapsed_sec": skip_nav["elapsed_sec"],
                "wr_oracle": wr,
            }
        )

    platform_rooms = []
    for lvl in (6, 10, 17):
        cs = mcp_server.open_celeste_session(level_index=lvl)
        cmap = mcp_server.inspect_celeste_map(cs["session_id"])
        p_res = mcp_server.reach_celeste_target(
            cs["session_id"],
            goal_kind="platform_wrap",
            max_frames=240,
            beam_width=48,
        )
        platform_rooms.append(
            {
                "level_index": lvl,
                "meters": (lvl + 1) * 100,
                "player_vs_platform_slots": [
                    (o["slot"], o["type"], o["x"], o["y"])
                    for o in cmap["objects"]
                    if o["type"] in ("PLAYER", "PLATFORM")
                ],
                "wrap_triggered": p_res["reached"],
                "best_distance": p_res["best_distance"],
            }
        )

    return {
        "source_flaws": src_flaws,
        "key_skip_rooms": key_skip_results,
        "key_skips_solved": sum(1 for r in key_skip_results if r["skip_reached"]),
        "platform_rooms_audit": platform_rooms,
    }


def run_synthetic_v2_audit() -> dict[str, Any]:
    stage = ROOT / ".build/bench-roms"
    stage.mkdir(parents=True, exist_ok=True)
    out: dict[str, Any] = {}

    # 1. Wrong-Warp ROM (signed SBC+BMI underflow -> WR Net Timesave + 10/10 cold)
    ww_rom = stage / "wrong-warp.nes"
    ww_mov = stage / "wrong-warp-normal.txt"
    ww_rom.write_bytes(build_wrong_warp_rom())
    ww_mov.write_text("\n".join(wrong_warp_normal_movie(70)) + "\n", encoding="ascii")

    # Find true baseline finish frame
    s_ww = mcp_server.open_nes_session(str(ww_rom), str(ww_mov), checkpoint_frame=0, horizon_frames=40)
    sid_ww = s_ww["session_id"]
    try:
        flaws_ww = mcp_server.scan_static_flaws(sid_ww, oracle_filter="WR", use_z3=True, max_findings=20)
        norm_rows = [l for l in wrong_warp_normal_movie(70) if l.startswith("|")]
        sess_obj = mcp_server._NES_SESSIONS[sid_ww]
        base_wr = evaluate_wr_nes(
            sess_obj.adapter,
            sess_obj.checkpoint,
            candidate_entries=norm_rows,
            goal_ram_addr=0x13,
            goal_ram_value=1,
            baseline_finish_frame=70,
            rta_radius=4,
            verify_runs=0,
        )
        base_finish = base_wr.candidate_finish_frame or 70
        nav_ww = mcp_server.reach_nes_target(
            sid_ww,
            goal_kind="ram_value",
            ram_x_addr=0x10,
            goal_ram_addr=0x13,
            goal_ram_val=1,
            target_val=0,
            tolerance=0,
            stage_frames=24,
            chunk_frames=4,
            max_stages=2,
            beam_width=6,
            allowed_buttons="LR",
        )
        wr_ww = (
            mcp_server.evaluate_wr_candidate(
                sid_ww,
                baseline_finish_frame=base_finish,
                candidate_nes_entries=nav_ww["inputs"],
                goal_ram_addr=0x13,
                goal_ram_value=1,
                rta_radius=8,
                verify_runs=10,
            )
            if nav_ww["reached"]
            else None
        )
        out["wrong_warp"] = {
            "static_flaws": flaws_ww["flaws"][:5],
            "baseline_finish_frame": base_finish,
            "navigator": {k: v for k, v in nav_ww.items() if k != "inputs"},
            "wr_oracle": wr_ww,
        }
    finally:
        mcp_server.close_nes_session(sid_ww)

    # 2. clip-bounds.nes (Code-first Z3 + Navigator + WR Oracle 10/10)
    cb_rom = stage / "clip-bounds.nes"
    cb_mov = stage / "clip-normal.txt"
    cb_rom.write_bytes(build_clip_bounds_rom())
    cb_mov.write_text("\n".join(clip_bounds_normal_movie(45)) + "\n", encoding="ascii")
    s_cb = mcp_server.open_nes_session(str(cb_rom), str(cb_mov), checkpoint_frame=0, horizon_frames=20)
    sid_cb = s_cb["session_id"]
    try:
        flaws_cb = mcp_server.scan_static_flaws(sid_cb, oracle_filter="WR", use_z3=True, max_findings=10)
        nav_cb = mcp_server.reach_nes_target(
            sid_cb,
            goal_kind="ram_value",
            ram_x_addr=0x10,
            goal_ram_addr=0x13,
            goal_ram_val=1,
            target_val=82,
            tolerance=2,
            stage_frames=32,
            chunk_frames=8,
            max_stages=2,
            beam_width=6,
            allowed_buttons="ABR",
        )
        wr_cb = (
            mcp_server.evaluate_wr_candidate(
                sid_cb,
                baseline_finish_frame=45,
                candidate_nes_entries=nav_cb["inputs"],
                goal_ram_addr=0x13,
                goal_ram_value=1,
                rta_radius=4,
                verify_runs=10,
            )
            if nav_cb["reached"]
            else None
        )
        out["clip_bounds"] = {
            "static_flaws": flaws_cb["flaws"][:5],
            "navigator": {k: v for k, v in nav_cb.items() if k != "inputs"},
            "wr_oracle": wr_cb,
        }
    finally:
        mcp_server.close_nes_session(sid_cb)

    # 3. slot-dispatch.nes (Static JMP(ind) + ACE Oracle 10/10)
    sd_rom = stage / "slot-dispatch.nes"
    sd_mov = stage / "slot-normal.txt"
    sd_rom.write_bytes(build_slot_dispatch_rom())
    sd_mov.write_text("\n".join(slot_dispatch_normal_movie(30)) + "\n", encoding="ascii")
    s_sd = mcp_server.open_nes_session(str(sd_rom), str(sd_mov), checkpoint_frame=0, horizon_frames=20)
    sid_sd = s_sd["session_id"]
    try:
        flaws_sd = mcp_server.scan_static_flaws(sid_sd, oracle_filter="ACE", use_z3=True, max_findings=10)
        ace_rows = [l for l in slot_dispatch_ace_movie() if l.startswith("|")]
        ace_rep = mcp_server.evaluate_ace_candidate(sid_sd, ace_rows, verify_runs=10)
        out["slot_dispatch"] = {
            "static_flaws": flaws_sd["flaws"][:5],
            "ace_oracle": ace_rep,
        }
    finally:
        mcp_server.close_nes_session(sid_sd)
    return out


def run_real_nes_v2_audit() -> dict[str, Any]:
    out: dict[str, Any] = {}

    # 1. Nova the Squirrel (256KB MMC1) + radare2 vs Native All-Bank vs Z3 comparison
    nova_rom = ROOT / ".build/roms/nova.nes"
    nova_mov = ROOT / ".build/roms/nova_stage1.txt"
    s_nova = mcp_server.open_nes_session(str(nova_rom), str(nova_mov), checkpoint_frame=400, horizon_frames=40)
    sid_n = s_nova["session_id"]
    try:
        t0 = time.perf_counter()
        flaws_n_fast = mcp_server.scan_static_flaws(sid_n, oracle_filter="all", use_z3=False, max_findings=80)
        dt_native = round(time.perf_counter() - t0, 3)

        t1 = time.perf_counter()
        flaws_n_z3 = mcp_server.scan_static_flaws(sid_n, oracle_filter="WR", use_z3=True, max_findings=12)
        dt_z3 = round(time.perf_counter() - t1, 3)

        prg_n = mcp_server._NES_SESSIONS[sid_n].checkpoint.prg_rom
        t2 = time.perf_counter()
        r2_b9 = analyze_with_radare2(prg_n, bank_index=9, cpu_base=0x8000)
        r2_b15 = analyze_with_radare2(prg_n, bank_index=15, cpu_base=0xC000)
        dt_r2 = round(time.perf_counter() - t2, 3)

        xref_25 = mcp_server.find_code_for_ram(sid_n, 0x0025, limit=12)
        xref_29 = mcp_server.find_code_for_ram(sid_n, 0x0029, limit=12)
        oam_n = mcp_server.inspect_nes_oam_and_ram(sid_n)

        # Navigate Nova right toward screen seam / target X ($0025 or OAM slot 6) & test target_pc in Bank 9 ($8BB1)
        nav_n = mcp_server.reach_nes_target(
            sid_n,
            goal_kind="ram_coord",
            ram_x_addr=0x0025,
            target_x=240,
            tolerance=8,
            stage_frames=32,
            chunk_frames=8,
            max_stages=2,
            beam_width=6,
            allowed_buttons="ABUDLR",
            advance_checkpoint=True,
            new_horizon=40,
        )
        sid_n2 = nav_n["new_session_id"] or sid_n
        fuzz_n = mcp_server.fuzz_from_checkpoint(sid_n2, trials=80, workers=4, seed=77, allowed_buttons="ABUDLR")
        top_n = fuzz_n["hits"][0] if fuzz_n["hits"] else None
        ace_n = (
            mcp_server.evaluate_ace_candidate(sid_n2, top_n["entries"], verify_runs=10)
            if top_n
            else None
        )
        if sid_n2 != sid_n:
            mcp_server.close_nes_session(sid_n2)

        out["nova"] = {
            "all_bank_summary": {
                "num_banks": flaws_n_fast["num_banks"],
                "total_decoded_instructions": flaws_n_fast["total_decoded_instructions"],
                "total_cfg_instructions": flaws_n_fast["total_cfg_instructions"],
                "counts_by_kind": flaws_n_fast["counts_by_kind"],
                "native_scan_sec": dt_native,
                "wr_z3_scan_sec": dt_z3,
                "z3_witnesses": [f["z3_witness"] for f in flaws_n_z3["flaws"] if f["z3_witness"]],
            },
            "radare2_benchmark": {
                "elapsed_sec_2_banks": dt_r2,
                "bank9_funcs": r2_b9.get("functions_found"),
                "bank15_funcs": r2_b15.get("functions_found"),
            },
            "xrefs_ram_0025_px": [(m["bank"], m["pc"], m["access"], m["insn"]) for m in xref_25["matches"][:6]],
            "xrefs_ram_0029_vx": [(m["bank"], m["pc"], m["access"], m["insn"]) for m in xref_29["matches"][:6]],
            "oam_visible": oam_n["oam_visible_count"],
            "navigator": {k: v for k, v in nav_n.items() if k != "inputs"},
            "ace_oracle_top_hit": ace_n,
        }
    finally:
        mcp_server.close_nes_session(sid_n)

    # 2. Super Bat Puncher Demo (128KB MMC1)
    sbp_rom = ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"
    sbp_mov = ROOT / ".build/roms/sbp/sbp_play.txt"
    s_sbp = mcp_server.open_nes_session(str(sbp_rom), str(sbp_mov), checkpoint_frame=1280, horizon_frames=40)
    sid_s = s_sbp["session_id"]
    try:
        flaws_s = mcp_server.scan_static_flaws(sid_s, oracle_filter="all", max_findings=80)
        xref_2b = mcp_server.find_code_for_ram(sid_s, 0x002B, limit=12)
        xref_a3 = mcp_server.find_code_for_ram(sid_s, 0x00A3, limit=12)
        oam_s = mcp_server.inspect_nes_oam_and_ram(sid_s)

        # SBP cycles OAM slots per frame, so steer using continuous RAM position ($004B / $002B) discovered in find_ram_variables
        nav_s = mcp_server.reach_nes_target(
            sid_s,
            goal_kind="ram_coord",
            ram_x_addr=0x004B,
            target_x=220,
            tolerance=8,
            stage_frames=32,
            chunk_frames=8,
            max_stages=2,
            beam_width=6,
            allowed_buttons="ABUDLR",
            advance_checkpoint=True,
            new_horizon=40,
        )
        sid_s2 = nav_s["new_session_id"] or sid_s
        fuzz_s = mcp_server.fuzz_from_checkpoint(sid_s2, trials=80, workers=4, seed=55, allowed_buttons="ABUDLR")
        top_s = fuzz_s["hits"][0] if fuzz_s["hits"] else None
        ace_s = (
            mcp_server.evaluate_ace_candidate(sid_s2, top_s["entries"], verify_runs=10)
            if top_s
            else None
        )
        if sid_s2 != sid_s:
            mcp_server.close_nes_session(sid_s2)

        out["super_bat_puncher"] = {
            "all_bank_summary": {
                "num_banks": flaws_s["num_banks"],
                "total_decoded_instructions": flaws_s["total_decoded_instructions"],
                "total_cfg_instructions": flaws_s["total_cfg_instructions"],
                "counts_by_kind": flaws_s["counts_by_kind"],
            },
            "xrefs_ram_002b": [(m["bank"], m["pc"], m["access"], m["insn"]) for m in xref_2b["matches"][:6]],
            "xrefs_ram_00a3": [(m["bank"], m["pc"], m["access"], m["insn"]) for m in xref_a3["matches"][:6]],
            "oam_visible": oam_s["oam_visible_count"],
            "navigator": {k: v for k, v in nav_s.items() if k != "inputs"},
            "ace_oracle_top_hit": ace_s,
        }
    finally:
        mcp_server.close_nes_session(sid_s)

    # 3. Böbl 1.1 (64KB UxROM)
    bobl_rom = Path.home() / "Downloads/böbl-1.1.nes"
    bobl_mov = ROOT / "results/bobl-waterfall/offset-+0.txt"
    if bobl_rom.exists() and bobl_mov.exists():
        s_b = mcp_server.open_nes_session(str(bobl_rom), str(bobl_mov), checkpoint_frame=385, horizon_frames=40)
        sid_b = s_b["session_id"]
        try:
            flaws_b = mcp_server.scan_static_flaws(sid_b, oracle_filter="all", max_findings=80)
            xref_53 = mcp_server.find_code_for_ram(sid_b, 0x0053, limit=10)
            oam_b = mcp_server.inspect_nes_oam_and_ram(sid_b)
            fuzz_b = mcp_server.fuzz_from_checkpoint(sid_b, trials=60, workers=4, seed=99, allowed_buttons="ABUDLR")
            top_b = fuzz_b["hits"][0] if fuzz_b["hits"] else None
            ace_b = (
                mcp_server.evaluate_ace_candidate(sid_b, top_b["entries"], verify_runs=10)
                if top_b
                else None
            )
            out["bobl"] = {
                "all_bank_summary": {
                    "num_banks": flaws_b["num_banks"],
                    "total_decoded_instructions": flaws_b["total_decoded_instructions"],
                    "counts_by_kind": flaws_b["counts_by_kind"],
                },
                "xrefs_ram_0053": [(m["bank"], m["pc"], m["access"], m["insn"]) for m in xref_53["matches"][:6]],
                "oam_visible": oam_b["oam_visible_count"],
                "ace_oracle_top_hit": ace_b,
            }
        finally:
            mcp_server.close_nes_session(sid_b)

    return out


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report = {
        "celeste": run_celeste_v2_audit(),
        "synthetic_benchmarks": run_synthetic_v2_audit(),
        "real_nes_games": run_real_nes_v2_audit(),
    }
    out_file = OUT_DIR / "v2_audit_report.json"
    out_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Saved v2 audit report to", out_file)
    print("Celeste key_skips_solved:", report["celeste"]["key_skips_solved"], "/", len(report["celeste"]["key_skip_rooms"]))
    print("Synthetic wrong_warp:", report["synthetic_benchmarks"]["wrong_warp"]["wr_oracle"])
    print("Synthetic clip_bounds:", report["synthetic_benchmarks"]["clip_bounds"]["wr_oracle"])
    print("Synthetic slot_dispatch:", report["synthetic_benchmarks"]["slot_dispatch"]["ace_oracle"]["ace_tier"], report["synthetic_benchmarks"]["slot_dispatch"]["ace_oracle"]["cold_verified"])
    print("Nova all-bank:", report["real_nes_games"]["nova"]["all_bank_summary"], "r2:", report["real_nes_games"]["nova"]["radare2_benchmark"])
    print("SBP all-bank:", report["real_nes_games"]["super_bat_puncher"]["all_bank_summary"])


if __name__ == "__main__":
    main()
