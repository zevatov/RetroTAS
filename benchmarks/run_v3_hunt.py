"""End-to-end RetroTAS v3 live discovery hunt across Celeste Classic (8/8) and real NES ROMs (10/10 cold verified)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.analysis.disasm6502 import disassemble_all_banks
from retrotas.analysis.seam_frontier import find_celeste_seam_targets
from retrotas.analysis.static_flaws import analyze_taint_flows, scan_static_flaws
from retrotas.fuzz.hunter import HuntConfig, hunt_nes_flaws
from retrotas.fuzz.navigator import (
    CelesteNavConfig,
    reach_celeste_target,
    solve_celeste_key_chest_baseline,
)
from retrotas.probes.oracles import evaluate_wr_celeste

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "results/v3-discovery-hunt"


def run_celeste_v3_hunt() -> dict[str, Any]:
    ad = CelesteAdapter()
    key_rooms = [4, 12, 14, 18, 24, 25, 27, 29]
    rooms_out: list[dict[str, Any]] = []
    solved = 0

    for lvl in key_rooms:
        ad.reset_with_room(lvl)
        st = ad.save_state()
        seams = find_celeste_seam_targets(ad, max_targets=6)
        base = solve_celeste_key_chest_baseline(ad, st, max_frames=360, beam_width=48, chunk_frames=5)
        skip = reach_celeste_target(
            ad,
            st,
            CelesteNavConfig(
                goal_kind="next_room",
                forbid_key=True,
                beam_width=64,
                max_frames=360,
                chunk_frames=5,
                fallback_chunk_frames=4,
            ),
        )
        wr_rep: dict[str, Any] | None = None
        if skip.reached:
            solved += 1
            base_f = base.frames_used if base.reached else 360
            wr = evaluate_wr_celeste(
                ad,
                st,
                prefix_inputs=[],
                candidate_inputs=skip.inputs,
                baseline_finish_frame=base_f,
                start_level=lvl,
                rta_radius=8,
                verify_runs=10,
            )
            wr_rep = wr.to_dict()
        rooms_out.append(
            {
                "level_index": lvl,
                "meters": (lvl + 1) * 100,
                "seam_targets": [s.to_dict() for s in seams[:3]],
                "honest_baseline_reached": base.reached,
                "honest_baseline_frames": base.frames_used if base.reached else None,
                "skip_reached": skip.reached,
                "skip_frames": skip.frames_used if skip.reached else None,
                "skip_elapsed_sec": skip.elapsed_sec,
                "wr_oracle": wr_rep,
            }
        )
    return {
        "key_skips_solved": solved,
        "total_key_rooms": len(key_rooms),
        "rooms": rooms_out,
    }


def _hunt_game(
    name: str,
    rom_path: Path,
    movie_path: Path,
    frame: int,
    cfg: HuntConfig,
) -> dict[str, Any]:
    lines = movie_path.read_text(encoding="utf-8").splitlines()
    rows = [l for l in lines if l.startswith("|")]
    base_seq = rows[frame : frame + 32]
    if len(base_seq) < 32:
        width = len(rows[0]) if rows else 10
        base_seq.extend(["|" + "." * (width - 2) + "|"] * (32 - len(base_seq)))
    ad = ChimeraAdapter(rom_path)
    ckpt = ad.create_checkpoint(lines, frame)
    try:
        _, tr, _ = ad.inspect_sequence(ckpt, base_seq, trace_frames=min(len(base_seq), 40))
        ab = disassemble_all_banks(
            ckpt.prg_rom,
            visited_steps=tr,
            mapper_id=ckpt.mapper_id,
            ines_header=ckpt.ines_header or None,
        )
        taint = analyze_taint_flows(ab, max_flows=30)
        flaws = scan_static_flaws(ab, filter_noise=True, use_z3=True, max_findings=60)
        hunt_res = hunt_nes_flaws(
            ad,
            ckpt,
            all_banks=ab,
            baseline_entries=base_seq,
            cfg=cfg,
        )
        return {
            "game": name,
            "checkpoint_frame": frame,
            "mapper_id": ab.mapper_id,
            "bank_size": ab.bank_size,
            "num_banks": ab.num_banks,
            "pointer_tables_found": len(ab.pointer_tables),
            "taint_flows_found": len(taint),
            "static_flaws_found": len(flaws),
            "hunt_summary": hunt_res,
        }
    finally:
        ckpt.close()


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "celeste_v3": run_celeste_v3_hunt(),
        "real_nes_hunts": {},
    }

    nova_rom = ROOT / ".build/roms/nova.nes"
    nova_mov = ROOT / ".build/roms/nova_stage1.txt"
    if nova_rom.exists() and nova_mov.exists():
        report["real_nes_hunts"]["nova"] = _hunt_game(
            "Nova the Squirrel v1.0.6a",
            nova_rom,
            nova_mov,
            300,
            HuntConfig(
                auto_top_k=2,
                ram_x_addr=0x25,
                ram_x_hi_addr=0x26,
                ram_y_addr=0x28,
                fuzz_trials=48,
                amplify_gens=2,
                amplify_trials=24,
                allowed_buttons=0xF3,
                verify_runs=10,
            ),
        )

    sbp_rom = ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"
    sbp_mov = ROOT / ".build/roms/sbp/sbp_play.txt"
    if sbp_rom.exists() and sbp_mov.exists():
        report["real_nes_hunts"]["super_bat_puncher"] = _hunt_game(
            "Super Bat Puncher Demo",
            sbp_rom,
            sbp_mov,
            1340,
            HuntConfig(
                auto_top_k=3,
                ram_x_addr=0x4B,
                ram_y_addr=0x2B,
                fuzz_trials=48,
                amplify_gens=2,
                amplify_trials=24,
                allowed_buttons=0xF3,
                verify_runs=10,
            ),
        )

    bobl_rom = Path.home() / "Downloads/böbl-1.1.nes"
    bobl_mov = ROOT / "results/bobl-waterfall/offset-+0.txt"
    if bobl_rom.exists() and bobl_mov.exists():
        report["real_nes_hunts"]["bobl"] = _hunt_game(
            "Böbl 1.1",
            bobl_rom,
            bobl_mov,
            385,
            HuntConfig(
                auto_top_k=2,
                ram_x_addr=0x53,
                fuzz_trials=48,
                amplify_gens=2,
                amplify_trials=24,
                allowed_buttons=0xF3,
                verify_runs=10,
            ),
        )

    out_path = OUT_DIR / "v3_hunt_report.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Saved v3 hunt report to", out_path)
    print("Celeste key_skips_solved:", report["celeste_v3"]["key_skips_solved"], "/", report["celeste_v3"]["total_key_rooms"])
    for gname, gres in report["real_nes_hunts"].items():
        hs = gres["hunt_summary"]
        print(
            gname,
            "ptr_tables=", gres["pointer_tables_found"],
            "taint=", gres["taint_flows_found"],
            "confirmed=", hs["confirmed_discoveries_count"],
            "runs=", hs["flaw_runs"],
        )


if __name__ == "__main__":
    main()
