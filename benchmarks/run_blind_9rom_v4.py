"""Re-run the 9-ROM blind autonomous benchmark suite in Stage 2 and compare against v3.3 baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any

from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.fuzz.hunter import AutonomousHuntConfig, hunt_autonomous_nes

ROOT = Path(__file__).resolve().parents[1]

def _find_bobl_rom() -> Path:
    for candidate in (
        ROOT / ".build/roms/böbl-1.1.nes",
        ROOT / ".build/roms/bobl/böbl-1.1.nes",
        ROOT / ".build/roms/blind/böbl-1.1.nes",
        Path.home() / "Downloads/böbl-1.1.nes",
    ):
        if candidate.exists():
            return candidate
    return ROOT / ".build/roms/böbl-1.1.nes"


BLIND_ROMS: list[tuple[str, str, str, Path]] = [
    ("Böbl 1.1", "bobl", "Action-Platformer (Metroidvania)", _find_bobl_rom()),
    ("Nova the Squirrel v1.0.6a", "nova", "Platformer (Overworld + Levels)", ROOT / ".build/roms/nova.nes"),
    ("Super Bat Puncher Demo", "sbp", "Action-Platformer", ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"),
    ("GunTneR v1.3", "guntner", "Vertical Shoot 'Em Up (Shmup)", ROOT / ".build/roms/blind/guntner.nes"),
    ("Alter Ego", "Alter_Ego", "Puzzle-Platformer", ROOT / ".build/roms/blind/Alter_Ego.nes"),
    ("The Legends of Owlia", "owlia", "Top-Down Action-Adventure (Zelda-like)", ROOT / ".build/roms/blind/owlia.nes"),
    ("Miedow", "miedow", "Top-Down Action-Adventure", ROOT / ".build/roms/blind/miedow.nes"),
    ("Indivisible NES", "indivisible", "Action-RPG Platformer", ROOT / ".build/roms/blind/indivisible.nes"),
    ("Sgt. Helmet - Training Day", "sgthelmet", "Top-Down Shooter", ROOT / ".build/roms/blind/sgthelmet.nes"),
]


def _ines_meta(rom: Path) -> tuple[int, int, int]:
    hdr = rom.read_bytes()[:16]
    if len(hdr) < 16 or hdr[:4] != b"NES\x1a":
        return 0, 0, 0
    mapper = (hdr[6] >> 4) | (hdr[7] & 0xF0)
    prg_kb = hdr[4] * 16
    chr_kb = hdr[5] * 8
    return mapper, prg_kb, chr_kb


def run_blind_suite(
    *,
    out_dir: Path,
    v3_summary_path: Path,
    waves: int = 3,
    verify_runs: int = 10,
) -> list[dict[str, Any]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    v3_by_key: dict[str, dict[str, Any]] = {}
    if v3_summary_path.exists():
        raw_v3 = json.loads(v3_summary_path.read_text(encoding="utf-8"))
        if isinstance(raw_v3, list):
            for item in raw_v3:
                if isinstance(item, dict) and "key" in item:
                    v3_by_key[str(item["key"])] = item

    summary: list[dict[str, Any]] = []
    cfg = AutonomousHuntConfig(
        max_intro_frames=1500,
        frontier_waves=waves,
        wall_clip_trials=40,
        seam_clip_trials=32,
        flaw_trials=24,
        top_flaws_per_wave=1,
        workers=4,
        verify_runs=verify_runs,
    )

    for title, key, genre, rom in BLIND_ROMS:
        if not rom.exists():
            summary.append({"title": title, "key": key, "genre": genre, "status": "missing_rom", "rom": str(rom)})
            continue
        mapper, prg_kb, chr_kb = _ines_meta(rom)
        ad = ChimeraAdapter(rom)
        t0 = time.perf_counter()
        try:
            res = hunt_autonomous_nes(ad, cfg=cfg)
            (out_dir / f"{key}_auto.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
            tiers: dict[str, int] = {}
            for d in res.get("discoveries", []):
                t = str(d.get("tier", "UNKNOWN"))
                tiers[t] = tiers.get(t, 0) + 1
            rmap = res.get("ram_map", {})
            prev = v3_by_key.get(key, {})
            entry: dict[str, Any] = {
                "title": title,
                "key": key,
                "genre": genre,
                "mapper": mapper,
                "prg_kb": prg_kb,
                "chr_kb": chr_kb,
                "status": "completed",
                "elapsed_sec": round(res.get("elapsed_sec", time.perf_counter() - t0), 3),
                "v3_elapsed_sec": prev.get("elapsed_sec"),
                "intro_frames_skipped": res.get("intro_frames_skipped"),
                "intro_fallback": res.get("intro_fallback"),
                "intro_pattern": res.get("intro_pattern"),
                "waves_completed": res.get("waves_completed"),
                "controller_hex": rmap.get("controller_hex"),
                "player_oam_slot": rmap.get("player_oam_slot"),
                "player_x_hex": rmap.get("player_x_hex"),
                "player_y_hex": rmap.get("player_y_hex"),
                "room_addrs_hex": rmap.get("room_addrs_hex", []),
                "discoveries_count": res.get("confirmed_discoveries_count", 0),
                "discovery_tiers": tiers,
                "v3_discoveries_count": prev.get("discoveries_count"),
                "v3_discovery_tiers": prev.get("discovery_tiers", {}),
                "v3_status": prev.get("status"),
            }
            summary.append(entry)
            print(
                f"[{key}] status=completed elapsed={entry['elapsed_sec']}s (v3={entry['v3_elapsed_sec']}) "
                f"intro={entry['intro_frames_skipped']}f (fallback={entry['intro_fallback']}) "
                f"disc={entry['discoveries_count']} {tiers} (v3={entry['v3_discoveries_count']})",
                flush=True,
            )
        except Exception as exc:
            entry = {
                "title": title,
                "key": key,
                "genre": genre,
                "mapper": mapper,
                "prg_kb": prg_kb,
                "chr_kb": chr_kb,
                "status": "crashed",
                "elapsed_sec": round(time.perf_counter() - t0, 3),
                "error_tail": f"{type(exc).__name__}: {exc}",
            }
            summary.append(entry)
            print(f"[{key}] CRASHED: {type(exc).__name__}: {exc}", flush=True)
        finally:
            ad.close()

    (out_dir / "cross_game_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 9-ROM blind cross-test for v4 Stage 1+2")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results/v4-blind-cross-test")
    parser.add_argument("--v3-summary", type=Path, default=ROOT / "results/v3-blind-cross-test/cross_game_summary.json")
    parser.add_argument("--waves", type=int, default=3)
    parser.add_argument("--verify", type=int, default=10)
    args = parser.parse_args()
    run_blind_suite(out_dir=args.out_dir, v3_summary_path=args.v3_summary, waves=args.waves, verify_runs=args.verify)


if __name__ == "__main__":
    main()
