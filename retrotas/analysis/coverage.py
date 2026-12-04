"""6502 CPU execution coverage tracking and anomalous PC detection."""

from __future__ import annotations

from dataclasses import dataclass, field

from retrotas.adapters.base import CpuStep


@dataclass(frozen=True)
class CoverageReport:
    baseline_pcs: int
    candidate_pcs: int
    new_prg_pcs: list[int]
    non_rom_pcs: list[int]  # Execution outside 0x8000..0xFFFF (e.g. RAM/ZP/Stack/WRAM -> ACE!)
    stack_pointer_anomalies: list[tuple[int, int]]  # (frame, sp)
    max_frame_instructions: int


@dataclass
class CoverageTracker:
    """Tracks visited 6502 PCs across baseline runs and detects new/anomalous execution."""

    prg_base: int = 0x8000
    visited_pcs: set[int] = field(default_factory=set)
    visited_edges: set[tuple[int, int]] = field(default_factory=set)
    min_baseline_sp: int = 0xFF
    known_ppu_stack_pcs: set[int] = field(default_factory=set)

    def ingest_baseline(self, steps: list[CpuStep]) -> int:
        prev_pc: int | None = None
        before = len(self.visited_pcs)
        for s in steps:
            self.visited_pcs.add(s.pc)
            if 0 < s.sp < 0x40 and s.pc >= self.prg_base:
                self.known_ppu_stack_pcs.add(s.pc)
            if s.sp > 0 and s.sp < self.min_baseline_sp:
                self.min_baseline_sp = s.sp
            if prev_pc is not None:
                self.visited_edges.add((prev_pc, s.pc))
            prev_pc = s.pc
        return len(self.visited_pcs) - before

    def evaluate_candidate(self, steps: list[CpuStep]) -> CoverageReport:
        cand_pcs: set[int] = set()
        new_prg: set[int] = set()
        non_rom: set[int] = set()
        sp_anomalies: list[tuple[int, int]] = []
        per_frame: dict[int, int] = {}

        sp_floor = min(0x40, self.min_baseline_sp)
        ppu_ok_cache: dict[int, bool] = {}
        for s in steps:
            cand_pcs.add(s.pc)
            per_frame[s.frame] = per_frame.get(s.frame, 0) + 1
            if s.pc < self.prg_base:
                non_rom.add(s.pc)
            elif s.pc not in self.visited_pcs:
                new_prg.add(s.pc)
            # Flag suspicious stack pointer drops OUTSIDE known baseline NMI/PPU stack-copy PCs.
            if s.sp < sp_floor and s.sp != 0x00 and len(sp_anomalies) < 32:
                in_known_ppu = ppu_ok_cache.get(s.pc)
                if in_known_ppu is None:
                    in_known_ppu = s.pc in self.known_ppu_stack_pcs or (
                        bool(self.known_ppu_stack_pcs)
                        and any(abs(s.pc - kpc) <= 0x40 for kpc in self.known_ppu_stack_pcs)
                    )
                    ppu_ok_cache[s.pc] = in_known_ppu
                if not in_known_ppu:
                    sp_anomalies.append((s.frame, s.sp))

        return CoverageReport(
            baseline_pcs=len(self.visited_pcs),
            candidate_pcs=len(cand_pcs),
            new_prg_pcs=sorted(new_prg),
            non_rom_pcs=sorted(non_rom),
            stack_pointer_anomalies=sp_anomalies[:32],
            max_frame_instructions=max(per_frame.values(), default=0),
        )
