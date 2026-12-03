"""Static and dynamic analysis modules: 6502 disassembler, RAM tracker, CPU coverage."""

from .concolic_z3 import ConcolicSolveResult, solve_concolic_inputs
from .coverage import CoverageReport, CoverageTracker
from .disasm6502 import DisassembledInsn, DisassemblyReport, disassemble_nes_bus, disassemble_prg
from .ram_tracker import (
    NesRamMap,
    RamAddressStats,
    RamProfile,
    RoomSegment,
    auto_discover_nes_ram,
    auto_reach_gameplay,
    diff_bytes,
    profile_ram_timeline,
    segment_nes_movie_rooms,
)

__all__ = [
    "ConcolicSolveResult",
    "CoverageReport",
    "CoverageTracker",
    "DisassembledInsn",
    "DisassemblyReport",
    "NesRamMap",
    "RamAddressStats",
    "RamProfile",
    "RoomSegment",
    "auto_discover_nes_ram",
    "auto_reach_gameplay",
    "diff_bytes",
    "disassemble_nes_bus",
    "disassemble_prg",
    "profile_ram_timeline",
    "segment_nes_movie_rooms",
    "solve_concolic_inputs",
]
