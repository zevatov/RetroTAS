"""Shared data structures and interfaces for RetroTAS emulator adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class MemoryDomain:
    name: str
    size: int
    writable: bool


@dataclass(frozen=True)
class ProbeWatch:
    name: str
    domain: str
    address: int
    width: int = 1
    signed: bool = False
    big_endian: bool = False

    def to_chimera(self) -> dict[str, Any]:
        type_map = {
            (1, False): "u8",
            (1, True): "s8",
            (2, False): "u16",
            (2, True): "s16",
            (4, False): "u32",
            (4, True): "s32",
        }
        return {
            "name": self.name,
            "domain": self.domain,
            "address": self.address,
            "type": type_map[(self.width, self.signed)],
            "big_endian": self.big_endian,
        }


@dataclass(frozen=True)
class ByteDiff:
    address: int
    before: int
    after: int

    @property
    def delta(self) -> int:
        return self.after - self.before


@dataclass(frozen=True)
class CpuStep:
    frame: int
    pc: int
    opcode: int
    a: int
    x: int
    y: int
    sp: int
    p: int


@dataclass
class TrialOutcome:
    trial_id: int
    inputs: list[str]
    frames_played: int
    watches_final: dict[str, int]
    watches_per_frame: list[dict[str, int]] = field(default_factory=list)
    final_ram: bytes | None = None
    cpu_trace: list[CpuStep] = field(default_factory=list)
    core_stopped: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ReplayVerification:
    passed: bool
    runs: int
    unique_ram_hashes: list[str]
    matched_expected: bool
    detail: str
    final_ram: bytes | None = None
    cpu_pcs: list[int] = field(default_factory=list)
