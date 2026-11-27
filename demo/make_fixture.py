#!/usr/bin/env python3
"""Generate original NROM-128 homebrew and a 90-frame Chimera movie."""

import argparse
import struct
from pathlib import Path

BASE = 0xC000
PRG_SIZE = 16 * 1024
HEADER = b"NES\x1a\x01\x00" + bytes(10)  # Mapper 0, 16 KiB PRG, 8 KiB CHR RAM.

# Zero-page game state. FINISH is sticky and appears only when the race ends.
TICK, FINISH, FINISH_AT = 0x00, 0x10, 0x11
HOLD_START, HOLD_LENGTH = 32, 2  # Movie indices, zero-based.
MOVIE_FRAMES = 90
LOG_KEY = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"


def build_rom() -> bytes:
    code = bytearray()
    labels: dict[str, int] = {}
    relative_fixups: list[tuple[int, str]] = []
    absolute_fixups: list[tuple[int, str]] = []

    def emit(*values: int) -> None:
        code.extend(values)

    def label(name: str) -> None:
        labels[name] = len(code)

    def branch(opcode: int, target: str) -> None:
        relative_fixups.append((len(code) + 1, target))
        emit(opcode, 0)

    def jump(target: str) -> None:
        absolute_fixups.append((len(code) + 1, target))
        emit(0x4C, 0, 0)

    label("reset")
    emit(0x78, 0xD8)                        # sei; cld
    emit(0xA2, 0xFF, 0x9A, 0xE8)           # ldx #$ff; txs; inx (X=0)
    emit(0x8E, 0x00, 0x20)                 # stx $2000 (no NMI)
    emit(0x8E, 0x01, 0x20)                 # stx $2001 (no rendering)
    emit(0x8E, 0x10, 0x40)                 # stx $4010 (no DMC IRQ)
    emit(0x86, TICK, 0x86, FINISH, 0x86, FINISH_AT)
    emit(0x2C, 0x02, 0x20)                 # bit $2002 (clear pending vblank)

    for wait in ("warmup_first", "warmup_second"):
        label(wait)
        emit(0x2C, 0x02, 0x20)             # bit $2002 (acknowledge vblank)
        branch(0x10, wait)
    emit(0xA9, 0x80, 0x8D, 0x00, 0x20)    # enable vblank NMI after PPU warmup
    label("idle")
    jump("idle")

    label("nmi")
    emit(0xA5, FINISH)
    branch(0xD0, "irq")                    # leave sticky output untouched
    emit(0xE6, TICK)                        # inc TICK
    emit(0xA9, 1, 0x8D, 0x16, 0x40)         # latch port 1
    emit(0x8E, 0x16, 0x40)                 # unlatch (X=0)
    emit(0xAD, 0x16, 0x40, 0x29, 1)        # lda $4016; and #1 (A)
    branch(0xF0, "check_finish")             # beq (not pressed)
    emit(0xA5, FINISH_AT)
    branch(0xD0, "check_finish")             # bne (first A already latched)
    emit(0xA5, TICK, 0xC9, 0x1C)            # first A at tick 28?
    branch(0xF0, "fast")
    emit(0xC9, 0x1F)                        # first A at ticks 31, 32 or 33?
    branch(0x90, "slow")
    emit(0xC9, 0x22)
    branch(0x90, "wide")

    label("slow")
    emit(0xA9, 62)                         # fallback: race finishes at tick 62
    branch(0xD0, "schedule")
    label("wide")
    emit(0xA9, 54)                         # wide route: finishes at tick 54
    branch(0xD0, "schedule")
    label("fast")
    emit(0xA9, 45)                         # narrow route: finishes at tick 45
    label("schedule")
    emit(0x85, FINISH_AT)

    label("check_finish")
    emit(0xA5, FINISH_AT)
    branch(0xF0, "irq")                      # no press yet
    emit(0xC5, TICK)
    branch(0xD0, "irq")
    emit(0xA9, 1, 0x85, FINISH)              # lda #1; sta FINISH
    label("irq")
    emit(0x40)                             # rti

    for operand, target in relative_fixups:
        distance = labels[target] - (operand + 1)
        if not -128 <= distance <= 127:
            raise ValueError(f"branch to {target} exceeds 6502 relative range")
        code[operand] = distance & 0xFF
    for operand, target in absolute_fixups:
        struct.pack_into("<H", code, operand, BASE + labels[target])

    prg = bytearray(PRG_SIZE)
    prg[:len(code)] = code
    struct.pack_into("<HHH", prg, PRG_SIZE - 6, *(BASE + labels[name] for name in ("nmi", "reset", "irq")))
    return HEADER + prg


def build_movie() -> str:
    rows = [
        "|A.......|" if HOLD_START <= i < HOLD_START + HOLD_LENGTH else "|........|"
        for i in range(MOVIE_FRAMES)
    ]
    return "\n".join([LOG_KEY, *rows, ""])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="directory to write timing-race.nes and baseline.txt")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "timing-race.nes").write_bytes(build_rom())
    (args.out / "baseline.txt").write_text(build_movie(), encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
