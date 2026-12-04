"""Original synthetic NROM-128 NES ROMs for deterministic glitch & invariant testing."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct

BASE = 0xC000
PRG_SIZE = 16 * 1024
HEADER = b"NES\x1a\x01\x00" + bytes(10)
LOG_KEY = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"


class NesAsm:
    """Minimal deterministic 6502 assembler for 16 KiB NROM-128 test ROMs."""

    def __init__(self) -> None:
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.rel_fixups: list[tuple[int, str]] = []
        self.abs_fixups: list[tuple[int, str]] = []

    def emit(self, *values: int) -> None:
        self.code.extend(v & 0xFF for v in values)

    def label(self, name: str) -> int:
        self.labels[name] = len(self.code)
        return BASE + len(self.code)

    def addr_of(self, name: str) -> int:
        return BASE + self.labels[name]

    def branch(self, opcode: int, target: str) -> None:
        self.rel_fixups.append((len(self.code) + 1, target))
        self.emit(opcode, 0)

    def jump(self, target: str) -> None:
        self.abs_fixups.append((len(self.code) + 1, target))
        self.emit(0x4C, 0, 0)

    def jsr(self, target: str) -> None:
        self.abs_fixups.append((len(self.code) + 1, target))
        self.emit(0x20, 0, 0)

    def emit_read_pad1(self, dest_zp: int) -> None:
        """Read 8 buttons from $4016 into zero-page byte: bit7=A, 6=B, 5=Sel, 4=St, 3=Up, 2=Dn, 1=L, 0=R."""
        self.emit(0xA9, 0x01, 0x8D, 0x16, 0x40)  # lda #1; sta $4016
        self.emit(0x4A, 0x8D, 0x16, 0x40)        # lsr a; sta $4016
        self.emit(0xA2, 0x08)                    # ldx #8
        loop = f"pad_loop_{len(self.code)}"
        self.label(loop)
        self.emit(0xAD, 0x16, 0x40)              # lda $4016
        self.emit(0x4A)                          # lsr a
        self.emit(0x26, dest_zp)                 # rol dest_zp
        self.emit(0xCA)                          # dex
        self.branch(0xD0, loop)                  # bne loop

    def build_rom(self) -> bytes:
        for operand, target in self.rel_fixups:
            dist = self.labels[target] - (operand + 1)
            if not -128 <= dist <= 127:
                raise ValueError(f"branch to {target} out of range: {dist}")
            self.code[operand] = dist & 0xFF
        for operand, target in self.abs_fixups:
            struct.pack_into("<H", self.code, operand, BASE + self.labels[target])
        prg = bytearray(PRG_SIZE)
        prg[: len(self.code)] = self.code
        struct.pack_into(
            "<HHH",
            prg,
            PRG_SIZE - 6,
            self.addr_of("nmi"),
            self.addr_of("reset"),
            self.addr_of("irq"),
        )
        return HEADER + bytes(prg)


def _emit_nes_warmup(asm: NesAsm, zero_addrs: list[int]) -> None:
    asm.label("reset")
    asm.emit(0x78, 0xD8)              # sei; cld
    asm.emit(0xA2, 0xFF, 0x9A, 0xE8)  # ldx #$ff; txs; inx (X=0)
    asm.emit(0x8E, 0x00, 0x20)        # stx $2000
    asm.emit(0x8E, 0x01, 0x20)        # stx $2001
    asm.emit(0x8E, 0x10, 0x40)        # stx $4010
    for zp in zero_addrs:
        asm.emit(0x86, zp)
    asm.emit(0x2C, 0x02, 0x20)
    for wait in ("warmup_1", "warmup_2"):
        asm.label(wait)
        asm.emit(0x2C, 0x02, 0x20)
        asm.branch(0x10, wait)


def build_clip_bounds_rom() -> bytes:
    """NROM-128 ROM with a 6px solid wall [64..69] bypassed by uncapped dash-charge speed."""
    tick, pad1, px, vx, charge, goal_flag, clip_flag, wall_hits = (
        0x00, 0x02, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
    )
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, vx, charge, goal_flag, clip_flag, wall_hits])
    asm.emit(0xA9, 20, 0x85, px)      # initial X = 20
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)  # enable NMI
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xA5, goal_flag)
    asm.branch(0xD0, "nmi_end")       # sticky once GOAL_REACHED != 0
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)

    # Normal walk speed: Right ($01) -> VX = 3, else 0
    asm.emit(0xA9, 0x00, 0x85, vx)
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "check_b")
    asm.emit(0xA9, 0x03, 0x85, vx)

    # Hold B ($40) without Down ($04) to build DASH_CHARGE up to 4
    asm.label("check_b")
    asm.emit(0xA5, pad1, 0x29, 0x40)
    asm.branch(0xF0, "check_dash_release")
    asm.emit(0xA5, pad1, 0x29, 0x04)
    asm.branch(0xD0, "apply_move")
    asm.emit(0xA5, charge, 0xC9, 0x04)
    asm.branch(0xB0, "apply_move")
    asm.emit(0xE6, charge)
    asm.jump("apply_move")

    # Release B + press A ($80) + Right ($01) when charge >= 3: adds +5 uncapped velocity!
    asm.label("check_dash_release")
    asm.emit(0xA5, charge, 0xC9, 0x03)
    asm.branch(0x90, "reset_charge")
    asm.emit(0xA5, pad1, 0x29, 0x81)
    asm.emit(0xC9, 0x81)
    asm.branch(0xD0, "reset_charge")
    asm.emit(0xA5, vx, 0x18, 0x69, 0x05, 0x85, vx)  # VX += 5 (8 px/frame!)
    asm.label("reset_charge")
    asm.emit(0xA9, 0x00, 0x85, charge)

    asm.label("apply_move")
    asm.emit(0xA5, px, 0x18, 0x65, vx, 0x85, px)
    # Narrow hitbox check [64..69]: fast speed (VX=8 from X=63 -> 71) skips the wall!
    asm.emit(0xC9, 64)
    asm.branch(0x90, "check_goal")
    asm.emit(0xC9, 70)
    asm.branch(0xB0, "past_wall")
    asm.emit(0xA9, 63, 0x85, px)
    asm.emit(0xA9, 0x00, 0x85, vx)
    asm.emit(0xE6, wall_hits)
    asm.jump("check_goal")

    asm.label("past_wall")
    asm.emit(0xA9, 0x01, 0x85, clip_flag)

    asm.label("check_goal")
    asm.emit(0xA5, px, 0xC9, 80)
    asm.branch(0x90, "nmi_end")
    asm.emit(0xA9, 0x01, 0x85, goal_flag)

    asm.label("nmi_end")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def build_slot_dispatch_rom() -> bytes:
    """NROM-128 ROM with a 4-slot table ($20..$23), CMP #4 off-by-one, and indirect JMP ($0025)."""
    tick, pad1, prev_pad, new_pad = 0x00, 0x02, 0x03, 0x04
    obj_count, x_pos = 0x10, 0x11
    obj_slots_base = 0x20
    # $20..$23: 4 object slots; $24: inv_flag; $25/$26: dispatch ptr; $27..$2F: scratch ZP; $40: marker
    ptr_lo, ptr_hi, marker = 0x25, 0x26, 0x40

    zero_all = [tick, pad1, prev_pad, new_pad, obj_count, x_pos, *range(0x20, 0x42)]
    asm = NesAsm()
    _emit_nes_warmup(asm, zero_all)
    # Reserve space for safe_stub setup; patch address after safe_stub is emitted.
    asm.emit(0xA9, 0x00)              # placeholder lo
    lo_patch = len(asm.code) - 1
    asm.emit(0x85, ptr_lo)
    asm.emit(0xA9, 0x00)              # placeholder hi
    hi_patch = len(asm.code) - 1
    asm.emit(0x85, ptr_hi)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)  # enable NMI
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # new_pad = (pad1 ^ prev_pad) & pad1
    asm.emit(0xA5, pad1, 0x45, prev_pad, 0x25, pad1, 0x85, new_pad)
    asm.emit(0xA5, pad1, 0x85, prev_pad)

    # Movement updating x_pos ($11): Right=+1, Left=-1, Up=+16, Down=0
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_left")
    asm.emit(0xE6, x_pos)
    asm.label("chk_left")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "chk_up")
    asm.emit(0xC6, x_pos)
    asm.label("chk_up")
    asm.emit(0xA5, new_pad, 0x29, 0x08)
    asm.branch(0xF0, "chk_down")
    asm.emit(0xA5, x_pos, 0x18, 0x69, 0x10, 0x85, x_pos)
    asm.label("chk_down")
    asm.emit(0xA5, new_pad, 0x29, 0x04)
    asm.branch(0xF0, "chk_b")
    asm.emit(0xA9, 0x00, 0x85, x_pos)

    # B rising edge ($40): clear one slot (decrement obj_count if > 0)
    asm.label("chk_b")
    asm.emit(0xA5, new_pad, 0x29, 0x40)
    asm.branch(0xF0, "chk_a")
    asm.emit(0xA5, obj_count)
    asm.branch(0xF0, "chk_a")
    asm.emit(0xC6, obj_count)

    # A rising edge ($80): spawn object at x_pos into $20,X. Bug: checks CMP #4; BEQ instead of BCS!
    asm.label("chk_a")
    asm.emit(0xA5, new_pad, 0x29, 0x80)
    asm.branch(0xF0, "chk_select")
    asm.emit(0xA5, obj_count, 0xC9, 0x04)
    asm.branch(0xF0, "chk_select")
    asm.emit(0xAA)                    # tax
    asm.emit(0xA5, x_pos)             # lda x_pos
    asm.emit(0x95, obj_slots_base)    # sta $20,X  <-- indexed write!
    asm.emit(0xE6, obj_count)

    # Select rising edge ($20): increments obj_count as decoy slot without bounds check -> bypasses CMP #4!
    asm.label("chk_select")
    asm.emit(0xA5, new_pad, 0x29, 0x20)
    asm.branch(0xF0, "chk_start")
    asm.emit(0xE6, obj_count)

    # Start rising edge ($10): indirect dispatch JMP ($0025)
    asm.label("chk_start")
    asm.emit(0xA5, new_pad, 0x29, 0x10)
    asm.branch(0xF0, "nmi_done")
    asm.emit(0x6C, ptr_lo, 0x00)      # jmp ($0025) <-- indirect jump!

    asm.label("safe_stub")
    asm.label("nmi_done")
    asm.label("irq")
    asm.emit(0x40)

    stub_addr = asm.addr_of("safe_stub")
    asm.code[lo_patch] = stub_addr & 0xFF
    asm.code[hi_patch] = (stub_addr >> 8) & 0xFF
    return asm.build_rom()


def clip_bounds_normal_movie(frames: int = 45) -> list[str]:
    return [LOG_KEY, *(["|.......R|"] * frames)]


def clip_bounds_bug_movie() -> list[str]:
    # 3 warmup frames + 14 frames Right -> PX=62, then hold B for 4 frames, then A+Right -> VX=8 (62->70, skips [64..69])
    rows = ["|.......R|"] * 17 + ["|.B......|"] * 4 + ["|A......R|"] * 10 + ["|.......R|"] * 10
    return [LOG_KEY, *rows]


def slot_dispatch_normal_movie(frames: int = 30) -> list[str]:
    rows = ["|........|"] * 3 + [
        "|A.......|", "|........|",
        "|A......R|", "|........|",
        "|A......R|", "|........|",
        "|A......R|", "|........|",
        "|A.......|", "|........|",
        "|...S....|", "|........|",
    ]
    rows.extend(["|........|"] * max(0, frames - len(rows)))
    return [LOG_KEY, *rows]


def slot_dispatch_ace_movie(*, reset_x_first: bool = True) -> list[str]:
    """Controller-only replay: trigger CMP #4 bypass, write JMP_PTR=$0027 and 6502 payload into ZP, run via Start."""
    rom = build_slot_dispatch_rom()
    nmi_done_addr = struct.unpack_from("<H", rom, len(rom) - 2)[0]
    nmi_lo, nmi_hi = nmi_done_addr & 0xFF, (nmi_done_addr >> 8) & 0xFF

    # Wait 3 frames for NES PPU warmup so NMI is active for every input below.
    rows: list[str] = ["|........|"] * 3

    def set_x_to(cur: int, target: int) -> int:
        target &= 0xFF
        if target == 0 and cur != 0:
            rows.append("|.....D..|")
            rows.append("|........|")
            cur = 0
        diff = (target - cur) % 256
        if diff > 128:
            rows.append("|.....D..|")
            rows.append("|........|")
            cur = 0
            diff = target
        up_steps = diff // 16
        rem = diff % 16
        for _ in range(up_steps):
            rows.append("|....U...|")
            rows.append("|........|")
        for _ in range(rem):
            rows.append("|.......R|")
            rows.append("|........|")
        return target

    # 1. Fill 4 slots and trigger Select+A bypass to push obj_count past 4.
    for _ in range(3):
        rows.extend(["|A.......|", "|........|"])
    rows.extend(["|A.s.....|", "|........|"])

    # 2. Now obj_count == 5: next STA $20,X writes to $25 ($25/$26 JMP_PTR, then $27..$2D ZP code!).
    if reset_x_first:
        rows.extend(["|.....D..|", "|........|"])
    desired_bytes = [
        0x27,       # $25: JMP_PTR_LO = $27
        0x00,       # $26: JMP_PTR_HI = $00
        0xA9, 0xA5, # $27..$28: LDA #$A5
        0x85, 0x40, # $29..$2A: STA $40 (marker!)
        0x4C, nmi_lo, nmi_hi,  # $2B..$2D: JMP nmi_done
    ]
    cur_x = 0
    for val in desired_bytes:
        cur_x = set_x_to(cur_x, val)
        rows.extend(["|A.......|", "|........|"])

    # 3. Trigger indirect JMP ($0025) via Start!
    rows.extend(["|...S....|", "|........|"])
    return [LOG_KEY, *rows]


def build_wrong_warp_rom() -> bytes:
    """NROM-128 ROM demonstrating signed/unsigned SBC+BMI underflow Wrong Warp -> win ($13=1) or ACE ($30)."""
    # ZP layout: $00=tick, $02=pad1, $10=px (starts 10), $11=room_id (starts 1), $12=stage_goal_cnt, $13=credits_flag
    # $30/$31 = indirect JMP pointer initialized to safe_stub; $32..$3F = player-controlled buffer via B+Up/Down/Right
    tick, pad1, px, room_id, goal_flag = 0x00, 0x02, 0x10, 0x11, 0x13
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, room_id, goal_flag, 0x30, 0x31, 0x32, 0x33])
    asm.emit(0xA9, 10, 0x85, px)       # px = 10
    asm.emit(0xA9, 1, 0x85, room_id)   # room_id = 1
    # Init JMP_PTR ($30/$31) -> safe_stub
    lo_patch = len(asm.code) + 1
    asm.emit(0xA9, 0x00, 0x85, 0x30)
    hi_patch = len(asm.code) + 1
    asm.emit(0xA9, 0x00, 0x85, 0x31)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xA5, goal_flag)
    asm.branch(0xD0, "nmi_end")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)

    # Normal forward movement: Right ($01) adds +3 to px; reaching px >= 100 advances room_id until room_id == 3 (credits!)
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "check_left")
    asm.emit(0xA5, px, 0x18, 0x69, 0x03, 0x85, px)
    asm.emit(0xC9, 100)
    asm.branch(0x90, "check_left")
    asm.emit(0xA9, 10, 0x85, px)
    asm.emit(0xE6, room_id)
    asm.emit(0xA5, room_id, 0xC9, 0x03)
    asm.branch(0x90, "check_left")
    asm.emit(0xA9, 0x01, 0x85, goal_flag)

    # Signed/unsigned bug: Left ($02) does SEC; LDA px; SBC #$02; BMI wrong_warp (fails to clamp px>=0!).
    asm.label("check_left")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "nmi_end")
    asm.emit(0x38)                      # SEC
    asm.emit(0xA5, px, 0xE9, 0x02)      # SBC #$02
    asm.branch(0x30, "wrong_warp")      # BMI wrong_warp! (if px wraps negative!)
    asm.emit(0x85, px)
    asm.jump("nmi_end")

    asm.label("wrong_warp")
    asm.emit(0x85, px)
    asm.emit(0xC6, room_id)             # DEC room_id -> 0 wraps to $FF (>=3)!
    asm.emit(0xA5, room_id, 0xC9, 0x03)
    asm.branch(0x90, "nmi_end")
    asm.emit(0xA9, 0x01, 0x85, goal_flag)

    asm.label("safe_stub")
    asm.label("nmi_end")
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)

    stub_addr = asm.addr_of("safe_stub")
    asm.code[lo_patch] = stub_addr & 0xFF
    asm.code[hi_patch] = (stub_addr >> 8) & 0xFF
    return asm.build_rom()


def wrong_warp_normal_movie(frames: int = 70) -> list[str]:
    return [LOG_KEY, *(["|.......R|"] * frames)]


def build_mario_like_title_scroll_clip_rom() -> bytes:
    """Original NROM-128 Mario-style test ROM: Start title screen -> 16-bit X scroll -> wall yielding to turnaround clip."""
    tick, pad1, mode = 0x00, 0x02, 0x04
    px_lo, px_hi, py, goal_flag, facing, room_id, skid = 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, mode, px_lo, px_hi, py, goal_flag, facing, room_id, skid])
    # Clear OAM shadow ($0200..$02FF) off-screen ($FE)
    asm.emit(0xA2, 0x00, 0xA9, 0xFE)
    asm.label("clr_oam")
    asm.emit(0x9D, 0x00, 0x02, 0xE8)
    asm.branch(0xD0, "clr_oam")
    # Initial gameplay state (behind title screen until mode==1)
    asm.emit(0xA9, 200, 0x85, px_lo)
    asm.emit(0xA9, 100, 0x85, py)
    asm.emit(0xA9, 0x01, 0x85, facing)
    asm.emit(0x8D, 0x01, 0x02)         # OAM tile #1
    asm.emit(0xA9, 0x00, 0x8D, 0x02, 0x02)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    # Sync OAM slot 0 + DMA
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA5, px_lo, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
    asm.emit_read_pad1(pad1)

    # Title screen gate: mode==0 waits for Start ($10)
    asm.emit(0xA5, mode)
    asm.branch(0xD0, "in_game")
    asm.emit(0xA5, pad1, 0x29, 0x10)
    asm.branch(0xF0, "title_wait")
    asm.emit(0xA9, 0x01, 0x85, mode)
    asm.label("title_wait")
    asm.jump("nmi_end")

    asm.label("in_game")
    # Optional low-ceiling hop on A ($80): py=95 vs 100
    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "stand_y")
    asm.emit(0xA9, 95, 0x85, py)
    asm.jump("horiz")
    asm.label("stand_y")
    asm.emit(0xA9, 100, 0x85, py)

    asm.label("horiz")
    # Left ($02): facing=0, skid=0, move -3 clamped >= 16
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "check_right")
    asm.emit(0xA9, 0x00, 0x85, facing, 0x85, skid)
    asm.emit(0x38, 0xA5, px_lo, 0xE9, 0x03, 0x85, px_lo)
    asm.branch(0xB0, "left_clamp")
    asm.emit(0xA5, px_hi)
    asm.branch(0xF0, "clamp_16")
    asm.emit(0xC6, px_hi)
    asm.jump("check_wall")
    asm.label("left_clamp")
    asm.emit(0xA5, px_hi)
    asm.branch(0xD0, "left_ok")
    asm.emit(0xA5, px_lo, 0xC9, 16)
    asm.branch(0xB0, "left_ok")
    asm.label("clamp_16")
    asm.emit(0xA9, 16, 0x85, px_lo)
    asm.label("left_ok")
    asm.jump("check_wall")

    asm.label("check_right")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xD0, "do_right")
    asm.emit(0xA9, 0x00, 0x85, skid)
    asm.jump("check_wall")

    asm.label("do_right")
    asm.emit(0xA2, 0x04)               # normal vx=4
    asm.emit(0xA5, pad1, 0x29, 0x40)   # B button sprint
    asm.branch(0xF0, "got_vx")
    asm.emit(0xA2, 0x05)
    asm.label("got_vx")
    asm.emit(0xA5, facing)
    asm.branch(0xD0, "add_right")
    # Turning around from left->right triggers a 5-frame skid window where facing stays 0
    asm.emit(0xA5, skid)
    asm.branch(0xD0, "dec_skid")
    asm.emit(0xA9, 0x05, 0x85, skid)
    asm.jump("add_right")
    asm.label("dec_skid")
    asm.emit(0xC6, skid)
    asm.branch(0xD0, "add_right")
    asm.emit(0xA9, 0x01, 0x85, facing)

    asm.label("add_right")
    asm.emit(0x8A, 0x18, 0x65, px_lo, 0x85, px_lo)
    asm.branch(0x90, "check_wall")
    asm.emit(0xE6, px_hi)

    asm.label("check_wall")
    # Pipe barrier at page 1: world_x 268..281 (px_hi==1, 12 <= px_lo < 26)
    asm.emit(0xA5, px_hi, 0xC9, 0x01)
    asm.branch(0xD0, "check_goal")
    asm.emit(0xA5, px_lo, 0xC9, 12)
    asm.branch(0x90, "check_goal")
    asm.emit(0xC9, 26)
    asm.branch(0xB0, "check_goal")
    # Inside wall: facing==1 blocks at px_lo=11; facing==0 (turnaround skid) ejects past pipe to px_lo=28!
    asm.emit(0xA5, facing)
    asm.branch(0xD0, "wall_block")
    asm.emit(0xA9, 28, 0x85, px_lo)
    asm.jump("check_goal")
    asm.label("wall_block")
    asm.emit(0xA9, 11, 0x85, px_lo)

    asm.label("check_goal")
    asm.emit(0xA5, px_hi)
    asm.branch(0xF0, "nmi_end")
    asm.emit(0xC9, 0x02)
    asm.branch(0xB0, "set_goal")
    asm.emit(0xA5, px_lo, 0xC9, 26)
    asm.branch(0x90, "nmi_end")
    asm.label("set_goal")
    asm.emit(0xA9, 0x01, 0x85, goal_flag, 0x85, room_id)

    asm.label("nmi_end")
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def build_subpixel_zip_rom() -> bytes:
    """NROM-128 ROM with 8.8 fractional velocity accumulation bypassing a 1px wall at x=58."""
    tick, pad1, px, px_sub, vx_sub, goal_flag, py = 0x00, 0x02, 0x10, 0x11, 0x12, 0x15, 0x16
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, px_sub, vx_sub, goal_flag, py])
    asm.emit(0xA9, 44, 0x85, px)
    asm.emit(0xA9, 100, 0x85, py)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xA5, goal_flag)
    asm.branch(0xD0, "nmi_end")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)

    # Holding A ($80) jumps py up temporarily for OAM symmetry probes
    asm.emit(0xA9, 100, 0x85, py)
    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "chk_b")
    asm.emit(0xA9, 92, 0x85, py)

    # Holding B ($40) pumps subpixel charge (+0x60 mod 256)
    asm.label("chk_b")
    asm.emit(0xA5, pad1, 0x29, 0x40)
    asm.branch(0xF0, "chk_l")
    asm.emit(0xA5, vx_sub, 0x18, 0x69, 0x60, 0x85, vx_sub)

    # Holding L ($02) moves left (-1px clamped >= 24)
    asm.label("chk_l")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "chk_r")
    asm.emit(0xA5, px, 0xC9, 25)
    asm.branch(0x90, "chk_r")
    asm.emit(0xC6, px)

    asm.label("chk_r")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "sync_oam")
    # Accumulate px_sub += vx_sub (with >=1 base pixel); carry skips 1px wall at x=58!
    asm.emit(0xA5, px_sub, 0x18, 0x65, vx_sub, 0x85, px_sub)
    asm.emit(0xA5, px, 0x69, 0x01, 0x85, px)  # adds 1 + C (2 when subpixel carries!)

    # Wall at x == 58 blocks normal 1px/f walk (57 -> 58 -> 57), whereas 2px carry jumps 57 -> 59!
    asm.emit(0xC9, 58)
    asm.branch(0xD0, "chk_goal")
    asm.emit(0xA9, 57, 0x85, px)

    asm.label("chk_goal")
    asm.emit(0xA5, px, 0xC9, 64)
    asm.branch(0x90, "sync_oam")
    asm.emit(0xA9, 0x01, 0x85, goal_flag)

    asm.label("sync_oam")
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)

    asm.label("nmi_end")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def build_jmp_indirect_page_wrap_rom() -> bytes:
    """NROM-128 ROM exhibiting 6502 `JMP ($02FF)` hardware page-wrap reading high byte from `$0200`."""
    tick, pad1, arm, goal_flag = 0x00, 0x02, 0x10, 0x15
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, arm, goal_flag])
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xA5, goal_flag)
    asm.branch(0xD0, "nmi_end")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)

    # Normal path ($0300 high byte trap) vs $0200 wrap when pad1 == A+R ($81)
    asm.emit(0xA5, pad1, 0xC9, 0x81)
    asm.branch(0xD0, "safe_ret")
    win_addr_ph = 0x8000
    # Emit placeholder indirect target setup after computing labels cleanly below
    lo_idx = len(asm.code)
    asm.emit(0xA9, 0x00, 0x8D, 0xFF, 0x02)  # STA $02FF
    hi_idx = len(asm.code)
    asm.emit(0xA9, 0x00, 0x8D, 0x00, 0x02)  # STA $0200 (wrapped MSB!)
    trap_lo_idx = len(asm.code)
    asm.emit(0xA9, 0x00, 0x8D, 0x00, 0x03)  # decoy $0300
    asm.emit(0x6C, 0xFF, 0x02)              # JMP ($02FF) -> wraps MSB to $0200!

    asm.label("secret_win")
    asm.emit(0xA9, 0x5A, 0x85, goal_flag)

    asm.label("safe_ret")
    asm.label("nmi_end")
    asm.label("irq")
    asm.emit(0x40)

    win_pc = 0x8000 + asm.labels["secret_win"]
    safe_pc = 0x8000 + asm.labels["safe_ret"]
    asm.code[lo_idx + 1] = win_pc & 0xFF
    asm.code[hi_idx + 1] = (win_pc >> 8) & 0xFF
    asm.code[trap_lo_idx + 1] = (safe_pc >> 8) & 0xFF
    _ = win_addr_ph
    return asm.build_rom()


def build_lag_pause_bypass_rom() -> bytes:
    """NROM-128 ROM where a 1-frame Start pause-buffer shifts hazard parity to pass gate x=56 -> goal x=70."""
    tick, pad1, prev_pad, px, phase, goal_flag, py = 0x00, 0x02, 0x03, 0x10, 0x11, 0x15, 0x16
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, prev_pad, px, phase, goal_flag, py])
    asm.emit(0xA9, 40, 0x85, px)
    asm.emit(0xA9, 100, 0x85, py)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xA5, goal_flag)
    asm.branch(0xF0, "nmi_active")
    asm.jump("nmi_end")
    asm.label("nmi_active")
    asm.emit(0xE6, tick)
    asm.emit(0xA5, pad1, 0x85, prev_pad)
    asm.emit_read_pad1(pad1)

    asm.emit(0xA9, 100, 0x85, py)
    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "chk_start")
    asm.emit(0xA9, 92, 0x85, py)

    # Edge-triggered Start ($10) pause buffer flips gate phase
    asm.label("chk_start")
    asm.emit(0xA5, pad1, 0x29, 0x10)
    asm.branch(0xF0, "chk_left")
    asm.emit(0xA5, prev_pad, 0x29, 0x10)
    asm.branch(0xD0, "chk_left")
    asm.emit(0xA5, phase, 0x49, 0x01, 0x85, phase)
    asm.jump("sync_oam")

    asm.label("chk_left")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "move_right")
    asm.emit(0xA5, px, 0xC9, 25)
    asm.branch(0x90, "move_right")
    asm.emit(0xA5, px, 0x38, 0xE9, 0x03, 0x85, px)

    asm.label("move_right")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "sync_oam")
    asm.emit(0xA5, px, 0x18, 0x69, 0x04, 0x85, px)
    # Gate blocks [56..60] ONLY when phase == 0 (never pauses -> stuck at 55)
    asm.emit(0xC9, 56)
    asm.branch(0x90, "chk_goal")
    asm.emit(0xC9, 61)
    asm.branch(0xB0, "chk_goal")
    asm.emit(0xA5, phase)
    asm.branch(0xD0, "chk_goal")
    asm.emit(0xA9, 55, 0x85, px)

    asm.label("chk_goal")
    asm.emit(0xA5, px, 0xC9, 70)
    asm.branch(0x90, "sync_oam")
    asm.emit(0xA9, 0x01, 0x85, goal_flag)

    asm.label("sync_oam")
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)

    asm.label("nmi_end")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def build_dpcm_hazard_rom() -> bytes:
    """NROM-128 ROM enabling APU DMC ($4012/$4013/$4015=#$1F) with unguarded $4016 read."""
    tick, pad1, px, goal_flag = 0x00, 0x02, 0x10, 0x15
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, goal_flag])
    # Real DMC sample playback configuration requiring cycle-accurate verification
    asm.emit(0xA9, 0x00, 0x8D, 0x12, 0x40)
    asm.emit(0xA9, 0x01, 0x8D, 0x13, 0x40)
    asm.emit(0xA9, 0x1F, 0x8D, 0x15, 0x40)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "nmi_end")
    asm.emit(0xE6, px)

    asm.label("nmi_end")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def build_dpcm_live_hazard_rom() -> bytes:
    """NROM-128 ROM playing continuous fastest-rate looping DMC ($4010=$4F) with unguarded $4016 read.

    Detects hardware DPCM DMA $4016 bit deletion into ZP $11 (`corrupt_count`) and $12 (`last_corrupt_pad`)
    when Right ($01) is held continuously after warmup (`tick >= 2`).
    """
    tick, pad1, px, corr_cnt, last_bad = 0x00, 0x02, 0x10, 0x11, 0x12
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, corr_cnt, last_bad])
    asm.emit(0xA9, 0x4F, 0x8D, 0x10, 0x40)  # lda #$4F (Loop=1, Rate=15 fastest 54-cycle DMC)
    asm.emit(0xA9, 0x00, 0x8D, 0x12, 0x40)  # lda #$00; sta $4012 ($C000)
    asm.emit(0xA9, 0xFF, 0x8D, 0x13, 0x40)  # lda #$FF; sta $4013 (4081 bytes continuous sample)
    asm.emit(0xA9, 0x10, 0x8D, 0x15, 0x40)  # lda #$10; sta $4015 (start DMC DMA)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)  # enable NMI
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    asm.emit(0xA5, pad1, 0xC9, 0x01)        # expected held Right ($01)
    asm.branch(0xF0, "ok_right")
    asm.emit(0xA5, tick, 0xC9, 0x02)        # ignore frame 0/1 warmup before Right begins
    asm.branch(0x90, "ok_right")
    asm.emit(0xE6, corr_cnt)                # DPCM phantom clock corrupted $4016 byte
    asm.emit(0xA5, pad1, 0x85, last_bad)
    asm.label("ok_right")
    asm.emit(0xE6, px)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "clip-bounds.nes").write_bytes(build_clip_bounds_rom())
    (args.out / "clip-normal.txt").write_text("\n".join(clip_bounds_normal_movie()) + "\n", encoding="ascii")
    (args.out / "clip-bug.txt").write_text("\n".join(clip_bounds_bug_movie()) + "\n", encoding="ascii")
    (args.out / "slot-dispatch.nes").write_bytes(build_slot_dispatch_rom())
    (args.out / "slot-normal.txt").write_text("\n".join(slot_dispatch_normal_movie()) + "\n", encoding="ascii")
    (args.out / "slot-ace.txt").write_text("\n".join(slot_dispatch_ace_movie()) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
