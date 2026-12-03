"""Controller-only mutation operators for NES movie lines and Celeste bitmasks."""

from __future__ import annotations

import random

NES_BUTTON_CHARS = "ABsSUDLR"  # |A B Select Start Up Down Left Right|


def make_nes_line(bits: int) -> str:
    chars = [ch if (bits & (1 << i)) else "." for i, ch in enumerate(NES_BUTTON_CHARS)]
    return "|" + "".join(chars) + "|"


def sanitize_socd_bits(bits: int) -> int:
    """Drop simultaneous Left+Right or Up+Down so inputs remain hardware/RTA legal."""
    if (bits & 0xC0) == 0xC0:
        bits &= ~0x40
    if (bits & 0x30) == 0x30:
        bits &= ~0x10
    return bits


def has_socd_conflict(line: str) -> bool:
    bits = parse_nes_line(line)
    return (bits & 0xC0) == 0xC0 or (bits & 0x30) == 0x30


def parse_nes_line(line: str) -> int:
    if not line.startswith("|") or len(line) < 10:
        raise ValueError(f"unexpected NES input line: {line!r}")
    bits = 0
    for i in range(8):
        if line[1 + i] != ".":
            bits |= 1 << i
    return bits


def mutate_nes_entries(
    base_entries: list[str],
    rng: random.Random,
    *,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
    min_len: int | None = None,
    max_len: int | None = None,
    include_v4c: bool = False,
) -> list[str]:
    """Produce a controller-only mutated suffix from a baseline NES input list."""
    out = list(base_entries) if base_entries else ["|........|"]
    lo_len = min_len if min_len is not None else len(out)
    hi_len = max_len if max_len is not None else len(out)

    op_names = [
        "burst",
        "flip_bits",
        "hold_stretch",
        "shift_window",
        "havoc",
        "mash_pair",
        "hold_and_trigger",
        "edge_pulse",
        "direction_charge_release",
        "pause_buffer",
    ]
    op_weights = [14, 14, 12, 10, 12, 12, 10, 10, 8, 4]
    if include_v4c:
        op_names.extend(["dpcm_parity", "subpixel_zip_osc", "lag_pause_buffer"])
        op_weights.extend([5, 5, 4])

    op = rng.choices(op_names, weights=op_weights, k=1)[0]
    n = len(out)
    if op == "burst":
        start = rng.randrange(0, n)
        dur = rng.randint(1, min(12, n - start))
        btn = _random_button_mask(rng, allowed_buttons)
        for f in range(start, start + dur):
            out[f] = make_nes_line(parse_nes_line(out[f]) ^ btn)
    elif op == "edge_pulse":
        # Sharp 1-3 frame button pulse while preserving surrounding directional flow (catches frame-perfect clips/boosts).
        idx = rng.randrange(0, n)
        dur = rng.randint(1, min(3, n - idx))
        pulse = _random_button_mask(rng, allowed_buttons, max_buttons=2)
        dir_keep = _random_button_mask(rng, allowed_buttons & 0xF0, max_buttons=1)
        for f in range(0, idx):
            if dir_keep and parse_nes_line(out[f]) == 0:
                out[f] = make_nes_line(dir_keep)
        for f in range(idx, idx + dur):
            out[f] = make_nes_line(parse_nes_line(out[f]) | pulse)
    elif op == "direction_charge_release":
        # Hold direction + action/B/Down for several frames, then release into jump or opposite dir.
        if n >= 6:
            start = rng.randrange(0, max(1, n - 4))
            charge_len = rng.randint(3, min(12, n - start - 1))
            dir_bit = _random_button_mask(rng, allowed_buttons & 0xC0, max_buttons=1)
            charge_bit = _random_button_mask(rng, allowed_buttons & 0x2F, max_buttons=1)
            trig_bit = _random_button_mask(rng, allowed_buttons & ~charge_bit, max_buttons=2)
            for f in range(start, start + charge_len):
                out[f] = make_nes_line(dir_bit | charge_bit)
            end_trig = min(n, start + charge_len + rng.randint(2, 8))
            for f in range(start + charge_len, end_trig):
                out[f] = make_nes_line(dir_bit | trig_bit)
    elif op == "pause_buffer":
        # Alternate Start/Select pause buffering paired with directional/action inputs.
        pause_mask = allowed_buttons & 0x0C
        if pause_mask:
            pbtn = _random_button_mask(rng, pause_mask, max_buttons=1)
            start = rng.randrange(0, max(1, n - 2))
            dur = rng.randint(2, min(10, n - start))
            act = _random_button_mask(rng, allowed_buttons & ~0x0C, max_buttons=2)
            for k, f in enumerate(range(start, start + dur)):
                out[f] = make_nes_line(pbtn | act if k % 2 == 0 else act)
        else:
            idx = rng.randrange(0, n)
            out[idx] = make_nes_line(_random_button_mask(rng, allowed_buttons, max_buttons=2))
    elif op == "hold_and_trigger":
        # Hold one button group (e.g. charge/crouch) then immediately swap to another (release + trigger).
        if n >= 3:
            start = rng.randrange(0, max(1, n - 2))
            hold_dur = rng.randint(2, max(2, min(8, n - start - 1)))
            trig_dur = rng.randint(1, max(1, min(6, n - start - hold_dur)))
            hold_btn = _random_button_mask(rng, allowed_buttons, max_buttons=2)
            trig_btn = _random_button_mask(rng, allowed_buttons, max_buttons=2)
            for f in range(start, start + hold_dur):
                out[f] = make_nes_line(hold_btn)
            for f in range(start + hold_dur, start + hold_dur + trig_dur):
                out[f] = make_nes_line(trig_btn)
    elif op == "flip_bits":
        flips = rng.randint(1, min(6, n))
        for _ in range(flips):
            idx = rng.randrange(0, n)
            btn = _random_button_mask(rng, allowed_buttons, max_buttons=2)
            out[idx] = make_nes_line(parse_nes_line(out[idx]) ^ btn)
    elif op == "hold_stretch":
        idx = rng.randrange(0, n)
        bits = parse_nes_line(out[idx])
        if bits == 0:
            bits = _random_button_mask(rng, allowed_buttons, max_buttons=2)
        dur = rng.randint(1, min(16, n - idx))
        for f in range(idx, idx + dur):
            out[f] = make_nes_line(bits)
    elif op == "shift_window":
        shift = rng.choice([-4, -3, -2, -1, 1, 2, 3, 4])
        if shift > 0:
            out = ["|........|"] * shift + out[:-shift] if shift < n else ["|........|"] * n
        else:
            s = -shift
            out = out[s:] + ["|........|"] * s if s < n else ["|........|"] * n
    elif op == "mash_pair":
        # Alternating frame-perfect press/release on 1-2 buttons (great for exploiting state races).
        start = rng.randrange(0, max(1, n - 1))
        max_dur = max(1, min(16, n - start))
        dur = rng.randint(1, max_dur)
        btn_a = _random_button_mask(rng, allowed_buttons, max_buttons=2)
        btn_b = _random_button_mask(rng, allowed_buttons, max_buttons=2)
        for k, f in enumerate(range(start, start + dur)):
            out[f] = make_nes_line(btn_a if (k % 2 == 0) else btn_b)
    elif op == "dpcm_parity":
        out = mutate_dpcm_parity_alignment(
            out,
            rng,
            allowed_buttons=allowed_buttons,
            allow_socd=allow_socd,
        )
    elif op == "subpixel_zip_osc":
        out = mutate_subpixel_zip_osc(
            out,
            rng,
            allowed_buttons=allowed_buttons,
            allow_socd=allow_socd,
        )
    elif op == "lag_pause_buffer":
        out = mutate_lag_pause_buffer(
            out,
            rng,
            allowed_buttons=allowed_buttons,
            allow_socd=allow_socd,
        )
    else:  # havoc
        ops = rng.randint(2, 5)
        for _ in range(ops):
            pos = rng.randrange(0, len(out))
            dur = rng.randint(1, max(1, min(8, len(out) - pos)))
            bits = _random_button_mask(rng, allowed_buttons, max_buttons=3)
            for f in range(pos, pos + dur):
                out[f] = make_nes_line(bits)

    if len(out) < lo_len:
        out.extend(["|........|"] * (lo_len - len(out)))
    elif len(out) > hi_len:
        out = out[:hi_len]
    if not allow_socd:
        out = [make_nes_line(sanitize_socd_bits(parse_nes_line(line))) for line in out]
    return out


def _random_button_mask(rng: random.Random, allowed: int, max_buttons: int = 3) -> int:
    choices = [i for i in range(8) if (allowed >> i) & 1]
    if not choices:
        return 0
    k = rng.randint(1, min(max_buttons, len(choices)))
    bits = 0
    for bit in rng.sample(choices, k):
        bits |= 1 << bit
    return bits


def mutate_celeste_inputs(
    base_inputs: list[int],
    rng: random.Random,
    *,
    allowed_mask: int = 0x3F,
) -> list[int]:
    """Mutate a 6-bit PICO-8 Celeste input sequence."""
    out = list(base_inputs) if base_inputs else [0]
    n = len(out)
    op = rng.choice(["burst", "single_tap", "hold_run", "dash_combo", "corner_aim", "wall_tech", "havoc"])
    allowed_bits = [i for i in range(6) if (allowed_mask >> i) & 1]
    if not allowed_bits:
        return out

    def rand_mask(max_k: int = 3) -> int:
        k = rng.randint(1, min(max_k, len(allowed_bits)))
        m = 0
        for b in rng.sample(allowed_bits, k):
            m |= 1 << b
        return m

    if op == "single_tap":
        idx = rng.randrange(0, n)
        out[idx] ^= rand_mask(2)
    elif op == "burst":
        start = rng.randrange(0, n)
        dur = rng.randint(1, min(8, n - start))
        m = rand_mask(2)
        for f in range(start, start + dur):
            out[f] = m
    elif op == "hold_run":
        dir_bits = [b for b in (0, 1) if b in allowed_bits]
        dir_m = (1 << rng.choice(dir_bits)) if dir_bits else 0
        jump_f = rng.randrange(0, n)
        for f in range(n):
            out[f] = dir_m | ((1 << 4) if (4 in allowed_bits and f == jump_f) else 0)
    elif op == "dash_combo":
        start = rng.randrange(0, n)
        dir_m = rand_mask(2)
        dash_bit = (1 << 5) if 5 in allowed_bits else 0
        for f in range(start, min(n, start + rng.randint(2, 6))):
            out[f] = dir_m | (dash_bit if f == start else 0)
    elif op == "corner_aim":
        # Aimed dash (flat Super / down-diagonal Hyper / up-diagonal) then jump after freeze+dash frames.
        dir_h = rng.choice([1 << b for b in (0, 1) if b in allowed_bits] or [0])
        v_choices = [0]
        if 3 in allowed_bits:
            v_choices.append(1 << 3)  # Down (hyper)
        if 2 in allowed_bits:
            v_choices.append(1 << 2)  # Up
        dir_v = rng.choice(v_choices)
        dash_bit = (1 << 5) if 5 in allowed_bits else 0
        jump_bit = (1 << 4) if 4 in allowed_bits else 0
        d_start = rng.randrange(0, max(1, n - 8))
        for f in range(0, d_start):
            out[f] = dir_h
        out[d_start] = dir_h | dir_v | dash_bit
        j_start = min(n - 1, d_start + rng.randint(4, 8))
        for f in range(d_start + 1, n):
            out[f] = dir_h | (jump_bit if j_start <= f <= min(n - 1, j_start + 3) else 0)
    elif op == "wall_tech":
        # Approach wall then tap jump / reverse direction cleanly (targets wallboost & key-gate corners).
        dir_a = rng.choice([1 << b for b in (0, 1) if b in allowed_bits] or [0])
        dir_b = (1 << (0 if dir_a == (1 << 1) else 1)) if (0 in allowed_bits and 1 in allowed_bits) else dir_a
        jump_bit = (1 << 4) if 4 in allowed_bits else 0
        split = rng.randrange(max(1, n // 4), max(2, (3 * n) // 4))
        for f in range(split):
            out[f] = dir_a | (jump_bit if (f % 10 < 3 and rng.random() < 0.4) else 0)
        out[split] = dir_b | jump_bit
        for f in range(split + 1, min(n, split + 6)):
            out[f] = dir_b | jump_bit
    else:
        for _ in range(rng.randint(2, 5)):
            pos = rng.randrange(0, n)
            m = rand_mask(3)
            for f in range(pos, min(n, pos + rng.randint(1, 5))):
                out[f] = m
    return out


WALL_CLIP_STRATEGIES: tuple[str, ...] = (
    "turnaround_clip",
    "crouch_uncrouch_clip",
    "dash_release_burst",
    "corner_push",
    "subpixel_wiggle",
    "1f_tap",
    "pause_buffer",
    "opposite_dir_cancel",
    "oob_index_push",
)

PHASE4C_EXPLOIT_STRATEGIES: tuple[str, ...] = (
    "dpcm_parity",
    "subpixel_zip_osc",
    "lag_pause_buffer",
)


def mutate_dpcm_parity_alignment(
    base_entries: list[str],
    rng: random.Random,
    *,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
) -> list[str]:
    """Align odd/even frame input transitions to intersect DMC/$4016 DMA read windows."""
    out = list(base_entries) if base_entries else ["|........|"]
    n = len(out)
    parity = rng.choice((0, 1))
    start = rng.randrange(0, max(1, n - 2))
    avail = max(1, n - start)
    dur = rng.randint(min(2, avail), min(14, avail))
    btn = _random_button_mask(rng, allowed_buttons & ~0x0C, max_buttons=2) or (allowed_buttons & 0x81)
    for idx in range(start, start + dur):
        cur = parse_nes_line(out[idx])
        nxt = (cur | btn) if (idx & 1) == parity else (cur & ~btn)
        if not allow_socd:
            nxt = sanitize_socd_bits(nxt)
        out[idx] = make_nes_line(nxt)
    return out


def mutate_subpixel_zip_osc(
    base_entries: list[str],
    rng: random.Random,
    *,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
) -> list[str]:
    """Emit legal L/R subpixel oscillation bursts (never simultaneous SOCD) with B/A pumping."""
    out = list(base_entries) if base_entries else ["|........|"]
    n = len(out)
    l_bit = allowed_buttons & 0x40
    r_bit = allowed_buttons & 0x80
    sprint = allowed_buttons & 0x02
    jump = allowed_buttons & 0x01
    start = rng.randrange(0, max(1, n - 4))
    avail = max(1, n - start)
    dur = rng.randint(min(4, avail), min(20, avail))
    period = rng.choice((1, 2, 3))
    for k, idx in enumerate(range(start, start + dur)):
        use_left = ((k // period) % 2 == 0) and bool(l_bit)
        d_bit = l_bit if use_left else (r_bit or l_bit)
        act = sprint | (jump if k == dur - 1 else 0)
        mask = d_bit | act
        if not allow_socd:
            mask = sanitize_socd_bits(mask)
        out[idx] = make_nes_line(mask)
    return out


def mutate_lag_pause_buffer(
    base_entries: list[str],
    rng: random.Random,
    *,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
) -> list[str]:
    """Bracket NMI/lag boundaries with 1-frame Start/Select buffering and directional holds."""
    out = list(base_entries) if base_entries else ["|........|"]
    n = len(out)
    start_btn = (allowed_buttons & 0x08) or (allowed_buttons & 0x04) or _random_button_mask(rng, allowed_buttons, max_buttons=1)
    hold_dir = rng.choice([b for b in (allowed_buttons & 0x80, allowed_buttons & 0x40, allowed_buttons & 0x20, allowed_buttons & 0x10) if b] or [0])
    act = (allowed_buttons & 0x01) if rng.random() < 0.5 else 0
    pos = rng.randrange(0, max(1, n - 3))
    avail = max(1, n - pos)
    dur = rng.randint(min(3, avail), min(12, avail))
    stride = rng.choice((2, 3, 4))
    for k, idx in enumerate(range(pos, pos + dur)):
        mask = hold_dir | (start_btn if (k % stride == 0) else act)
        if not allow_socd:
            mask = sanitize_socd_bits(mask)
        out[idx] = make_nes_line(mask)
    return out


def targeted_hunt_mutations(
    base_entries: list[str],
    rng: random.Random,
    *,
    allowed_buttons: int = 0xFF,
    strategy: str | None = None,
    allow_socd: bool = False,
) -> tuple[str, list[str]]:
    """Generate frame-perfect glitch-hunting and speedrunner clip/zip mutations."""
    out = list(base_entries) if base_entries else ["|........|"]
    n = len(out)
    modes = list(WALL_CLIP_STRATEGIES)
    explicit_modes = set(modes) | set(PHASE4C_EXPLOIT_STRATEGIES)
    op = strategy if (strategy is not None and strategy in explicit_modes) else rng.choice(modes)

    def _emit(mask: int) -> str:
        clean = mask if allow_socd else sanitize_socd_bits(mask)
        return make_nes_line(clean)

    a_bit = allowed_buttons & 0x01
    b_bit = allowed_buttons & 0x02
    d_bit = allowed_buttons & 0x20
    l_bit = allowed_buttons & 0x40
    r_bit = allowed_buttons & 0x80

    if op == "turnaround_clip":
        # Sprint into wall, flip opposite direction for 1-2f on wall contact, then drive forward + optional jump.
        fwd = r_bit or l_bit
        rev = l_bit if fwd == r_bit else r_bit
        pivot = rng.randrange(max(1, min(n - 3, 2)), max(2, n - 2))
        flip_len = rng.choice((1, 2))
        jump_m = a_bit if rng.random() < 0.6 else 0
        for f in range(n):
            if f < pivot:
                out[f] = _emit(fwd | b_bit)
            elif f < pivot + flip_len:
                out[f] = _emit(rev | b_bit | jump_m)
            else:
                out[f] = _emit(fwd | b_bit | (jump_m if f < pivot + flip_len + 3 else 0))
    elif op == "crouch_uncrouch_clip":
        # Duck-slide / uncrouch corner clip at wall or ceiling seam (classic SMB/platformer clip).
        fwd = r_bit or l_bit
        pivot = rng.randrange(max(1, min(n - 3, 3)), max(2, n - 2))
        for f in range(n):
            if f < pivot:
                out[f] = _emit(fwd | b_bit | d_bit)
            elif f == pivot:
                out[f] = _emit(fwd | a_bit)
            else:
                out[f] = _emit(fwd | b_bit | (a_bit if f <= pivot + 2 else 0))
    elif op == "dash_release_burst":
        # Hold charge button B across window then release into A + forward sprint.
        fwd = r_bit or l_bit
        pivot = rng.randrange(max(2, min(n - 3, 4)), max(3, n - 2))
        for f in range(n):
            if f < pivot:
                out[f] = _emit(b_bit | (fwd if rng.random() < 0.7 else 0))
            else:
                out[f] = _emit(fwd | a_bit)
    elif op == "pause_buffer":
        p_mask = allowed_buttons & 0x0C
        pbtn = _random_button_mask(rng, p_mask, max_buttons=1) if p_mask else _random_button_mask(rng, allowed_buttons, max_buttons=1)
        start = rng.randrange(0, max(1, n - 1))
        dur = rng.randint(2, min(8, n - start))
        act = _random_button_mask(rng, allowed_buttons & ~0x0C, max_buttons=2)
        for k, f in enumerate(range(start, start + dur)):
            out[f] = _emit(pbtn | act if k % 2 == 0 else act)
    elif op == "subpixel_wiggle":
        l_bit = allowed_buttons & (1 << 6)
        r_bit = allowed_buttons & (1 << 7)
        start = rng.randrange(0, max(1, n - 2))
        dur = rng.randint(3, min(10, n - start))
        act = _random_button_mask(rng, allowed_buttons & 0x03, max_buttons=1)
        for k, f in enumerate(range(start, start + dur)):
            d = l_bit if (k % 2 == 0 and l_bit) else (r_bit or l_bit)
            out[f] = _emit(d | act)
    elif op == "corner_push":
        h_choices = [b for b in (allowed_buttons & 0x40, allowed_buttons & 0x80) if b]
        v_choices = [b for b in (allowed_buttons & 0x10, allowed_buttons & 0x20) if b]
        h_bit = rng.choice(h_choices) if h_choices else 0
        v_bit = rng.choice(v_choices) if v_choices else 0
        act = _random_button_mask(rng, allowed_buttons & 0x03, max_buttons=1)
        start = rng.randrange(0, max(1, n - 3))
        dur = rng.randint(4, min(14, n - start))
        for k, f in enumerate(range(start, start + dur)):
            pulse = act if (k % 3 == 0) else 0
            out[f] = _emit(h_bit | v_bit | pulse)
    elif op == "1f_tap":
        idx = rng.randrange(0, n)
        btn = _random_button_mask(rng, allowed_buttons, max_buttons=2)
        out[idx] = _emit(btn)
        if idx + 1 < n:
            out[idx + 1] = _emit(parse_nes_line(out[idx + 1]) & ~btn)
    elif op == "opposite_dir_cancel":
        l_bit = allowed_buttons & (1 << 6)
        r_bit = allowed_buttons & (1 << 7)
        u_bit = allowed_buttons & (1 << 4)
        d_bit = allowed_buttons & (1 << 5)
        start = rng.randrange(0, max(1, n - 2))
        dur = rng.randint(1, min(4, n - start))
        if allow_socd:
            combo = (l_bit | r_bit) if (l_bit and r_bit) else (u_bit | d_bit)
            if not combo:
                combo = _random_button_mask(rng, allowed_buttons, max_buttons=2)
            for f in range(start, start + dur):
                out[f] = _emit(parse_nes_line(out[f]) | combo)
        else:
            # Console-legal 1-frame opposite-direction reversal burst (no simultaneous L+R / U+D).
            for k, f in enumerate(range(start, start + dur)):
                dir_b = (l_bit if k % 2 == 0 else r_bit) if (l_bit and r_bit) else (u_bit if k % 2 == 0 else d_bit)
                out[f] = _emit((parse_nes_line(out[f]) & ~0xF0) | dir_b)
    elif op == "dpcm_parity":
        out = mutate_dpcm_parity_alignment(out, rng, allowed_buttons=allowed_buttons, allow_socd=allow_socd)
    elif op == "subpixel_zip_osc":
        out = mutate_subpixel_zip_osc(out, rng, allowed_buttons=allowed_buttons, allow_socd=allow_socd)
    elif op == "lag_pause_buffer":
        out = mutate_lag_pause_buffer(out, rng, allowed_buttons=allowed_buttons, allow_socd=allow_socd)
    else:  # oob_index_push
        b_or_a = allowed_buttons & 0x03
        d_bit = _random_button_mask(rng, allowed_buttons & 0xF0, max_buttons=1)
        start = rng.randrange(0, max(1, n - 3))
        dur = rng.randint(3, min(12, n - start))
        for k, f in enumerate(range(start, start + dur)):
            pulse = b_or_a if (k % 2 == 0) else 0
            out[f] = _emit(d_bit | pulse)
    return op, out
