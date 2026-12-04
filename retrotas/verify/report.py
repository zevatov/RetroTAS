"""Pure-Python speedrunner report generator (TGA->PNG screenshots, RTA window summary, Markdown & .fm2 bundle)."""

from __future__ import annotations

import binascii
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from typing import Any, Sequence
import zlib

from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.adapters.fm2 import load_nes_movie_lines, nes_entries_to_fm2
from retrotas.timing.scenario import TGA_HEADER


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def tga_to_png(tga_path: Path, png_path: Path) -> Path:
    """Convert an uncompressed 24/32-bpp Chimera TGA screenshot into a standard RGBA PNG without Pillow."""
    raw = tga_path.read_bytes()
    if len(raw) < TGA_HEADER.size:
        raise ValueError(f"TGA too small: {tga_path}")
    id_len, cm, kind, _, _, _, _, _, w, h, bpp, flags = TGA_HEADER.unpack_from(raw)
    if cm != 0 or kind != 2 or w <= 0 or h <= 0 or bpp not in (24, 32):
        raise ValueError(f"Unsupported TGA format (kind={kind}, bpp={bpp}) in {tga_path}")
    bpp_bytes = bpp // 8
    pix_off = TGA_HEADER.size + id_len
    need = pix_off + w * h * bpp_bytes
    if len(raw) < need:
        raise ValueError(f"Truncated TGA pixel payload ({len(raw)} < {need}): {tga_path}")

    top_down = bool(flags & 0x20)
    rows = bytearray()
    for y in range(h):
        src_y = y if top_down else (h - 1 - y)
        row_start = pix_off + src_y * w * bpp_bytes
        rows.append(0)  # PNG filter type 0 (None)
        if bpp_bytes == 4:
            for x in range(w):
                off = row_start + x * 4
                b, g, r, a = raw[off], raw[off + 1], raw[off + 2], raw[off + 3]
                rows.extend((r, g, b, a))
        else:
            for x in range(w):
                off = row_start + x * 3
                b, g, r = raw[off], raw[off + 1], raw[off + 2]
                rows.extend((r, g, b, 255))

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)  # 8-bit RGBA
    idat = zlib.compress(bytes(rows), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    png_path.parent.mkdir(parents=True, exist_ok=True)
    png_path.write_bytes(png_bytes)
    return png_path


def capture_movie_frames_png(
    adapter: ChimeraAdapter,
    movie_lines: Sequence[str],
    frame_map: dict[str, int],
    out_dir: Path,
) -> dict[str, Path]:
    """Capture named frame PNG screenshots (`before`, `trigger`, `after`, etc.) in one `chimera-run` call."""
    out_dir.mkdir(parents=True, exist_ok=True)
    input_rows = [l for l in movie_lines if l.startswith("|")]
    if not input_rows or not frame_map:
        return {}
    max_idx = len(input_rows) - 1
    clamped = {name: max(0, min(max_idx, int(idx))) for name, idx in frame_map.items()}
    with TemporaryDirectory(prefix="retrotas-report-shots-") as work:
        wpath = Path(work)
        _, proj = adapter.create_project(list(movie_lines), wpath, "report_shots")
        tga_map = {name: wpath / f"{name}.tga" for name in clamped}
        args: list[str | Path] = ["--project", proj, adapter.core, "--files", adapter.game.parent]
        for name, frame_idx in clamped.items():
            args.extend(["--screenshot", f"{frame_idx}={tga_map[name]}"])
        adapter.run_cli(args, cwd=wpath)
        out_pngs: dict[str, Path] = {}
        for name, tga_p in tga_map.items():
            if tga_p.exists():
                out_pngs[name] = tga_to_png(tga_p, out_dir / f"{name}.png")
        return out_pngs


def _infer_movie_lines(
    result: dict[str, Any],
    *,
    fm2_path: Path | None,
    fallback_lines: Sequence[str] | None,
) -> list[str]:
    if fm2_path is not None and fm2_path.exists():
        loaded = load_nes_movie_lines(fm2_path, allow_socd=bool(result.get("socd_used", False)))
        if any(l.startswith("|") for l in loaded):
            return loaded
    for d in result.get("discoveries", []):
        if isinstance(d, dict) and d.get("trigger_inputs"):
            trig = [str(x) for x in d["trigger_inputs"]]
            if any(x.startswith("|") for x in trig):
                return trig
    if fallback_lines:
        return list(fallback_lines)
    return []


def _pick_report_frames(result: dict[str, Any], total_input_frames: int) -> tuple[int, int, int, str]:
    """Choose `(before_frame, trigger_frame, after_frame, trigger_reason)` for PNG snapshots."""
    if total_input_frames <= 1:
        return 0, 0, 0, "start_frame"

    trigger_f: int | None = None
    reason = "campaign_highlight"

    anomalies = result.get("go_explore_verified_anomalies") or []
    if isinstance(anomalies, list) and anomalies:
        first_a = anomalies[0]
        if isinstance(first_a, dict) and isinstance(first_a.get("frame"), int):
            trigger_f = int(first_a["frame"])
            reason = str(first_a.get("kind") or "go_explore_anomaly")

    if trigger_f is None:
        ar_log = result.get("autoresearch_log") or []
        kept_rows = [r for r in ar_log if isinstance(r, dict) and r.get("kept")]
        if kept_rows and isinstance(kept_rows[0].get("frame_start"), int):
            trigger_f = int(kept_rows[0]["frame_start"])
            reason = f"autoresearch_skip (+{kept_rows[0].get('timesave', 0)}f)"

    if trigger_f is None and isinstance(result.get("level_clear_frame"), int):
        trigger_f = int(result["level_clear_frame"])
        reason = "level_clear"

    if trigger_f is None:
        discs = result.get("discoveries") or []
        for d in discs:
            if isinstance(d, dict) and d.get("tier") != "FILTERED_NOISE":
                rta = d.get("rta_window")
                if isinstance(rta, dict) and isinstance(rta.get("center_frame"), int):
                    trigger_f = int(rta["center_frame"])
                    reason = str(d.get("title") or "discovery")
                    break

    if trigger_f is None:
        intro_f = int(result.get("intro_frames", 0) or 0)
        trigger_f = min(total_input_frames - 1, max(0, intro_f + (total_input_frames - intro_f) // 2))

    trigger_f = max(0, min(total_input_frames - 1, trigger_f))
    before_f = max(0, trigger_f - 8)
    after_f = min(total_input_frames - 1, trigger_f + 12)
    return before_f, trigger_f, after_f, reason


def write_speedrunner_report(
    adapter: ChimeraAdapter,
    result: dict[str, Any],
    report_dir: Path,
    *,
    fm2_path: Path | None = None,
    fallback_movie_lines: Sequence[str] | None = None,
    title: str | None = None,
) -> Path:
    """Generate speedrunner-ready Markdown report, `before`/`trigger`/`after` PNG frames, `.fm2` & `summary.json`."""
    report_dir.mkdir(parents=True, exist_ok=True)
    src_fm2 = fm2_path or (Path(result["fm2_path"]) if result.get("fm2_path") else None)
    movie_lines = _infer_movie_lines(result, fm2_path=src_fm2, fallback_lines=fallback_movie_lines)
    input_rows = [l for l in movie_lines if l.startswith("|")]

    local_fm2 = report_dir / f"{adapter.game.stem}_route.fm2"
    if src_fm2 is not None and src_fm2.exists():
        if src_fm2.resolve() != local_fm2.resolve():
            local_fm2.write_text(src_fm2.read_text(encoding="utf-8"), encoding="utf-8")
    elif input_rows:
        fm2_txt, _ = nes_entries_to_fm2(
            input_rows,
            rom_name=adapter.game.name,
            allow_socd=bool(result.get("socd_used", False)),
        )
        local_fm2.write_text(fm2_txt, encoding="utf-8")

    before_f, trigger_f, after_f, trig_reason = _pick_report_frames(result, len(input_rows))
    shots: dict[str, Path] = {}
    if input_rows:
        shots = capture_movie_frames_png(
            adapter,
            movie_lines,
            {"before": before_f, "trigger": trigger_f, "after": after_f},
            report_dir,
        )

    cold_ver = result.get("full_cold_verified")
    cold_det = str(result.get("full_cold_detail") or "")
    socd_used = bool(result.get("socd_used", False))
    mesen_chk = result.get("cycle_accurate_check") or {}

    rta_lo = before_f
    rta_hi = after_f
    discs = result.get("discoveries") or []
    for d in discs:
        if isinstance(d, dict) and isinstance(d.get("rta_window"), dict):
            rw = d["rta_window"]
            if isinstance(rw.get("start_frame"), int) and isinstance(rw.get("end_frame"), int):
                rta_lo = int(rw["start_frame"])
                rta_hi = int(rw["end_frame"])
                break

    loop_trim = int(result.get("autopilot_loop_trim_frames", 0) or 0)
    route_ts = int(result.get("level_route_timesave_frames", 0) or 0)
    ar_ts = int(result.get("autoresearch_timesave_frames", 0) or 0)
    baseline_src = str(result.get("baseline_source") or "hunt")
    lc_det = bool(result.get("level_clear_detected", False))
    lc_frame = result.get("level_clear_frame")

    ram_map = result.get("ram_map") or {}
    lines: list[str] = [
        f"# {title or f'RetroTAS Report: {adapter.game.name}'}",
        "",
        "## Summary",
        f"- **ROM**: `{adapter.game.name}`",
        f"- **Baseline source**: `{baseline_src}` (level_clear_detected=`{lc_det}`, clear_frame=`{lc_frame}`)",
        f"- **Total movie frames**: `{len(input_rows)}`",
        f"- **Trigger highlight**: `{trig_reason}` around frame `{trigger_f}` (RTA window `{rta_lo}..{rta_hi}`)",
        f"- **Cold replay**: `{'PASS' if cold_ver else ('FAIL' if cold_ver is False else 'n/a')}` (`{cold_det or 'not_run'}`)",
        f"- **Hardware-legal inputs (`socd_used`)**: `{socd_used}`",
        f"- **Mesen2 cross-check**: `available={mesen_chk.get('available')}` `passed={mesen_chk.get('passed')}` ({mesen_chk.get('detail', 'n/a')})",
        "",
        "## Timesave Breakdown",
        "| Metric | Frames | Notes |",
        "| --- | ---: | --- |",
        f"| `autopilot_loop_trim_frames` | {loop_trim} | AutoPILOT blind-loop / idle trimming (not WR gain) |",
        f"| `level_route_timesave_frames` | {route_ts} | Against cleared stage or `--baseline-fm2` route |",
        f"| `autoresearch_timesave_frames` | {ar_ts} | Total kept frames across AutoResearch segments |",
        "",
    ]

    if shots:
        lines.extend(
            [
                "## Visual Frames",
                "| Stage | Frame | Image |",
                "| --- | ---: | --- |",
            ]
        )
        for key, frm in (("before", before_f), ("trigger", trigger_f), ("after", after_f)):
            if key in shots:
                lines.append(f"| `{key}` | {frm} | `{shots[key].name}` |")
        lines.append("")
        for key in ("before", "trigger", "after"):
            if key in shots:
                lines.append(f"### {key.capitalize()} (frame {before_f if key == 'before' else (trigger_f if key == 'trigger' else after_f)})")
                lines.append(f"![{key}]({shots[key].name})")
                lines.append("")

    if local_fm2.exists():
        lines.extend(
            [
                "## Reproducible Inputs",
                f"- **FCEUX `.fm2` file**: `{local_fm2.name}` (`{len(input_rows)}` frames)",
                f"- **RTA input window preview (`{max(0, trigger_f - 3)}..{min(max(0, len(input_rows) - 1), trigger_f + 3)}`)**:",
                "```text",
            ]
        )
        for fi in range(max(0, trigger_f - 3), min(len(input_rows), trigger_f + 4)):
            marker = " <-- trigger" if fi == trigger_f else ""
            lines.append(f"{fi:05d}: {input_rows[fi]}{marker}")
        lines.extend(["```", ""])

    if ram_map:
        lines.extend(
            [
                "## Auto-Discovered RAM Map",
                f"- `controller_addr`: `{ram_map.get('controller_addr')}`",
                f"- `player_x_addr`: `{ram_map.get('player_x_addr')}` (hi: `{ram_map.get('player_x_hi_addr')}`)",
                f"- `player_y_addr`: `{ram_map.get('player_y_addr')}`",
                f"- `room_addrs`: `{ram_map.get('room_addrs_hex', ram_map.get('room_addrs'))}`",
                "",
            ]
        )

    anoms = result.get("go_explore_verified_anomalies") or []
    concolics = result.get("concolic_flips") or []
    if anoms or concolics:
        lines.append("## Verified Findings & Concolic Z3 Flips")
        for a in anoms[:10]:
            if isinstance(a, dict):
                lines.append(
                    f"- **Anomaly**: `{a.get('kind')}` @ frame `{a.get('frame')}` "
                    f"(world_x=`{a.get('world_x')}`, cold=`{a.get('cold_verified')}`)"
                )
        for cf in concolics[:6]:
            if isinstance(cf, dict):
                lines.append(
                    f"- **Concolic `{cf.get('anchor')}`**: solved=`{cf.get('solved')}` "
                    f"`{cf.get('branch_pc')}->{cf.get('alt_pc')}` h=`{cf.get('horizon_frames')}`f "
                    f"cold=`{cf.get('cold_verified')}`"
                )
        lines.append("")

    report_md = report_dir / "report.md"
    report_md.write_text("\n".join(lines), encoding="utf-8")
    summary_json = report_dir / "summary.json"
    summary_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return report_md
