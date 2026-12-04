"""retrotas-mcp: Local MCP server exposing RetroTAS fuzzing, RAM/6502 analysis, probes, amplification, and verification."""

from __future__ import annotations

from dataclasses import asdict
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
import uuid

from mcp.server.fastmcp import FastMCP

from retrotas.adapters.base import CpuStep, ProbeWatch
from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, decode_oam
from retrotas.adapters.fm2 import load_nes_movie_lines
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.disasm6502 import (
    AllBankDisassembly,
    DisassemblyReport,
    disassemble_all_banks,
    disassemble_nes_bus,
    disassemble_prg,
)
from retrotas.analysis.ram_tracker import (
    RamProfile,
    auto_discover_nes_ram as _auto_discover_nes_ram,
    auto_reach_gameplay as _auto_reach_gameplay,
    diff_bytes,
    profile_ram_timeline,
)
from retrotas.analysis.seam_frontier import (
    find_celeste_seam_targets as _find_celeste_seam_targets,
    find_nes_seam_targets as _find_nes_seam_targets,
)
from retrotas.analysis.static_flaws import (
    analyze_taint_flows as _analyze_taint_flows,
    find_code_for_ram as _find_code_for_ram,
    scan_c_source_flaws as _scan_c_source_flaws,
    scan_static_flaws as _scan_static_flaws,
)
from retrotas.fuzz.amplifier import amplify_nes_finding
from retrotas.fuzz.autopilot import (
    ControllerConfig,
    run_nes_controller as _run_nes_controller_impl,
)
from retrotas.fuzz.findings import FindingGraph
from retrotas.fuzz.fuzzer import CelesteFuzzer, ChimeraFuzzConfig, ChimeraFuzzer
from retrotas.fuzz.hunter import (
    AutonomousHuntConfig,
    HuntConfig,
    PlaythroughHuntConfig,
    hunt_autonomous_nes as _hunt_autonomous_nes,
    hunt_nes_flaws as _hunt_nes_flaws,
    hunt_playthrough_nes as _hunt_playthrough_nes,
)
from retrotas.fuzz.mutators import NES_BUTTON_CHARS
from retrotas.fuzz.navigator import (
    CelesteNavConfig,
    NesNavConfig,
    reach_celeste_target as _reach_celeste_target,
    reach_nes_target as _reach_nes_target,
)
from retrotas.probes.detectors import DetectorConfig, DetectorSuite, InvariantRule
from retrotas.probes.library import ProbeLibrary, ProbeSpec, calibrate_probe
from retrotas.probes.oracles import (
    evaluate_ace_nes as _evaluate_ace_nes,
    evaluate_wr_celeste as _evaluate_wr_celeste,
    evaluate_wr_nes as _evaluate_wr_nes,
)
from retrotas.paths import resolve_retrotas_root
from retrotas.timing.scenario import ScenarioConfig, run_scenario
from retrotas.verify.mesen_cross_check import verify_nes_with_mesen2
from retrotas.verify.report import tga_to_png, write_speedrunner_report
from retrotas.verify.verifier import verify_celeste_cold, verify_chimera_cold

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
ROOT = resolve_retrotas_root()
PROBE_DIR = ROOT / "results/probes"


class _NesSession:
    def __init__(
        self,
        session_id: str,
        adapter: ChimeraAdapter,
        checkpoint: Checkpoint,
        baseline_entries: list[str],
        ram_profile: RamProfile,
        baseline_final_ram: bytes,
        coverage: CoverageTracker,
        disasm: DisassemblyReport,
        baseline_trace: list[CpuStep] | None = None,
    ) -> None:
        self.session_id = session_id
        self.adapter = adapter
        self.checkpoint = checkpoint
        self.baseline_entries = baseline_entries
        self.ram_profile = ram_profile
        self.baseline_final_ram = baseline_final_ram
        self.coverage = coverage
        self.disasm = disasm
        self.baseline_trace = list(baseline_trace or [])
        self.all_banks: AllBankDisassembly | None = None
        self.graph = FindingGraph()

    def get_all_banks(self) -> AllBankDisassembly:
        if self.all_banks is None:
            self.all_banks = disassemble_all_banks(
                self.checkpoint.prg_rom,
                visited_steps=self.baseline_trace,
                mapper_id=self.checkpoint.mapper_id,
                ines_header=self.checkpoint.ines_header or None,
            )
        return self.all_banks


class _CelesteSession:
    def __init__(
        self,
        session_id: str,
        adapter: CelesteAdapter,
        prefix_inputs: list[int],
        checkpoint_state: bytes,
        horizon: int,
        start_level: int | None = None,
    ) -> None:
        self.session_id = session_id
        self.adapter = adapter
        self.prefix_inputs = prefix_inputs
        self.checkpoint_state = checkpoint_state
        self.horizon = horizon
        self.start_level = start_level


_NES_SESSIONS: dict[str, _NesSession] = {}
_CELESTE_SESSIONS: dict[str, _CelesteSession] = {}
_PROBE_LIB = ProbeLibrary(PROBE_DIR)

mcp = FastMCP(
    name="retrotas-mcp",
    instructions=(
        "RetroTAS Game Glitch Hunter & Timing Lab. "
        "Provides sandboxed emulator checkpoints, RAM profiling, 6502 disassembly, "
        "calibrated probes, savestate fuzzing, finding amplification, and 10/10 cold verification."
    ),
)


def _button_mask_from_chars(chars: str) -> int:
    mask = 0
    for i, ch in enumerate(NES_BUTTON_CHARS):
        if ch in chars:
            mask |= 1 << i
    return mask


def _resolve_workspace_or_allowed(path_str: str) -> Path:
    p = Path(path_str).expanduser().resolve()
    allowed_roots = [
        PACKAGE_ROOT.resolve(),
        resolve_retrotas_root().resolve(),
        Path.cwd().resolve(),
        (Path.home() / "Downloads").resolve(),
    ]
    extra_raw = os.environ.get("RETROTAS_MCP_ALLOWED_ROOTS", "").strip()
    if extra_raw:
        for part in extra_raw.split(os.pathsep):
            part_clean = part.strip()
            if part_clean:
                allowed_roots.append(Path(part_clean).expanduser().resolve())
    if not any(p == root or root in p.parents for root in allowed_roots):
        raise ValueError(f"path outside allowed sandbox roots ({allowed_roots[1]}, ~/Downloads): {p}")
    return p


@mcp.tool()
def open_nes_session(
    game_path: str,
    movie_path: str | None = None,
    checkpoint_frame: int = 0,
    horizon_frames: int = 40,
) -> dict[str, Any]:
    """Open a deterministic NES checkpoint (or auto-skip intro if movie_path is None), profile RAM, and collect baseline 6502 coverage."""
    game = _resolve_workspace_or_allowed(game_path)
    adapter = ChimeraAdapter(game)
    if movie_path is not None:
        movie = _resolve_workspace_or_allowed(movie_path)
        lines = load_nes_movie_lines(movie, allow_socd=False)
    else:
        checkpoint_frame, lines = _auto_reach_gameplay(adapter)
    input_rows = [l for l in lines if l.startswith("|")]
    suffix = input_rows[checkpoint_frame : checkpoint_frame + horizon_frames]
    if not suffix:
        width = len(input_rows[0]) if input_rows else 10
        suffix = ["|" + "." * (width - 2) + "|"] * horizon_frames

    ckpt = adapter.create_checkpoint(lines, checkpoint_frame)
    ram_tl = adapter.capture_full_ram_timeline(ckpt, suffix)
    profile = profile_ram_timeline(ram_tl)
    final_ram, base_trace, _ = adapter.inspect_sequence(ckpt, suffix, trace_frames=min(len(suffix), 60))
    cov = CoverageTracker()
    cov.ingest_baseline(base_trace)
    disasm = disassemble_prg(ckpt.prg_rom, visited_steps=base_trace)

    sid = f"nes_{uuid.uuid4().hex[:8]}"
    _NES_SESSIONS[sid] = _NesSession(
        session_id=sid,
        adapter=adapter,
        checkpoint=ckpt,
        baseline_entries=suffix,
        ram_profile=profile,
        baseline_final_ram=final_ram,
        coverage=cov,
        disasm=disasm,
        baseline_trace=base_trace,
    )
    return {
        "session_id": sid,
        "checkpoint_frame": checkpoint_frame,
        "horizon_frames": len(suffix),
        "vectors": {k: f"0x{v:04X}" for k, v in disasm.vectors.items()},
        "mapping_note": disasm.mapping_note,
        "baseline_visited_pcs": len(cov.visited_pcs),
        "disasm_instructions": len(disasm.instructions),
        "hazard_sites": len(disasm.hazard_sites),
        "ram_profile": profile.summary_dict(),
        "suggested_watches": [w.name for w in profile.suggest_watches(32)],
    }


@mcp.tool()
def disassemble_6502(
    session_id: str,
    start_address: int | None = None,
    max_instructions: int = 160,
    only_unvisited: bool = False,
    bank_index: int | None = None,
) -> dict[str, Any]:
    """Return bank-resolved 6502 disassembly (or a specific PRG bank) annotated with visited (*) and hazard tags."""
    sess = _NES_SESSIONS[session_id]
    if bank_index is not None:
        ab = sess.get_all_banks()
        if not (0 <= bank_index < ab.num_banks):
            raise ValueError(f"bank_index {bank_index} out of range [0, {ab.num_banks - 1}]")
        bank = ab.banks[bank_index]
        if start_address is not None:
            raw_chunk = sess.checkpoint.prg_rom[bank_index * ab.bank_size : (bank_index + 1) * ab.bank_size]
            if bank.cpu_base <= start_address < bank.cpu_base + len(raw_chunk):
                offset = start_address - bank.cpu_base
                insns = disassemble_nes_bus(raw_chunk[offset : offset + max_instructions * 3], start_address, max_instructions)
            else:
                insns = []
        else:
            insns = bank.instructions
        base_addr = bank.cpu_base
        mapping_note = f"bank={bank_index}/{ab.num_banks} base=${bank.cpu_base:04X} (cfg={bank.cfg_count}, island={bank.island_count})"
    elif start_address is not None and start_address >= sess.disasm.base_address:
        prg = sess.checkpoint.prg_rom
        if len(prg) <= 32768:
            active_rom, active_base = prg, sess.disasm.base_address
        else:
            bsize = 16384
            lo = prg[sess.disasm.active_lo_idx * bsize : (sess.disasm.active_lo_idx + 1) * bsize]
            hi = prg[sess.disasm.active_hi_idx * bsize : (sess.disasm.active_hi_idx + 1) * bsize]
            active_rom, active_base = lo + hi, 0x8000
        if start_address >= active_base:
            offset = start_address - active_base
            insns = disassemble_nes_bus(active_rom[offset : offset + max_instructions * 3], start_address, max_instructions)
        else:
            insns = []
        base_addr = sess.disasm.base_address
        mapping_note = sess.disasm.mapping_note
    else:
        insns = sess.disasm.instructions
        base_addr = sess.disasm.base_address
        mapping_note = sess.disasm.mapping_note

    if only_unvisited:
        insns = [i for i in insns if i.address not in sess.coverage.visited_pcs]
    lines = [i.format_line(visited=(i.address in sess.coverage.visited_pcs)) for i in insns[:max_instructions]]
    return {
        "base_address": f"0x{base_addr:04X}",
        "mapping_note": mapping_note,
        "vectors": {k: f"0x{v:04X}" for k, v in sess.disasm.vectors.items()},
        "count": len(lines),
        "listing": "\n".join(lines),
    }


@mcp.tool()
def find_hazards_and_xrefs(session_id: str, ram_address: int | None = None) -> dict[str, Any]:
    """List flagged 6502 hazard instructions (indirect JMP, indexed writes, stack ops) and RAM cross-references."""
    sess = _NES_SESSIONS[session_id]
    hazards = [
        {
            "pc": f"0x{i.address:04X}",
            "insn": f"{i.mnemonic} {i.operand_text}".strip(),
            "tags": list(i.hazard_tags),
            "visited": i.address in sess.coverage.visited_pcs,
        }
        for i in sess.disasm.hazard_sites[:100]
    ]
    xrefs: list[str] = []
    if ram_address is not None:
        xrefs = [f"0x{pc:04X}" for pc in sess.disasm.memory_xrefs.get(ram_address, [])]
    return {"hazards": hazards, "xrefs_for_ram": xrefs}


@mcp.tool()
def find_code_for_ram(
    session_id: str,
    ram_address: int,
    access_kind: str = "all",
    bank_index: int | None = None,
    include_indexed_base: bool = True,
    limit: int = 40,
) -> dict[str, Any]:
    """Search ALL 16KB PRG ROM banks for instructions reading, writing, RMW-modifying, or comparing `ram_address`."""
    sess = _NES_SESSIONS[session_id]
    ab = sess.get_all_banks()
    refs = _find_code_for_ram(
        ab,
        ram_address,
        access_kind=access_kind,
        bank_index=bank_index,
        include_indexed_base=include_indexed_base,
        limit=limit,
    )
    return {
        "ram_address": f"0x{ram_address:04X}",
        "banks_searched": ab.num_banks if bank_index is None else 1,
        "matches_count": len(refs),
        "matches": [r.to_dict() for r in refs],
    }


@mcp.tool()
def scan_static_flaws(
    session_id: str,
    bank_index: int | None = None,
    oracle_filter: str = "all",
    include_islands: bool = True,
    use_z3: bool = False,
    filter_noise: bool = True,
    max_findings: int = 60,
) -> dict[str, Any]:
    """Scan all PRG banks for WR, ACE, and v3 logic flaws with taint-graph links and jump-table recovery."""
    sess = _NES_SESSIONS[session_id]
    ab = sess.get_all_banks()
    flaws = _scan_static_flaws(
        ab,
        bank_index=bank_index,
        oracle_filter=oracle_filter,
        include_islands=include_islands,
        max_findings=max_findings,
        use_z3=use_z3,
        filter_noise=filter_noise,
    )
    taint = _analyze_taint_flows(ab, max_flows=30)
    by_kind: dict[str, int] = {}
    for f in flaws:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
    return {
        "mapper_id": ab.mapper_id,
        "bank_size": ab.bank_size,
        "num_banks": ab.num_banks,
        "pointer_tables": [t.to_dict() for t in ab.pointer_tables],
        "taint_flows_sample": [tf.to_dict() for tf in taint[:15]],
        "total_decoded_instructions": sum(len(b.instructions) for b in ab.banks),
        "total_cfg_instructions": sum(b.cfg_count for b in ab.banks),
        "flaws_returned": len(flaws),
        "counts_by_kind": by_kind,
        "flaws": [f.to_dict() for f in flaws],
    }


@mcp.tool()
def scan_celeste_source_flaws() -> dict[str, Any]:
    """Scan local ccleste C source for speedrun glitch patterns (platform wrap teleport, directional spikes, float cast)."""
    c_path = ROOT / ".build/ccleste-src/celeste.c"
    if not c_path.exists():
        return {"found": 0, "error": f"source missing: {c_path}"}
    flaws = _scan_c_source_flaws(c_path)
    return {"source": str(c_path), "found": len(flaws), "flaws": flaws}


@mcp.tool()
def register_and_calibrate_probe(
    session_id: str,
    probe_name: str,
    description: str,
    watch_addresses: list[int],
    invariants: list[dict[str, Any]],
    bug_entries: list[str],
    normal_entries: list[str] | None = None,
) -> dict[str, Any]:
    """Create a ProbeSpec, verify it fires on `bug_entries` and stays silent on normal play, and store it."""
    sess = _NES_SESSIONS[session_id]
    watches = [ProbeWatch(name=f"ram_{a:04x}", domain="RAM", address=a, width=1) for a in watch_addresses[:32]]
    rules = [InvariantRule(**r) for r in invariants]
    probe = ProbeSpec(name=probe_name, description=description, watches=watches, invariants=rules)

    norm_seq = normal_entries if normal_entries is not None else sess.baseline_entries
    with sess.adapter.spawn_pool(sess.checkpoint, workers=1) as pool:
        norm_out = pool.run_trial(0, norm_seq, watches, each_frame=True)
        bug_out = pool.run_trial(1, bug_entries, watches, each_frame=True)

    norm_ram, norm_trace, _ = sess.adapter.inspect_sequence(sess.checkpoint, norm_seq)
    bug_ram, bug_trace, _ = sess.adapter.inspect_sequence(sess.checkpoint, bug_entries)
    norm_cov = sess.coverage.evaluate_candidate(norm_trace)
    bug_cov = sess.coverage.evaluate_candidate(bug_trace)

    cal = calibrate_probe(
        probe,
        ram_profile=sess.ram_profile,
        baseline_ram=norm_ram,
        normal_watch_timeline=norm_out.watches_per_frame,
        bug_ram=bug_ram,
        bug_watch_timeline=bug_out.watches_per_frame,
        normal_coverage=norm_cov,
        bug_coverage=bug_cov,
    )
    if cal.passed:
        _PROBE_LIB.save(probe)
    return {
        "passed": cal.passed,
        "detail": cal.detail,
        "positive_events": [e.description for e in cal.positive_events],
        "negative_events": [e.description for e in cal.negative_events],
    }


@mcp.tool()
def fuzz_from_checkpoint(
    session_id: str,
    trials: int = 120,
    workers: int = 4,
    seed: int = 42,
    allowed_buttons: str = "ABsSUDLR",
    extra_watch_addresses: list[int] | None = None,
    probe_name: str | None = None,
) -> dict[str, Any]:
    """Run parallel savestate fuzzing from checkpoint, inspect top anomalies, and update the FindingGraph."""
    sess = _NES_SESSIONS[session_id]
    watches = sess.ram_profile.suggest_watches(32, extra_addresses=extra_watch_addresses)
    invs: list[InvariantRule] = []
    if probe_name:
        probe = _PROBE_LIB.load(probe_name)
        invs = probe.invariants
        seen = {w.address for w in watches}
        for w in probe.watches:
            if w.address not in seen and len(watches) < 32:
                watches.append(w)
                seen.add(w.address)

    suite = DetectorSuite(config=DetectorConfig(), invariants=invs)
    fuzzer = ChimeraFuzzer(
        sess.adapter,
        sess.checkpoint,
        sess.baseline_entries,
        sess.ram_profile,
        watches=watches,
        detector_suite=suite,
        coverage_tracker=sess.coverage,
    )
    hits, stats = fuzzer.run(
        ChimeraFuzzConfig(
            trials=trials,
            workers=workers,
            seed=seed,
            allowed_buttons=_button_mask_from_chars(allowed_buttons),
        )
    )
    summarized: list[dict[str, Any]] = []
    for h in hits:
        if h.anomalies and h.final_ram is not None:
            fp = sess.graph.fingerprint_ram(
                h.final_ram, extra=str(h.coverage.non_rom_pcs if h.coverage else [])
            )
            kind = "ace" if (h.coverage and h.coverage.non_rom_pcs) else "anomaly"
            node = FindingNode_from_hit(h, sess.checkpoint.frame, fp, kind)
            sess.graph.add_node(node)
        summarized.append(
            {
                "trial_id": h.trial_id,
                "anomalies": [{"kind": a.kind, "severity": a.severity, "desc": a.description} for a in h.anomalies],
                "ram_diffs_count": len(h.ram_diffs_vs_baseline),
                "top_ram_diffs": [
                    f"${d.address:04X}:{d.before}->{d.after}" for d in h.ram_diffs_vs_baseline[:10]
                ],
                "new_prg_pcs": len(h.coverage.new_prg_pcs) if h.coverage else 0,
                "non_rom_pcs": [f"0x{pc:04X}" for pc in h.coverage.non_rom_pcs] if h.coverage else [],
                "entries": h.entries,
            }
        )
    return {"stats": stats, "hits": summarized[:10], "graph_nodes": len(sess.graph.nodes)}


def FindingNode_from_hit(h: Any, ckpt_frame: int, fp: str, kind: str) -> Any:
    from retrotas.fuzz.findings import FindingNode

    return FindingNode(
        node_id=f"n_{fp[:8]}",
        title=h.anomalies[0].kind if h.anomalies else "novel_state",
        kind=kind,
        state_fingerprint=fp,
        controlled_primitives=[f"${d.address:04X}:{d.before}->{d.after}" for d in h.ram_diffs_vs_baseline[:10]],
        checkpoint_frame=ckpt_frame,
        suffix_entries=h.entries,
        evidence={"anomalies": [asdict(a) for a in h.anomalies]},
    )


@mcp.tool()
def inspect_hit(session_id: str, entries: list[str], trace_frames: int = 60) -> dict[str, Any]:
    """Deep-inspect one candidate input suffix: full RAM diffs, 6502 registers, coverage, and CPU trace."""
    sess = _NES_SESSIONS[session_id]
    ram, trace, regs = sess.adapter.inspect_sequence(sess.checkpoint, entries, trace_frames=trace_frames)
    diffs = diff_bytes(sess.baseline_final_ram, ram)
    cov = sess.coverage.evaluate_candidate(trace)
    return {
        "registers": {k: f"0x{v:04X}" for k, v in regs.items()},
        "ram_diffs": [{"addr": f"0x{d.address:04X}", "before": d.before, "after": d.after} for d in diffs[:64]],
        "new_prg_pcs": [f"0x{pc:04X}" for pc in cov.new_prg_pcs[:32]],
        "non_rom_pcs": [f"0x{pc:04X}" for pc in cov.non_rom_pcs],
        "trace_sample": [
            f"f{s.frame} PC=${s.pc:04X} OP=${s.opcode:02X} A={s.a:02X} X={s.x:02X} Y={s.y:02X} SP={s.sp:02X}"
            for s in trace[:30]
        ],
    }


@mcp.tool()
def amplify_finding(
    session_id: str,
    seed_entries: list[str],
    target_ram_address: int | None = None,
    generations: int = 3,
    trials_per_gen: int = 40,
) -> dict[str, Any]:
    """Escalate an initial anomaly toward deeper memory corruption or non-ROM PC (ACE) execution."""
    sess = _NES_SESSIONS[session_id]
    watch = (
        ProbeWatch(name=f"ram_{target_ram_address:04x}", domain="RAM", address=target_ram_address, width=1)
        if target_ram_address is not None
        else None
    )
    res = amplify_nes_finding(
        sess.adapter,
        sess.checkpoint,
        seed_entries,
        sess.baseline_entries,
        sess.ram_profile,
        sess.coverage,
        sess.graph,
        target_watch=watch,
        generations=generations,
        trials_per_gen=trials_per_gen,
    )
    best = sess.graph.nodes[res.best_node_id]
    return {
        "root_node_id": res.root_node_id,
        "best_node_id": res.best_node_id,
        "chain_depth": res.chain_depth,
        "escalated_to_ace": res.escalated_to_ace,
        "trials_executed": res.trials_executed,
        "best_node": asdict(best),
    }


@mcp.tool()
def verify_cold_replay(
    session_id: str,
    suffix_entries: list[str],
    runs: int = 10,
    export_dir: str | None = None,
) -> dict[str, Any]:
    """Verify full movie (prefix + suffix) from frame 0 in `runs` fresh processes with zero savestates."""
    sess = _NES_SESSIONS[session_id]
    full_movie = sess.checkpoint.movie_prefix + suffix_entries
    exp = _resolve_workspace_or_allowed(export_dir) if export_dir else None
    ver = verify_chimera_cold(
        sess.adapter,
        full_movie,
        runs=runs,
        trace_tail_frames=min(len(suffix_entries), 30),
        export_dir=exp,
    )
    return {
        "passed": ver.passed,
        "runs": ver.runs,
        "detail": ver.detail,
        "non_rom_pcs_observed": [f"0x{pc:04X}" for pc in ver.cpu_pcs if pc < 0x8000],
    }


@mcp.tool()
def get_finding_graph(session_id: str) -> dict[str, Any]:
    """Return the deduplicated FindingGraph (nodes + amplification edges) for the session."""
    return _NES_SESSIONS[session_id].graph.to_dict()


@mcp.tool()
def open_celeste_session(
    prefix_frames: int = 289,
    settle_frames: int = 40,
    horizon: int = 30,
    level_index: int | None = None,
) -> dict[str, Any]:
    """Initialize a fast in-memory Celeste Classic (ccleste) checkpoint from TAS prefix OR directly on level_index (0..30)."""
    adapter = CelesteAdapter()
    if level_index is not None:
        prefix: list[int] = []
        adapter.reset_with_room(level_index)
    else:
        tas = adapter.load_tas_inputs()
        prefix = tas[:prefix_frames] + [0] * settle_frames
        adapter.reset_with_prefix(prefix)
    state_bytes = adapter.save_state()
    sid = f"cel_{uuid.uuid4().hex[:8]}"
    _CELESTE_SESSIONS[sid] = _CelesteSession(sid, adapter, prefix, state_bytes, horizon, start_level=level_index)
    return {
        "session_id": sid,
        "room_has_key_or_chest": adapter.room_has_key_or_chest(),
        "state": asdict(adapter.observe()),
        "tilemap": adapter.tilemap(),
    }


@mcp.tool()
def fuzz_celeste(session_id: str, trials: int = 2000, seed: int = 7, allowed_mask: int = 0x3F) -> dict[str, Any]:
    """Run in-memory savestate fuzzing on ccleste with Layer 1 spike/solid/coyote/hyper_super/wallboost/keyskip detectors."""
    sess = _CELESTE_SESSIONS[session_id]
    fuzzer = CelesteFuzzer(sess.adapter, sess.checkpoint_state, [0] * sess.horizon)
    hits, stats = fuzzer.run(trials=trials, seed=seed, allowed_mask=allowed_mask)
    return {
        "stats": stats,
        "hits": [
            {
                "trial_id": h.trial_id,
                "reasons": h.anomaly_reasons,
                "triggers": h.triggers,
                "final_state": asdict(h.final_state),
                "suffix_inputs": h.suffix_inputs,
            }
            for h in hits[:15]
        ],
    }


@mcp.tool()
def verify_celeste_cold_replay(session_id: str, suffix_inputs: list[int], runs: int = 10) -> dict[str, Any]:
    """Cold-verify a ccleste input suffix from frame 0 (or room start) across `runs` fresh processes."""
    sess = _CELESTE_SESSIONS[session_id]
    full = suffix_inputs if sess.start_level is not None else (sess.prefix_inputs + suffix_inputs)
    ok, state, digests = verify_celeste_cold(
        sess.adapter,
        full,
        runs=runs,
        start_level=sess.start_level,
    )
    return {"passed": ok, "runs": runs, "start_level": sess.start_level, "digests": digests, "final_state": asdict(state)}


@mcp.tool()
def scan_celeste_levels(
    start_level: int = 0,
    end_level: int = 30,
    trials_per_level: int = 800,
    horizon: int = 40,
    seed: int = 7,
) -> dict[str, Any]:
    """Blindly scan across Celeste Classic levels (0..30) and summarize discovered speedrun anomalies & cold-verified examples."""
    adapter = CelesteAdapter()
    by_reason: dict[str, list[dict[str, Any]]] = {}
    levels_scanned: list[dict[str, Any]] = []
    for lvl in range(max(0, start_level), min(30, end_level) + 1):
        adapter.reset_with_room(lvl)
        has_key = adapter.room_has_key_or_chest()
        ckpt = adapter.save_state()
        fuzzer = CelesteFuzzer(adapter, ckpt, [0] * horizon)
        hits, stats = fuzzer.run(trials=trials_per_level, seed=seed + lvl)
        reasons_found: set[str] = set()
        for h in hits:
            for r in h.anomaly_reasons:
                reasons_found.add(r)
                bucket = by_reason.setdefault(r, [])
                if len(bucket) < 3:
                    ok, st, digests = verify_celeste_cold(adapter, h.suffix_inputs, runs=3, start_level=lvl)
                    trig = h.triggers.get(r, {})
                    bucket.append(
                        {
                            "level_index": lvl,
                            "meters": (lvl + 1) * 100,
                            "verified": ok,
                            "digests": digests,
                            "trigger": trig,
                            "final_x": round(st.x, 2),
                            "final_y": round(st.y, 2),
                            "final_vx": round(st.vx, 2),
                            "final_vy": round(st.vy, 2),
                            "suffix_inputs": h.suffix_inputs,
                        }
                    )
        levels_scanned.append(
            {
                "level_index": lvl,
                "meters": (lvl + 1) * 100,
                "has_key_or_chest": has_key,
                "anomaly_hits": stats["anomaly_hits"],
                "reasons": sorted(reasons_found),
            }
        )
    return {
        "levels_scanned": len(levels_scanned),
        "anomaly_categories": {k: len(v) for k, v in by_reason.items()},
        "examples_by_category": by_reason,
        "per_level": levels_scanned,
    }


def _branch_nes_session(sess: _NesSession, entries: list[str], *, new_horizon: int = 40) -> str:
    ckpt2 = (
        sess.adapter.advance_checkpoint(sess.checkpoint, entries)
        if entries
        else sess.adapter.create_checkpoint(sess.checkpoint.movie_prefix, sess.checkpoint.frame)
    )
    suffix = ["|........|"] * max(8, new_horizon)
    ram_tl2 = sess.adapter.capture_full_ram_timeline(ckpt2, suffix)
    prof2 = profile_ram_timeline(ram_tl2)
    base_ram2, base_trace2, _ = sess.adapter.inspect_sequence(ckpt2, suffix, trace_frames=min(len(suffix), 60))
    cov2 = CoverageTracker()
    cov2.ingest_baseline(base_trace2)
    disasm2 = disassemble_prg(ckpt2.prg_rom, visited_steps=base_trace2)
    new_sid = f"nes_{uuid.uuid4().hex[:8]}"
    _NES_SESSIONS[new_sid] = _NesSession(
        session_id=new_sid,
        adapter=sess.adapter,
        checkpoint=ckpt2,
        baseline_entries=suffix,
        ram_profile=prof2,
        baseline_final_ram=base_ram2,
        coverage=cov2,
        disasm=disasm2,
        baseline_trace=base_trace2,
    )
    return new_sid


@mcp.tool()
def step_nes_inputs(
    session_id: str,
    entries: list[str],
    watch_addresses: list[int] | None = None,
    screenshot_name: str | None = None,
    advance_checkpoint: bool = False,
    new_horizon: int = 40,
) -> dict[str, Any]:
    """Step NES inputs from checkpoint, inspect RAM trajectories/diffs, capture optional PNG screenshot, or branch a new checkpoint."""
    sess = _NES_SESSIONS[session_id]
    watches = [ProbeWatch(name=f"ram_{a:04x}", domain="RAM", address=a, width=1) for a in (watch_addresses or [])[:32]]
    per_frame: list[dict[str, int]] = []
    if watches:
        with sess.adapter.spawn_pool(sess.checkpoint, workers=1) as pool:
            out = pool.run_trial(0, entries, watches, each_frame=True)
            per_frame = out.watches_per_frame
    ram, trace, regs = sess.adapter.inspect_sequence(sess.checkpoint, entries, trace_frames=min(len(entries), 60))
    diffs = diff_bytes(sess.checkpoint.ram, ram)
    cov = sess.coverage.evaluate_candidate(trace)

    shot_path_str: str | None = None
    if screenshot_name:
        clean_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in screenshot_name)
        shot_dir = ROOT / ".build/mcp-shots"
        shot_dir.mkdir(parents=True, exist_ok=True)
        out_png = shot_dir / f"{clean_name}.png"
        full_lines = sess.checkpoint.movie_prefix + entries
        rows_total = sum(1 for l in full_lines if l.startswith("|"))
        with TemporaryDirectory(prefix="retrotas-shot-") as work:
            wpath = Path(work)
            _, proj = sess.adapter.create_project(full_lines, wpath, "shot")
            tga = wpath / "shot.tga"
            sess.adapter.run_cli(
                [
                    "--project",
                    proj,
                    sess.adapter.core,
                    "--files",
                    sess.adapter.game.parent,
                    "--screenshot",
                    f"{max(0, rows_total - 1)}={tga}",
                ],
                cwd=wpath,
            )
            tga_to_png(tga, out_png)
        shot_path_str = str(out_png)

    new_sid: str | None = None
    if advance_checkpoint:
        new_sid = _branch_nes_session(sess, entries, new_horizon=new_horizon)

    return {
        "frames_stepped": len(entries),
        "registers": {k: f"0x{v:04X}" for k, v in regs.items()},
        "ram_diffs_from_checkpoint": [{"addr": f"0x{d.address:04X}", "before": d.before, "after": d.after} for d in diffs[:48]],
        "watch_timeline_sample": per_frame[:: max(1, len(per_frame) // 16)] if per_frame else [],
        "non_rom_pcs": [f"0x{pc:04X}" for pc in cov.non_rom_pcs],
        "new_prg_pcs_count": len(cov.new_prg_pcs),
        "screenshot_png": shot_path_str,
        "new_session_id": new_sid,
    }


@mcp.tool()
def find_ram_variables(
    session_id: str,
    entries_a: list[str] | None = None,
    entries_b: list[str] | None = None,
    auto_discover: bool = False,
) -> dict[str, Any]:
    """Differential or automatic NES RAM finder (controller mirror, player X/Y, room IDs, velocity bounds, PPU stack PCs)."""
    sess = _NES_SESSIONS[session_id]
    if auto_discover or not entries_a or not entries_b:
        rmap = _auto_discover_nes_ram(
            sess.adapter,
            sess.checkpoint,
            movie_entries=sess.baseline_entries,
        )
        return {"mode": "auto_discover", "ram_map": rmap.to_dict()}
    ram_a, _, _ = sess.adapter.inspect_sequence(sess.checkpoint, entries_a, trace_frames=0)
    ram_b, _, _ = sess.adapter.inspect_sequence(sess.checkpoint, entries_b, trace_frames=0)
    base = sess.checkpoint.ram
    matches: list[dict[str, Any]] = []
    for addr in range(len(base)):
        if 0x0100 <= addr <= 0x01FF:
            continue
        va, vb, v0 = ram_a[addr], ram_b[addr], base[addr]
        if va != vb:
            matches.append(
                {
                    "addr": f"0x{addr:04X}",
                    "base": v0,
                    "after_a": va,
                    "after_b": vb,
                    "diff_a_minus_b": va - vb,
                }
            )
    matches.sort(key=lambda m: (0 if int(m["addr"], 16) < 0x100 else 1, -abs(int(m["diff_a_minus_b"]))))
    return {"mode": "differential", "differing_addresses": len(matches), "top_candidates": matches[:40]}


@mcp.tool()
def close_nes_session(session_id: str) -> dict[str, Any]:
    """Close a NES session and release its temporary savestate directory."""
    sess = _NES_SESSIONS.pop(session_id, None)
    if sess is None:
        return {"closed": False, "detail": f"unknown session {session_id}"}
    if not any(other.adapter is sess.adapter for other in _NES_SESSIONS.values()):
        sess.adapter.close()
    sess.checkpoint.close()
    return {"closed": True, "session_id": session_id}


@mcp.tool()
def inspect_nes_oam_and_ram(
    session_id: str,
    entries: list[str] | None = None,
    ram_ranges: list[list[int]] | None = None,
    include_wram: bool = False,
    include_ciram: bool = False,
    only_visible_oam: bool = True,
) -> dict[str, Any]:
    """Decode all 64 NES OAM sprites (x, y, tile, attr) and read requested RAM/WRAM/CIRAM ranges."""
    sess = _NES_SESSIONS[session_id]
    want: list[str] = ["OAM", "RAM"]
    if include_wram:
        want.append("WRAM")
    if include_ciram:
        want.append("CIRAM (nametables)")
    dom_bytes, regs, dom_meta = sess.adapter.read_domains_at(
        sess.checkpoint,
        entries,
        domains=tuple(want),
    )
    oam_raw = dom_bytes.get("OAM", b"")
    sprites = decode_oam(oam_raw, only_visible=only_visible_oam)
    ram_raw = dom_bytes.get("RAM", b"")
    ranges = ram_ranges if ram_ranges is not None else [[0x0000, 0x0100], [0x0200, 0x0800]]
    ram_slices: list[dict[str, Any]] = []
    for rng in ranges[:12]:
        if len(rng) != 2:
            continue
        lo = max(0, int(rng[0]))
        hi = min(len(ram_raw), int(rng[1]))
        if hi <= lo:
            continue
        chunk = ram_raw[lo:hi]
        ram_slices.append(
            {
                "start": f"0x{lo:04X}",
                "end": f"0x{hi:04X}",
                "nonzero_bytes": [
                    {"addr": f"0x{lo + idx:04X}", "val": val}
                    for idx, val in enumerate(chunk)
                    if val != 0
                ][:96],
                "hex_preview": chunk[:128].hex(),
            }
        )

    out: dict[str, Any] = {
        "frames_stepped": len(entries or []),
        "registers": {k: f"0x{v:04X}" for k, v in regs.items()},
        "domains": [{"name": d.name, "size": d.size, "writable": d.writable} for d in dom_meta],
        "oam_visible_count": sum(1 for s in decode_oam(oam_raw, only_visible=False) if s["visible"]),
        "oam_sprites": sprites,
        "ram_slices": ram_slices,
    }
    if entries:
        diffs = diff_bytes(sess.checkpoint.ram, ram_raw)
        out["ram_diffs_from_checkpoint"] = [
            {"addr": f"0x{d.address:04X}", "before": d.before, "after": d.after}
            for d in diffs[:48]
        ]
    if include_wram and "WRAM" in dom_bytes:
        wram = dom_bytes["WRAM"]
        out["wram_nonzero_sample"] = [
            {"addr": f"0x{0x6000 + i:04X}", "val": v}
            for i, v in enumerate(wram)
            if v != 0
        ][:96]
    if include_ciram and "CIRAM (nametables)" in dom_bytes:
        ciram = dom_bytes["CIRAM (nametables)"]
        out["ciram_size"] = len(ciram)
        out["ciram_nt0_rows"] = [ciram[r * 32 : (r + 1) * 32].hex() for r in range(min(30, len(ciram) // 32))]
    return out


@mcp.tool()
def inspect_celeste_map(session_id: str) -> dict[str, Any]:
    """Inspect current Celeste Classic room: rich 16x16 tilemap (spikes/ice/objects), active objects, and C source flaws."""
    sess = _CELESTE_SESSIONS[session_id]
    sess.adapter.load_state(sess.checkpoint_state)
    data = sess.adapter.inspect_map()
    c_path = ROOT / ".build/ccleste-src/celeste.c"
    if c_path.exists():
        data["c_source_flaws"] = [
            {"line": f["line"], "kind": f["kind"], "title": f["title"]}
            for f in _scan_c_source_flaws(c_path)
        ]
    return data


@mcp.tool()
def step_celeste_inputs(
    session_id: str,
    inputs: list[int],
    advance_checkpoint: bool = False,
    new_horizon: int = 40,
) -> dict[str, Any]:
    """Step 6-bit Celeste inputs from checkpoint, inspect trajectory/objects/map, and optionally branch a new session."""
    sess = _CELESTE_SESSIONS[session_id]
    trace = sess.adapter.run_from_state(sess.checkpoint_state, inputs)
    final_st = trace[-1]
    objs = sess.adapter.objects()
    new_sid: str | None = None
    if advance_checkpoint:
        new_state = sess.adapter.save_state()
        new_sid = f"cel_{uuid.uuid4().hex[:8]}"
        _CELESTE_SESSIONS[new_sid] = _CelesteSession(
            session_id=new_sid,
            adapter=sess.adapter,
            prefix_inputs=sess.prefix_inputs + list(inputs),
            checkpoint_state=new_state,
            horizon=new_horizon,
            start_level=sess.start_level,
        )
    return {
        "frames_stepped": len(inputs),
        "final_state": asdict(final_st),
        "trajectory_sample": [
            {
                "f": idx,
                "x": round(s.x, 2),
                "y": round(s.y, 2),
                "vx": round(s.vx, 2),
                "vy": round(s.vy, 2),
                "grounded": s.grounded,
                "djump": s.djump,
                "lvl": s.level_index,
                "deaths": s.deaths,
            }
            for idx, s in enumerate(trace[:: max(1, len(trace) // 16)])
        ],
        "objects": [
            {"slot": o.slot, "type": o.type_name, "x": round(o.x, 2), "y": round(o.y, 2), "vx": round(o.vx, 2), "vy": round(o.vy, 2)}
            for o in objs
        ],
        "rich_tilemap": sess.adapter.rich_tilemap(),
        "new_session_id": new_sid,
    }


@mcp.tool()
def reach_celeste_target(
    session_id: str,
    goal_kind: str = "coord",
    target_x: float = 64.0,
    target_y: float = 16.0,
    target_object: str = "KEY",
    tolerance: float = 8.0,
    forbid_key: bool = False,
    beam_width: int = 48,
    max_frames: int = 240,
    chunk_frames: int = 6,
    allowed_mask: int = 0x3F,
    advance_checkpoint: bool = False,
    new_horizon: int = 40,
) -> dict[str, Any]:
    """Beam-search navigator from checkpoint to reach (x, y), object (KEY/CHEST/PLATFORM), next room, or platform_wrap."""
    sess = _CELESTE_SESSIONS[session_id]
    res = _reach_celeste_target(
        sess.adapter,
        sess.checkpoint_state,
        CelesteNavConfig(
            goal_kind=goal_kind,
            target_x=target_x,
            target_y=target_y,
            target_object=target_object,
            tolerance=tolerance,
            forbid_key=forbid_key,
            beam_width=beam_width,
            max_frames=max_frames,
            chunk_frames=chunk_frames,
            allowed_mask=allowed_mask,
        ),
    )
    new_sid: str | None = None
    if advance_checkpoint and res.inputs:
        new_sid = f"cel_{uuid.uuid4().hex[:8]}"
        _CELESTE_SESSIONS[new_sid] = _CelesteSession(
            session_id=new_sid,
            adapter=sess.adapter,
            prefix_inputs=sess.prefix_inputs + res.inputs,
            checkpoint_state=res.final_checkpoint_state,
            horizon=new_horizon,
            start_level=sess.start_level,
        )
    return {
        "reached": res.reached,
        "frames_used": res.frames_used,
        "evaluations": res.evaluations,
        "elapsed_sec": res.elapsed_sec,
        "best_distance": res.best_distance,
        "detail": res.detail,
        "trigger_events": res.trigger_events,
        "final_state": asdict(res.final_state),
        "inputs": res.inputs,
        "new_session_id": new_sid,
    }


@mcp.tool()
def reach_nes_target(
    session_id: str,
    goal_kind: str = "ram_coord",
    ram_x_addr: int | None = None,
    ram_y_addr: int | None = None,
    ram_x_hi_addr: int | None = None,
    ram_y_hi_addr: int | None = None,
    goal_ram_addr: int | None = None,
    goal_ram_val: int = 1,
    oam_slot: int = 0,
    oam_tile_id: int | None = None,
    oam_tile_ids: list[int] | None = None,
    oam_attr_mask: int | None = None,
    target_x: int = 128,
    target_y: int = 128,
    target_val: int = 1,
    target_pc: int | None = None,
    tolerance: int = 6,
    beam_width: int = 8,
    stage_frames: int = 40,
    chunk_frames: int = 8,
    max_stages: int = 4,
    workers: int = 4,
    allowed_buttons: str = "ABUDLR",
    advance_checkpoint: bool = False,
    new_horizon: int = 40,
) -> dict[str, Any]:
    """Multi-stage NES beam-search navigator toward target RAM/OAM/oam_tile coordinates (8/16-bit) or target 6502 PC."""
    sess = _NES_SESSIONS[session_id]
    res = _reach_nes_target(
        sess.adapter,
        sess.checkpoint,
        NesNavConfig(
            goal_kind=goal_kind,
            ram_x_addr=ram_x_addr,
            ram_y_addr=ram_y_addr,
            ram_x_hi_addr=ram_x_hi_addr,
            ram_y_hi_addr=ram_y_hi_addr,
            goal_ram_addr=goal_ram_addr,
            goal_ram_val=goal_ram_val,
            oam_slot=oam_slot,
            oam_tile_id=oam_tile_id,
            oam_tile_ids=tuple(oam_tile_ids or ()),
            oam_attr_mask=oam_attr_mask,
            target_x=target_x,
            target_y=target_y,
            target_val=target_val,
            target_pc=target_pc,
            tolerance=tolerance,
            beam_width=beam_width,
            stage_frames=stage_frames,
            chunk_frames=chunk_frames,
            max_stages=max_stages,
            workers=workers,
            allowed_buttons=_button_mask_from_chars(allowed_buttons),
        ),
    )
    new_sid: str | None = None
    if advance_checkpoint and res.inputs:
        stepped = step_nes_inputs(
            session_id,
            res.inputs,
            advance_checkpoint=True,
            new_horizon=new_horizon,
        )
        new_sid = stepped["new_session_id"]
    return {
        "reached": res.reached,
        "frames_used": res.frames_used,
        "evaluations": res.evaluations,
        "elapsed_sec": res.elapsed_sec,
        "best_score": res.best_score,
        "target_pc_hit": res.target_pc_hit,
        "detail": res.detail,
        "final_watches": res.final_watches,
        "inputs": res.inputs,
        "new_session_id": new_sid,
    }


@mcp.tool()
def evaluate_wr_candidate(
    session_id: str,
    baseline_finish_frame: int,
    candidate_nes_entries: list[str] | None = None,
    candidate_celeste_inputs: list[int] | None = None,
    goal_ram_addr: int = 0x10,
    goal_ram_value: int = 1,
    trigger_frame_idx: int | None = None,
    rta_radius: int = 8,
    verify_runs: int = 0,
) -> dict[str, Any]:
    """WR Speedrun Oracle: compute Net Timesave (after setup) and RTA window width [-rta_radius, +rta_radius]."""
    if session_id in _CELESTE_SESSIONS:
        sess_c = _CELESTE_SESSIONS[session_id]
        if candidate_celeste_inputs is None:
            raise ValueError("candidate_celeste_inputs required for Celeste session")
        rep = _evaluate_wr_celeste(
            sess_c.adapter,
            sess_c.checkpoint_state,
            prefix_inputs=sess_c.prefix_inputs,
            candidate_inputs=candidate_celeste_inputs,
            baseline_finish_frame=baseline_finish_frame,
            start_level=sess_c.start_level,
            trigger_frame_idx=trigger_frame_idx,
            rta_radius=rta_radius,
            verify_runs=verify_runs,
        )
        return rep.to_dict()
    if session_id in _NES_SESSIONS:
        sess_n = _NES_SESSIONS[session_id]
        if candidate_nes_entries is None:
            raise ValueError("candidate_nes_entries required for NES session")
        rep = _evaluate_wr_nes(
            sess_n.adapter,
            sess_n.checkpoint,
            candidate_entries=candidate_nes_entries,
            goal_ram_addr=goal_ram_addr,
            goal_ram_value=goal_ram_value,
            baseline_finish_frame=baseline_finish_frame,
            trigger_frame_idx=trigger_frame_idx,
            rta_radius=rta_radius,
            verify_runs=verify_runs,
        )
        return rep.to_dict()
    raise KeyError(f"unknown session_id: {session_id}")


@mcp.tool()
def evaluate_ace_candidate(
    session_id: str,
    candidate_entries: list[str],
    verify_runs: int = 0,
) -> dict[str, Any]:
    """ACE Oracle: classify PC<0x8000 / pointer-hijack / OAM-or-RAM corruption and cross-link static 6502 flaws."""
    sess = _NES_SESSIONS[session_id]
    rep = _evaluate_ace_nes(
        sess.adapter,
        sess.checkpoint,
        baseline_final_ram=sess.baseline_final_ram,
        ram_profile=sess.ram_profile,
        coverage=sess.coverage,
        all_banks=sess.get_all_banks(),
        candidate_entries=candidate_entries,
        verify_runs=verify_runs,
    )
    return rep.to_dict()


@mcp.tool()
def find_seam_targets(
    session_id: str,
    player_x: int | None = None,
    player_y: int | None = None,
    max_targets: int = 16,
) -> dict[str, Any]:
    """Auto-discover wall corners, screen seams, and 2-object overlap targets from NES CIRAM/OAM or Celeste tilemap."""
    if session_id in _CELESTE_SESSIONS:
        sess_c = _CELESTE_SESSIONS[session_id]
        sess_c.adapter.load_state(sess_c.checkpoint_state)
        targets = _find_celeste_seam_targets(sess_c.adapter, max_targets=max_targets)
        return {"backend": "celeste", "count": len(targets), "targets": [t.to_dict() for t in targets]}
    if session_id in _NES_SESSIONS:
        sess_n = _NES_SESSIONS[session_id]
        doms, _, _ = sess_n.adapter.read_domains_at(sess_n.checkpoint, None, domains=("OAM", "CIRAM (nametables)"))
        targets = _find_nes_seam_targets(
            doms.get("CIRAM (nametables)", b""),
            doms.get("OAM", b""),
            player_x=player_x,
            player_y=player_y,
            max_targets=max_targets,
        )
        return {"backend": "nes", "count": len(targets), "targets": [t.to_dict() for t in targets]}
    raise KeyError(f"unknown session_id: {session_id}")


@mcp.tool()
def run_nes_controller(
    session_id: str,
    code: str,
    max_frames: int = 1200,
    stagnation_frames: int = 60,
    reanchor_every: int = 96,
    allow_socd: bool = False,
    allowed_buttons: str = "ABsSUDLR",
    goal_ram_addr: int | None = None,
    goal_ram_val: int = 1,
    goal_rooms: list[list[int]] | None = None,
    room_addrs: list[int] | None = None,
    progress_addrs: list[int] | None = None,
    reset_ram_addrs: list[int] | None = None,
    watch_addrs: list[int] | None = None,
    detect_scene_change: bool = True,
    scene_ciram_threshold: int = 5,
    scene_palram_threshold: int = 2,
    scene_stabilize_frames: int = 1,
    export_fm2_path: str | None = None,
    advance_checkpoint: bool = False,
    new_horizon: int = 40,
) -> dict[str, Any]:
    """Run a sandboxed closed-loop Python controller (`run(api)` or `policy(obs)`) over RAM/OAM/CIRAM with wake events & .fm2 export."""
    sess = _NES_SESSIONS[session_id]
    fm2_out = _resolve_workspace_or_allowed(export_fm2_path) if export_fm2_path else None
    g_rooms = tuple(tuple(int(v) for v in r) for r in (goal_rooms or ()))
    cfg = ControllerConfig(
        max_frames=max(1, max_frames),
        reanchor_every=max(8, reanchor_every),
        stagnation_frames=max(2, stagnation_frames),
        allow_socd=allow_socd,
        allowed_buttons=_button_mask_from_chars(allowed_buttons),
        goal_ram_addr=goal_ram_addr,
        goal_ram_val=goal_ram_val,
        goal_rooms=g_rooms,
        room_addrs=tuple(room_addrs or ()),
        progress_addrs=tuple(progress_addrs or ()),
        reset_ram_addrs=tuple(reset_ram_addrs or ()),
        watch_addrs=tuple(watch_addrs or ()),
        detect_scene_change=detect_scene_change,
        scene_ciram_threshold=scene_ciram_threshold,
        scene_palram_threshold=scene_palram_threshold,
        scene_stabilize_frames=max(0, scene_stabilize_frames),
        export_fm2_path=fm2_out,
    )
    res = _run_nes_controller_impl(sess.adapter, sess.checkpoint, code, cfg=cfg)
    payload = res.to_dict()
    if advance_checkpoint:
        payload["new_session_id"] = _branch_nes_session(sess, res.chimera_entries, new_horizon=new_horizon)
    return payload


@mcp.tool()
def hunt_flaw(
    session_id: str,
    flaw_id: str | None = None,
    auto_top_k: int = 2,
    ram_x_addr: int | None = None,
    ram_x_hi_addr: int | None = None,
    ram_y_addr: int | None = None,
    oam_tile_ids: list[int] | None = None,
    goal_ram_addr: int | None = None,
    goal_ram_val: int = 1,
    baseline_finish_frame: int | None = None,
    death_addrs: list[int] | None = None,
    progress_addrs: list[int] | None = None,
    room_addrs: list[int] | None = None,
    auto_discover_ram: bool = False,
    allow_socd: bool = False,
    playthrough_movie_path: str | None = None,
    max_segments: int = 12,
    fuzz_trials: int = 40,
    amplify_gens: int = 2,
    amplify_trials: int = 24,
    workers: int = 4,
    allowed_buttons: str = "ABsSUDLR",
    verify_runs: int = 10,
    autonomous: bool = False,
    frontier_waves: int = 6,
    autoresearch: bool = False,
    min_timesave: int = 1,
    min_rta_width: int = 3,
    controller_code: str | None = None,
    export_fm2_path: str | None = None,
) -> dict[str, Any]:
    """Closed-loop v3/v4 hunter: autonomous exploration, AutoResearch keep/discard WR-skip search, or single checkpoint with 10/10 verification."""
    sess = _NES_SESSIONS[session_id]
    fm2_out = _resolve_workspace_or_allowed(export_fm2_path) if export_fm2_path else None
    if autonomous:
        return _hunt_autonomous_nes(
            sess.adapter,
            cfg=AutonomousHuntConfig(
                frontier_waves=max(1, frontier_waves),
                wall_clip_trials=max(24, fuzz_trials),
                seam_clip_trials=max(24, fuzz_trials),
                flaw_trials=max(16, amplify_trials),
                top_flaws_per_wave=max(1, auto_top_k),
                allow_socd=allow_socd,
                allowed_buttons=_button_mask_from_chars(allowed_buttons),
                workers=workers,
                verify_runs=verify_runs,
            ),
        )
    if autoresearch and playthrough_movie_path is None:
        from retrotas.fuzz.autopilot import AutoresearchConfig, run_autoresearch_segments

        mlines_auto = list(sess.checkpoint.movie_prefix) if sess.checkpoint.movie_prefix else None
        if mlines_auto is not None and sess.baseline_entries and controller_code is None:
            mlines_auto = mlines_auto + list(sess.baseline_entries)
        return run_autoresearch_segments(
            sess.adapter,
            mlines_auto,
            cfg=AutoresearchConfig(
                start_frame=sess.checkpoint.frame,
                max_segments=max_segments,
                min_timesave=min_timesave,
                min_rta_width=min_rta_width,
                allow_socd=allow_socd,
                route_variants=max(24, fuzz_trials),
                flaw_trials=max(16, amplify_trials),
                workers=workers,
                allowed_buttons=_button_mask_from_chars(allowed_buttons),
                verify_runs=verify_runs,
                ram_x_addr=ram_x_addr,
                ram_y_addr=ram_y_addr,
                room_addrs=tuple(room_addrs or ()),
                controller_code=controller_code,
                export_fm2_path=fm2_out,
            ),
        )
    if playthrough_movie_path is not None:
        mpath = _resolve_workspace_or_allowed(playthrough_movie_path)
        mlines = load_nes_movie_lines(mpath, allow_socd=allow_socd)
        return _hunt_playthrough_nes(
            sess.adapter,
            mlines,
            cfg=PlaythroughHuntConfig(
                start_frame=sess.checkpoint.frame,
                max_segments=max_segments,
                allow_socd=allow_socd,
                route_variants=max(24, fuzz_trials),
                clip_trials=max(24, fuzz_trials),
                flaw_trials=max(16, amplify_trials),
                top_flaws_per_segment=max(1, auto_top_k),
                workers=workers,
                allowed_buttons=_button_mask_from_chars(allowed_buttons),
                verify_runs=verify_runs,
                ram_x_addr=ram_x_addr,
                ram_y_addr=ram_y_addr,
                room_addrs=tuple(room_addrs or ()),
                autoresearch=autoresearch,
                min_timesave=min_timesave,
                min_rta_width=min_rta_width,
                controller_code=controller_code,
                export_fm2_path=fm2_out,
            ),
        )
    return _hunt_nes_flaws(
        sess.adapter,
        sess.checkpoint,
        all_banks=sess.get_all_banks(),
        ram_profile=sess.ram_profile,
        baseline_final_ram=sess.baseline_final_ram,
        coverage=sess.coverage,
        baseline_entries=sess.baseline_entries,
        cfg=HuntConfig(
            flaw_id=flaw_id,
            auto_top_k=auto_top_k,
            ram_x_addr=ram_x_addr,
            ram_x_hi_addr=ram_x_hi_addr,
            ram_y_addr=ram_y_addr,
            oam_tile_ids=tuple(oam_tile_ids or ()),
            goal_ram_addr=goal_ram_addr,
            goal_ram_val=goal_ram_val,
            baseline_finish_frame=baseline_finish_frame,
            death_addrs=tuple(death_addrs or ()),
            progress_addrs=tuple(progress_addrs or ()),
            room_addrs=tuple(room_addrs or ()),
            auto_discover_ram=auto_discover_ram,
            allow_socd=allow_socd,
            fuzz_trials=fuzz_trials,
            amplify_gens=amplify_gens,
            amplify_trials=amplify_trials,
            workers=workers,
            allowed_buttons=_button_mask_from_chars(allowed_buttons),
            verify_runs=verify_runs,
        ),
    )


@mcp.tool()
def solve_concolic_nes(
    session_id: str,
    mode: str = "ram_goal",  # "ram_goal" or "branch_flip"
    target_ram_addr: int | None = None,
    target_op: str = "==",
    target_val: int = 1,
    target_pc: int | None = None,
    controller_addr: int | None = None,
    min_frames: int = 2,
    max_frames: int = 8,
    seed_entries: list[str] | None = None,
    allowed_buttons: str = "ABsSUDLR",
    allow_socd: bool = False,
    verify_runs: int = 10,
) -> dict[str, Any]:
    """Run Trace-Guided Concolic Z3 v2 on an open NES session (solve RAM precondition or flip a tainted branch)."""
    from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip, solve_concolic_inputs

    sess = _NES_SESSIONS[session_id]
    btn_mask = _button_mask_from_chars(allowed_buttons)
    if mode == "branch_flip" or target_ram_addr is None:
        bf = solve_concolic_branch_flip(
            sess.adapter,
            sess.checkpoint,
            seed_entries=seed_entries or sess.baseline_entries[:4],
            target_pc=target_pc,
            controller_addr=controller_addr,
            allowed_buttons=btn_mask,
            allow_socd=allow_socd,
            verify_runs=verify_runs,
            min_frames=max(1, min_frames),
            max_frames=max(min_frames, max_frames),
        )
        return {"mode": "branch_flip", **bf.to_dict()}

    res = solve_concolic_inputs(
        sess.adapter,
        sess.checkpoint,
        target_ram_addr=target_ram_addr,
        target_op=target_op,
        target_val=target_val,
        controller_addr=controller_addr,
        min_frames=max(1, min_frames),
        max_frames=max(min_frames, max_frames),
        allowed_buttons=btn_mask,
        allow_socd=allow_socd,
        verify_runs=verify_runs,
        seed_entries=seed_entries or sess.baseline_entries[:4],
    )
    return {
        "mode": "ram_goal",
        "solved": res.solved,
        "controller_addr": f"0x{res.controller_addr:04X}",
        "target_desc": res.target_desc,
        "horizon_frames": res.horizon_frames,
        "candidate_entries": res.candidate_entries,
        "socd_used": res.socd_used,
        "z3_model": res.z3_model,
        "condition_met_in_emu": res.condition_met_in_emu,
        "cold_verified": res.cold_verified,
        "cold_detail": res.cold_detail,
        "notes": res.notes,
    }


@mcp.tool()
def run_go_explore(
    session_id: str,
    waves: int = 10,
    cells_per_wave: int = 4,
    trials_per_cell: int = 28,
    horizon_frames: int = 24,
    workers: int = 8,
    seed: int = 20261203,
    allow_socd: bool = False,
    dedup_mode: int = 2,
    state_mask_flags: int = 0,
    use_concolic: bool = False,
    verify_runs: int = 10,
    ram_x_addr: int | None = None,
    ram_y_addr: int | None = None,
    room_addrs: list[int] | None = None,
) -> dict[str, Any]:
    """Run native high-throughput Go-Explore deterministic cell exploration on an open NES session."""
    from dataclasses import replace as _dc_replace

    from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes

    sess = _NES_SESSIONS[session_id]
    rmap = _auto_discover_nes_ram(sess.adapter, sess.checkpoint, movie_entries=sess.baseline_entries[:96])
    if ram_x_addr is not None or ram_y_addr is not None or room_addrs:
        rmap = _dc_replace(
            rmap,
            player_x_addr=ram_x_addr if ram_x_addr is not None else rmap.player_x_addr,
            player_y_addr=ram_y_addr if ram_y_addr is not None else rmap.player_y_addr,
            room_addrs=tuple(room_addrs) if room_addrs else rmap.room_addrs,
        )
    res = run_go_explore_nes(
        sess.adapter,
        sess.checkpoint,
        rmap,
        cfg=GoExploreConfig(
            waves=max(1, waves),
            cells_per_wave=max(1, cells_per_wave),
            trials_per_cell=max(1, trials_per_cell),
            horizon_frames=max(4, horizon_frames),
            workers=max(1, workers),
            seed=seed,
            allow_socd=allow_socd,
            dedup_mode=dedup_mode,
            state_mask_flags=state_mask_flags,
            use_concolic=use_concolic,
            verify_runs=verify_runs,
        ),
    )
    return {
        "ram_map": rmap.to_dict(),
        **res.to_dict(),
    }


@mcp.tool()
def run_timing_sweep_scenario(config_path: str, out_dir: str, overwrite: bool = False) -> dict[str, Any]:
    """Run a declarative Track B timing scenario (RAM byte or visual crop checkpoints) with 10/10 cold check."""
    cfg_p = _resolve_workspace_or_allowed(config_path)
    out_p = _resolve_workspace_or_allowed(out_dir)
    res = run_scenario(ScenarioConfig.from_json(cfg_p), out_p, overwrite=overwrite)
    return res.report


@mcp.tool()
def run_campaign_nes(
    rom_path: str,
    max_intro_frames: int = 1800,
    autopilot_frames: int = 1200,
    segment_max_frames: int = 300,
    go_explore_waves: int = 40,
    go_explore_cells_per_wave: int = 4,
    go_explore_trials_per_cell: int = 24,
    go_explore_horizon: int = 24,
    autoresearch_max_segments: int = 8,
    autoresearch_route_variants: int = 24,
    min_timesave: int = 1,
    min_rta_width: int = 2,
    workers: int = 4,
    verify_runs: int = 10,
    allow_socd: bool = False,
    allowed_buttons: str = "ABUDLR",
    baseline_fm2_path: str | None = None,
    export_fm2_path: str | None = None,
    report_dir: str | None = None,
    cycle_accurate_check: bool = True,
    mesen_bin: str | None = None,
    seed: int = 20261204,
) -> dict[str, Any]:
    """Run closed-loop Phase 4E/4F campaign (AutoPILOT -> room refine -> Concolic Z3 v2.5 -> Go-Explore -> AutoResearch -> .fm2)."""
    from retrotas.fuzz.autopilot import Phase4eCampaignConfig, run_phase4e_campaign

    rom = _resolve_workspace_or_allowed(rom_path)
    base_fm2 = _resolve_workspace_or_allowed(baseline_fm2_path) if baseline_fm2_path else None
    rep_dir_p = _resolve_workspace_or_allowed(report_dir) if report_dir else None
    exp_fm2 = _resolve_workspace_or_allowed(export_fm2_path) if export_fm2_path else None
    if rep_dir_p is not None and exp_fm2 is None:
        exp_fm2 = rep_dir_p / f"{rom.stem}_route.fm2"
    mesen_p = _resolve_workspace_or_allowed(mesen_bin) if mesen_bin else None

    ad = ChimeraAdapter(rom)
    try:
        camp = run_phase4e_campaign(
            ad,
            cfg=Phase4eCampaignConfig(
                max_intro_frames=max(16, max_intro_frames),
                autopilot_frames=max(30, autopilot_frames),
                segment_max_frames=max(30, segment_max_frames),
                go_explore_waves=max(1, go_explore_waves),
                go_explore_cells_per_wave=max(1, go_explore_cells_per_wave),
                go_explore_trials_per_cell=max(4, go_explore_trials_per_cell),
                go_explore_horizon=max(4, go_explore_horizon),
                autoresearch_max_segments=max(1, autoresearch_max_segments),
                autoresearch_route_variants=max(4, autoresearch_route_variants),
                min_timesave=max(1, min_timesave),
                min_rta_width=max(1, min_rta_width),
                workers=max(1, workers),
                verify_runs=max(0, verify_runs),
                allow_socd=allow_socd,
                allowed_buttons=_button_mask_from_chars(allowed_buttons),
                export_fm2_path=exp_fm2,
                baseline_fm2_path=base_fm2,
                cycle_accurate_check=cycle_accurate_check,
                mesen_bin=mesen_p,
                seed=seed,
            ),
        )
        out_d = camp.to_dict()
        if rep_dir_p is not None:
            rep_md = write_speedrunner_report(ad, out_d, rep_dir_p, fm2_path=exp_fm2)
            out_d["report_path"] = rep_md.name
        return out_d
    finally:
        ad.close()


@mcp.tool()
def verify_with_mesen2(
    rom_path: str,
    movie_path: str | None = None,
    movie_lines: list[str] | None = None,
    check_addrs: list[int] | None = None,
    compare_chimera: bool = True,
    allow_socd: bool = False,
    timeout_sec: float = 30.0,
    mesen_bin: str | None = None,
) -> dict[str, Any]:
    """Run cycle-accurate Mesen2 headless --testRunner verification on a NES ROM + movie, optionally comparing RAM with Chimera."""
    rom = _resolve_workspace_or_allowed(rom_path)
    if movie_path is not None:
        m_path = _resolve_workspace_or_allowed(movie_path)
        lines = load_nes_movie_lines(m_path, allow_socd=allow_socd)
    elif movie_lines is not None:
        lines = list(movie_lines)
    else:
        raise ValueError("Either movie_path or movie_lines is required")

    mesen_p = _resolve_workspace_or_allowed(mesen_bin) if mesen_bin else None
    exp_ram: bytes | None = None
    chimera_detail = "skipped"
    if compare_chimera:
        ad = ChimeraAdapter(rom)
        try:
            vc = verify_chimera_cold(ad, lines, runs=1)
            exp_ram = vc.final_ram
            chimera_detail = vc.detail
        finally:
            ad.close()

    mres = verify_nes_with_mesen2(
        rom,
        lines,
        expected_ram=exp_ram,
        check_addrs=tuple(check_addrs) if check_addrs else None,
        strict_full_ram=(not check_addrs),
        allow_socd=allow_socd,
        timeout_sec=max(5.0, timeout_sec),
        mesen_bin=mesen_p,
    )
    return {
        "chimera_detail": chimera_detail,
        **mres.to_dict(),
    }


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
