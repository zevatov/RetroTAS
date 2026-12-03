"""Persistent per-ROM knowledge base & regression library under `.retrotas/memory/<rom_sha256[:16]>/`."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MEMORY_ROOT = ROOT / ".retrotas" / "memory"


@dataclass(frozen=True)
class MutedSignature:
    signature: str
    kind: str
    reason: str
    added_at: str


@dataclass
class GameMemory:
    """Manages persistent notes, skills, muted noise signatures, and 10/10 .fm2 regressions per ROM."""

    rom_sha256: str
    rom_title: str
    memory_dir: Path
    notes_path: Path = field(init=False)
    skills_path: Path = field(init=False)
    muted_path: Path = field(init=False)
    regress_dir: Path = field(init=False)
    meta_path: Path = field(init=False)

    def __post_init__(self) -> None:
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        self.notes_path = self.memory_dir / "notes.md"
        self.skills_path = self.memory_dir / "skills.py"
        self.muted_path = self.memory_dir / "muted_signatures.json"
        self.regress_dir = self.memory_dir / "regress"
        self.regress_dir.mkdir(parents=True, exist_ok=True)
        self.meta_path = self.memory_dir / "meta.json"
        self._ensure_initialized()

    @classmethod
    def for_rom(
        cls,
        rom_path: Path,
        *,
        memory_root: Path = DEFAULT_MEMORY_ROOT,
        title: str | None = None,
    ) -> GameMemory:
        resolved = rom_path.resolve()
        digest = sha256(resolved.read_bytes()).hexdigest()
        slug = digest[:16]
        return cls(
            rom_sha256=digest,
            rom_title=title or resolved.stem,
            memory_dir=memory_root / slug,
        )

    def _ensure_initialized(self) -> None:
        if not self.notes_path.exists():
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            self.notes_path.write_text(
                f"# Game Memory: {self.rom_title}\n\n"
                f"- ROM SHA-256: `{self.rom_sha256}`\n"
                f"- Initialized: {now}\n\n"
                "## RAM Map & Intro\n\n"
                "_Pending auto-discovery._\n\n"
                "## Findings & Timesaves\n\n"
                "_None yet._\n",
                encoding="utf-8",
            )
        if not self.skills_path.exists():
            self.skills_path.write_text(
                f'"""Reusable AutoPILOT controller skills & macro sequences for {self.rom_title}."""\n\n'
                "SKILLS: dict[str, str] = {\n"
                '    "hold_right_run": (\n'
                '        "def run(api):\\n"\n'
                '        "    for _ in range(12):\\n"\n'
                '        "        if api.act(\'B+R\', 20): break\\n"\n'
                '        "        if api.act(\'A+B+R\', 12): break\\n"\n'
                "    ),\n"
                "}\n\n"
                "MACRO_PATTERNS: dict[str, list[str]] = {}\n",
                encoding="utf-8",
            )
        if not self.muted_path.exists():
            self.muted_path.write_text(
                json.dumps({"rom_sha256": self.rom_sha256, "muted": []}, indent=2) + "\n",
                encoding="utf-8",
            )
        if not self.meta_path.exists():
            self.meta_path.write_text(
                json.dumps({"rom_sha256": self.rom_sha256, "rom_title": self.rom_title}, indent=2) + "\n",
                encoding="utf-8",
            )

    def update_ram_map_notes(
        self,
        *,
        intro_frames: int,
        intro_pattern: str,
        ram_map_dict: dict[str, Any],
        extra_lines: list[str] | None = None,
    ) -> None:
        """Persist verified intro & RAM map knowledge cleanly into `notes.md` without absolute local paths."""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        existing = self.notes_path.read_text(encoding="utf-8") if self.notes_path.exists() else ""
        findings_sec = "## Findings & Timesaves\n\n_None yet._\n"
        if "## Findings & Timesaves" in existing:
            idx = existing.index("## Findings & Timesaves")
            findings_sec = existing[idx:]

        ram_lines = [
            f"- Intro bypass: `{intro_frames}f` via `{intro_pattern}` (updated {now})",
            f"- `controller`: `{ram_map_dict.get('controller_hex')}`",
            f"- `player_x`: `{ram_map_dict.get('player_x_hex')}` (hi=`{ram_map_dict.get('player_x_hi_hex')}`), `player_y`: `{ram_map_dict.get('player_y_hex')}`, `oam_slot`: `{ram_map_dict.get('player_oam_slot')}`",
            f"- `room_addrs`: `{ram_map_dict.get('room_addrs_hex')}`",
            f"- Normal speed ceiling: `dx<={ram_map_dict.get('normal_max_dx')}`, `dy<={ram_map_dict.get('normal_max_dy')}`",
        ]
        if extra_lines:
            ram_lines.extend(extra_lines)

        doc = (
            f"# Game Memory: {self.rom_title}\n\n"
            f"- ROM SHA-256: `{self.rom_sha256}`\n"
            f"- Updated: {now}\n\n"
            "## RAM Map & Intro\n\n"
            + "\n".join(ram_lines)
            + "\n\n"
            + findings_sec
        )
        self.notes_path.write_text(doc, encoding="utf-8")

    def append_finding_note(self, title: str, detail: str) -> None:
        text = self.notes_path.read_text(encoding="utf-8") if self.notes_path.exists() else ""
        text = text.replace("\n_None yet._\n", "\n")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        entry = f"- **[{now}] {title}**: {detail}\n"
        if "## Findings & Timesaves" not in text:
            text = text.rstrip() + "\n\n## Findings & Timesaves\n\n" + entry
        else:
            text = text.rstrip() + "\n" + entry
        self.notes_path.write_text(text, encoding="utf-8")

    def load_muted_signatures(self) -> list[MutedSignature]:
        data = json.loads(self.muted_path.read_text(encoding="utf-8"))
        out: list[MutedSignature] = []
        for item in data.get("muted", []):
            out.append(
                MutedSignature(
                    signature=str(item["signature"]),
                    kind=str(item.get("kind", "noise")),
                    reason=str(item.get("reason", "")),
                    added_at=str(item.get("added_at", "")),
                )
            )
        return out

    def is_muted(self, signature: str) -> bool:
        return any(m.signature == signature for m in self.load_muted_signatures())

    def mute_signature(self, signature: str, *, kind: str = "noise", reason: str = "") -> None:
        data = json.loads(self.muted_path.read_text(encoding="utf-8"))
        muted: list[dict[str, Any]] = list(data.get("muted", []))
        if any(str(m.get("signature")) == signature for m in muted):
            return
        muted.append(
            asdict(
                MutedSignature(
                    signature=signature,
                    kind=kind,
                    reason=reason,
                    added_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                )
            )
        )
        data["muted"] = muted
        self.muted_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def save_skill(self, name: str, source: str, *, macro_entries: list[str] | None = None) -> None:
        """Persist a named Python AutoPILOT skill or macro pattern into `skills.py` cleanly."""
        ns: dict[str, Any] = {}
        if self.skills_path.exists():
            exec(compile(self.skills_path.read_text(encoding="utf-8"), str(self.skills_path), "exec"), {}, ns)
        skills: dict[str, str] = dict(ns.get("SKILLS", {}))
        macros: dict[str, list[str]] = dict(ns.get("MACRO_PATTERNS", {}))
        skills[name] = source
        if macro_entries is not None:
            macros[name] = list(macro_entries)
        content = (
            f'"""Reusable AutoPILOT controller skills & macro sequences for {self.rom_title}."""\n\n'
            f"SKILLS: dict[str, str] = {json.dumps(skills, indent=4)}\n\n"
            f"MACRO_PATTERNS: dict[str, list[str]] = {json.dumps(macros, indent=4)}\n"
        )
        self.skills_path.write_text(content, encoding="utf-8")

    def load_skills(self) -> tuple[dict[str, str], dict[str, list[str]]]:
        if not self.skills_path.exists():
            return {}, {}
        ns: dict[str, Any] = {}
        exec(compile(self.skills_path.read_text(encoding="utf-8"), str(self.skills_path), "exec"), {}, ns)
        skills = {str(k): str(v) for k, v in dict(ns.get("SKILLS", {})).items()}
        macros = {str(k): [str(x) for x in v] for k, v in dict(ns.get("MACRO_PATTERNS", {})).items()}
        return skills, macros

    def save_regression_fm2(
        self,
        name: str,
        entries: list[str],
        *,
        allow_socd: bool = False,
        comment: str = "",
    ) -> Path:
        """Save a verified input movie into `regress/<name>.fm2` (SOCD-sanitized)."""
        from retrotas.adapters.fm2 import nes_entries_to_fm2

        safe = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in name).strip("_") or "regression"
        out_path = self.regress_dir / f"{safe}.fm2"
        fm2_text, had_socd = nes_entries_to_fm2(
            entries,
            allow_socd=allow_socd,
            comment=comment or f"RetroTAS regression {safe} (sha256={self.rom_sha256[:12]}, socd={allow_socd})",
        )
        if had_socd and not allow_socd:
            raise ValueError("Refusing to store SOCD-conflicting regression movie when allow_socd=False")
        out_path.write_text(fm2_text, encoding="utf-8")
        return out_path

    def list_regressions(self) -> list[Path]:
        return sorted(self.regress_dir.glob("*.fm2"))
