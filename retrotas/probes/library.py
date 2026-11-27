"""Reusable probe library with mandatory dual-control calibration (fires on bug, silent on normal play)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path

from retrotas.adapters.base import ProbeWatch
from retrotas.analysis.coverage import CoverageReport
from retrotas.analysis.ram_tracker import RamProfile

from .detectors import AnomalyEvent, DetectorConfig, DetectorSuite, InvariantRule


@dataclass
class ProbeSpec:
    name: str
    description: str
    watches: list[ProbeWatch]
    invariants: list[InvariantRule] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    calibrated: bool = False
    calibration_note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "watches": [asdict(w) for w in self.watches],
            "invariants": [asdict(r) for r in self.invariants],
            "tags": self.tags,
            "calibrated": self.calibrated,
            "calibration_note": self.calibration_note,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, object]) -> ProbeSpec:
        raw_watches = raw["watches"]
        raw_invs = raw.get("invariants", [])
        raw_tags = raw.get("tags", [])
        assert isinstance(raw_watches, list) and isinstance(raw_invs, list) and isinstance(raw_tags, list)
        watches = [ProbeWatch(**w) for w in raw_watches]
        invs = [InvariantRule(**r) for r in raw_invs]
        return cls(
            name=str(raw["name"]),
            description=str(raw["description"]),
            watches=watches,
            invariants=invs,
            tags=[str(t) for t in raw_tags],
            calibrated=bool(raw.get("calibrated", False)),
            calibration_note=str(raw.get("calibration_note", "")),
        )


@dataclass(frozen=True)
class CalibrationResult:
    probe_name: str
    passed: bool
    fired_on_positive: bool
    silent_on_negative: bool
    positive_events: list[AnomalyEvent]
    negative_events: list[AnomalyEvent]
    detail: str


def calibrate_probe(
    probe: ProbeSpec,
    *,
    ram_profile: RamProfile,
    baseline_ram: bytes,
    normal_watch_timeline: list[dict[str, int]],
    bug_ram: bytes,
    bug_watch_timeline: list[dict[str, int]],
    normal_coverage: CoverageReport | None = None,
    bug_coverage: CoverageReport | None = None,
) -> CalibrationResult:
    """Verify a probe triggers on the known anomaly AND stays silent on normal gameplay."""
    suite = DetectorSuite(
        config=DetectorConfig(flag_new_coverage=True, flag_unexpected_writes=True, flag_outliers=True),
        invariants=probe.invariants,
    )
    neg_events = suite.evaluate_full_candidate(
        ram_profile=ram_profile,
        baseline_ram=baseline_ram,
        candidate_ram=baseline_ram,
        watches_timeline=normal_watch_timeline,
        coverage=normal_coverage,
        trial_id=0,
    )
    pos_events = suite.evaluate_full_candidate(
        ram_profile=ram_profile,
        baseline_ram=baseline_ram,
        candidate_ram=bug_ram,
        watches_timeline=bug_watch_timeline,
        coverage=bug_coverage,
        trial_id=1,
    )
    silent = len(neg_events) == 0
    fired = len(pos_events) > 0
    passed = silent and fired
    probe.calibrated = passed
    probe.calibration_note = (
        f"calibrated: {len(pos_events)} bug hits, 0 false positives"
        if passed
        else f"failed calibration: fired_on_bug={fired} ({len(pos_events)}), silent_on_normal={silent} ({len(neg_events)})"
    )
    return CalibrationResult(
        probe_name=probe.name,
        passed=passed,
        fired_on_positive=fired,
        silent_on_negative=silent,
        positive_events=pos_events,
        negative_events=neg_events,
        detail=probe.calibration_note,
    )


class ProbeLibrary:
    """JSON directory store for calibrated probes."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)

    def save(self, probe: ProbeSpec) -> Path:
        path = self.directory / f"{probe.name}.json"
        path.write_text(json.dumps(probe.to_dict(), indent=2) + "\n", encoding="utf-8")
        return path

    def load(self, name: str) -> ProbeSpec:
        path = self.directory / f"{name}.json"
        return ProbeSpec.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def list_probes(self) -> list[ProbeSpec]:
        return [
            ProbeSpec.from_dict(json.loads(p.read_text(encoding="utf-8")))
            for p in sorted(self.directory.glob("*.json"))
        ]
