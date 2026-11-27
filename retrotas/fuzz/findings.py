"""Finding Graph: deduplicated anomaly states and amplification chains."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
from pathlib import Path
from typing import Any


@dataclass
class FindingNode:
    node_id: str
    title: str
    kind: str  # "anomaly", "primitive", "exploit", "ace"
    state_fingerprint: str
    controlled_primitives: list[str]
    checkpoint_frame: int
    suffix_entries: list[str]
    cold_verified: bool = False
    verification_detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FindingEdge:
    source_id: str
    target_id: str
    mechanism: str


class FindingGraph:
    """Directed graph of deduplicated discovered anomalies and amplification steps."""

    def __init__(self) -> None:
        self.nodes: dict[str, FindingNode] = {}
        self.edges: list[FindingEdge] = []
        self._fingerprints: dict[str, str] = {}

    @staticmethod
    def fingerprint_ram(ram: bytes, *, extra: str = "") -> str:
        h = sha256()
        h.update(ram)
        if extra:
            h.update(extra.encode("utf-8"))
        return h.hexdigest()[:16]

    def add_node(self, node: FindingNode) -> tuple[FindingNode, bool]:
        """Insert node deduplicated by `state_fingerprint`. Returns (node, inserted_new)."""
        if node.state_fingerprint in self._fingerprints:
            existing_id = self._fingerprints[node.state_fingerprint]
            return self.nodes[existing_id], False
        self.nodes[node.node_id] = node
        self._fingerprints[node.state_fingerprint] = node.node_id
        return node, True

    def add_edge(self, source_id: str, target_id: str, mechanism: str) -> None:
        if source_id not in self.nodes or target_id not in self.nodes:
            raise KeyError("both source_id and target_id must exist in FindingGraph")
        edge = FindingEdge(source_id=source_id, target_id=target_id, mechanism=mechanism)
        if edge not in self.edges:
            self.edges.append(edge)

    def max_chain_depth(self) -> int:
        if not self.nodes:
            return 0
        adj: dict[str, list[str]] = {nid: [] for nid in self.nodes}
        for e in self.edges:
            adj[e.source_id].append(e.target_id)
        memo: dict[str, int] = {}

        def dfs(u: str, seen: set[str]) -> int:
            if u in memo:
                return memo[u]
            best = 1
            for v in adj[u]:
                if v not in seen:
                    best = max(best, 1 + dfs(v, seen | {v}))
            memo[u] = best
            return best

        return max(dfs(nid, {nid}) for nid in self.nodes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "max_chain_depth": self.max_chain_depth(),
            "nodes": [asdict(n) for n in self.nodes.values()],
            "edges": [asdict(e) for e in self.edges],
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> FindingGraph:
        raw = json.loads(path.read_text(encoding="utf-8"))
        g = cls()
        for n in raw.get("nodes", []):
            g.add_node(FindingNode(**n))
        for e in raw.get("edges", []):
            g.add_edge(e["source_id"], e["target_id"], e["mechanism"])
        return g
