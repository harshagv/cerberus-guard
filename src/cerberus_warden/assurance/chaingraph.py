"""Attack-chain graph.

Model assets, findings, and the capabilities they grant/require as a graph, then discover
multi-step chains that reach crown-jewel assets and rank them by reachability. This is how
several low-severity facts compose into a critical path (low + low -> critical).

A finding `grants` capabilities and `requires` capabilities (empty = reachable by an external
actor). A chain is an ordered set of findings where each one's requirements are met by the
capabilities available so far, ending at a finding on a crown-jewel asset (or one that grants
a capability naming a crown-jewel asset). Chains are ranked by a reachability score that
rewards reaching higher-criticality assets with fewer, lower-individual-severity steps.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_CRIT_SCORE = {"low": 1, "medium": 2, "high": 3, "crown_jewel": 5}
_SEV_SCORE = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class ChainNode:
    finding_id: str
    asset_id: str
    technique: str
    severity: str
    grants: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class Chain:
    steps: tuple[ChainNode, ...]
    terminal_asset: str
    terminal_criticality: str
    score: float

    @property
    def length(self) -> int:
        return len(self.steps)

    def summary(self) -> dict:
        return {
            "steps": [{"finding": s.finding_id, "asset": s.asset_id, "technique": s.technique,
                       "severity": s.severity} for s in self.steps],
            "terminal_asset": self.terminal_asset,
            "terminal_criticality": self.terminal_criticality,
            "length": self.length,
            "score": round(self.score, 2),
        }


class ChainGraph:
    def __init__(self):
        self.assets: dict[str, str] = {}          # asset_id -> criticality
        self.nodes: list[ChainNode] = []

    def add_asset(self, asset_id: str, criticality: str = "medium") -> None:
        self.assets[asset_id] = criticality

    def add_finding(self, finding_id: str, asset_id: str, technique: str, severity: str,
                    grants: tuple[str, ...] = (), requires: tuple[str, ...] = ()) -> None:
        self.assets.setdefault(asset_id, "medium")
        self.nodes.append(ChainNode(finding_id, asset_id, technique, severity, tuple(grants), tuple(requires)))

    def _score(self, steps: list[ChainNode], terminal_crit: str) -> float:
        # Reward reaching high criticality; reward chains (composition) over single steps;
        # add individual severities but weight the destination most.
        sev = sum(_SEV_SCORE.get(s.severity, 1) for s in steps)
        crit = _CRIT_SCORE.get(terminal_crit, 2)
        composition_bonus = 1.0 + 0.5 * (len(steps) - 1)
        return crit * composition_bonus * (1 + sev / 4)

    def chains(self, max_depth: int = 6) -> list[Chain]:
        """Enumerate reachable chains, best first. Externally-reachable findings (no
        requirements) are chain starts; capabilities accumulate as the chain extends."""
        results: list[Chain] = []

        def extend(path: list[ChainNode], have: frozenset[str]) -> None:
            if path:
                term = path[-1]
                crit = self.assets.get(term.asset_id, "medium")
                results.append(Chain(tuple(path), term.asset_id, crit, self._score(path, crit)))
            if len(path) >= max_depth:
                return
            for node in self.nodes:
                if node in path:
                    continue
                if set(node.requires) <= have:
                    extend(path + [node], have | set(node.grants) | {f"@asset:{node.asset_id}"})

        extend([], frozenset())
        results.sort(key=lambda c: (-c.score, c.length))
        return results

    def critical_chains(self, max_depth: int = 6) -> list[Chain]:
        """Chains that terminate at a high or crown-jewel asset and use more than one step,
        i.e. genuine escalation paths."""
        return [c for c in self.chains(max_depth)
                if c.length >= 2 and c.terminal_criticality in ("high", "crown_jewel")]


def from_findings(findings, scope_assets: dict[str, str]) -> ChainGraph:
    """Build a graph from confirmed findings and the scope's asset criticalities.

    Each finding grants `pwn:<asset>` and requires any capability recorded on it (none by
    default, so single findings are reachable). Richer grant/require edges come from the
    threat-model skill (Phase 5)."""
    g = ChainGraph()
    for asset_id, crit in scope_assets.items():
        g.add_asset(asset_id, crit)
    for f in findings:
        grants = (f"pwn:{f.asset_id}", *(getattr(f, "grants", ()) or ()))
        requires = tuple(getattr(f, "requires", ()) or ())
        g.add_finding(f.id, f.asset_id, f.technique, getattr(f, "severity", None) or "medium",
                      grants=grants, requires=requires)
    return g
