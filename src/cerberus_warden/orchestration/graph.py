"""A tiny, dependency-free state-graph engine.

Its API deliberately mirrors LangGraph (`add_node` / `add_edge` /
`add_conditional_edges` / `set_entry` / `compile` / `invoke`) so that Phase 3 can swap in
LangGraph as an optional backend without reshaping the teams. Shipping a pure-Python engine
too means the orchestrator runs with zero extra dependencies and behaves identically offline
— which matters for a security product that minimizes attack surface (see SECURITY.md).

A node is `fn(state) -> state`. Routing is either a static edge or a conditional router
`fn(state) -> next_node_name`. The engine guards against runaway loops with a step cap.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Generic, TypeVar

S = TypeVar("S")

START = "__start__"
END = "__end__"

NodeFn = Callable[[S], S]
Router = Callable[[S], str]


class GraphError(Exception):
    pass


class StateGraph(Generic[S]):
    def __init__(self) -> None:
        self._nodes: dict[str, NodeFn[S]] = {}
        self._edges: dict[str, str] = {}
        self._routers: dict[str, tuple[Router[S], frozenset[str]]] = {}
        self._entry: str | None = None

    def add_node(self, name: str, fn: NodeFn[S]) -> "StateGraph[S]":
        if name in (START, END):
            raise GraphError(f"{name!r} is reserved")
        if name in self._nodes:
            raise GraphError(f"duplicate node {name!r}")
        self._nodes[name] = fn
        return self

    def add_edge(self, src: str, dst: str) -> "StateGraph[S]":
        if src in self._routers:
            raise GraphError(f"node {src!r} already has conditional routing")
        self._edges[src] = dst
        return self

    def add_conditional_edges(self, src: str, router: Router[S], targets: set[str]) -> "StateGraph[S]":
        if src in self._edges:
            raise GraphError(f"node {src!r} already has a static edge")
        self._routers[src] = (router, frozenset(targets))
        return self

    def set_entry(self, name: str) -> "StateGraph[S]":
        self._entry = name
        return self

    def compile(self) -> "CompiledGraph[S]":
        if self._entry is None:
            raise GraphError("no entry node set")
        reachable_targets = set(self._edges.values()) | {
            t for _, targets in self._routers.values() for t in targets
        }
        for name in {self._entry, *reachable_targets} - {END}:
            if name not in self._nodes:
                raise GraphError(f"edge targets undefined node {name!r}")
        for name in self._nodes:
            if name not in self._edges and name not in self._routers:
                raise GraphError(f"node {name!r} has no outgoing edge (use {END!r} to finish)")
        return CompiledGraph(self._nodes, self._edges, self._routers, self._entry)


class CompiledGraph(Generic[S]):
    def __init__(self, nodes, edges, routers, entry):
        self._nodes = nodes
        self._edges = edges
        self._routers = routers
        self._entry = entry

    def _next(self, node: str, state: S) -> str:
        if node in self._edges:
            return self._edges[node]
        router, targets = self._routers[node]
        dst = router(state)
        if dst not in targets and dst != END:
            raise GraphError(f"router from {node!r} returned {dst!r}, not in {sorted(targets)}")
        return dst

    def invoke(self, state: S, max_steps: int = 1000, on_step: Callable[[str, S], None] | None = None) -> S:
        node = self._entry
        for _ in range(max_steps):
            if node == END:
                return state
            state = self._nodes[node](state)
            if on_step:
                on_step(node, state)
            node = self._next(node, state)
        raise GraphError(f"graph did not reach {END} within {max_steps} steps (possible infinite loop)")
