"""Epistemic Runtime Trust-Boundary & Lethal-Trifecta Topology Mapper."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass
class CapabilityNode:
    node_id: str
    role: str
    visibility: str


@dataclass
class TrustEdge:
    src: str
    dst: str
    inhibited: bool = False
    control_note: str = ""


def analyze_runtime_topology(nodes: list[CapabilityNode], edges: list[TrustEdge]) -> dict[str, Any]:
    node_map = {n.node_id: n for n in nodes}
    adj: dict[str, list[TrustEdge]] = {n.node_id: [] for n in nodes}
    for e in edges:
        adj.setdefault(e.src, []).append(e)

    def reachable_uninhibited(start_ids: list[str]) -> set[str]:
        seen = set(start_ids)
        q = deque(start_ids)
        while q:
            cur = q.popleft()
            for edge in adj.get(cur, []):
                if not edge.inhibited and edge.dst not in seen:
                    seen.add(edge.dst)
                    q.append(edge.dst)
        return seen

    sources = [n.node_id for n in nodes if n.role == "UNTRUSTED_SOURCE"]
    vaults = [n.node_id for n in nodes if n.role == "PRIVILEGED_VAULT"]
    sinks = [n.node_id for n in nodes if n.role == "EGRESS_SINK"]

    from_sources = reachable_uninhibited(sources)
    tainted_contexts = [nid for nid in from_sources if node_map[nid].role == "AGENT_CONTEXT"]
    from_vaults = reachable_uninhibited(vaults)
    coalesced = [nid for nid in tainted_contexts if nid in from_vaults or any(v in reachable_uninhibited([nid]) for v in vaults)]
    from_coalesced = reachable_uninhibited(coalesced)
    exposed_sinks = [s for s in sinks if s in from_coalesced]

    unmarked_zones = [n.node_id for n in nodes if n.visibility == "[OPAQUE]"]

    mermaid = ["flowchart LR"]
    for n in nodes:
        mermaid.append(f'  {n.node_id}["{n.node_id} ({n.role}) {n.visibility}"]')
    for e in edges:
        arrow = "-->" if e.inhibited else "-.->"
        lbl = f"|{e.control_note}|" if e.control_note else ""
        mermaid.append(f"  {e.src} {arrow}{lbl} {e.dst}")

    return {
        "lethal_trifecta_detected": len(exposed_sinks) > 0,
        "exposed_egress_sinks": exposed_sinks,
        "unmarked_opaque_zones": unmarked_zones,
        "mermaid_diagram": "\n".join(mermaid),
    }
