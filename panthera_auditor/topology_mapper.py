"""Epistemic Runtime Trust-Boundary & Lethal-Trifecta Topology Mapper."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import re
from typing import Any

_MERMAID_SAFE_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MERMAID_RESERVED_IDS = frozenset({"end", "subgraph", "graph", "flowchart", "style", "class", "click"})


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

    def __post_init__(self) -> None:
        if not isinstance(self.inhibited, bool):
            raise TypeError(f"TrustEdge.inhibited must be a bool, got {type(self.inhibited)}")


def _mermaid_node_id(raw_id: str, used_ids: dict[str, str]) -> str:
    if raw_id in used_ids:
        return used_ids[raw_id]
    if _MERMAID_SAFE_ID_RE.match(raw_id) and raw_id.lower() not in _MERMAID_RESERVED_IDS:
        candidate = raw_id
    else:
        cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw_id)
        if not cleaned or not (cleaned[0].isalpha() or cleaned[0] == "_"):
            cleaned = f"n_{cleaned}"
        if cleaned.lower() in _MERMAID_RESERVED_IDS:
            cleaned = f"node_{cleaned}"
        candidate = cleaned
    base = candidate
    suffix = 2
    existing_vals = set(used_ids.values())
    while candidate in existing_vals:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used_ids[raw_id] = candidate
    return candidate


def _mermaid_escape_label(text: str) -> str:
    return (
        text.replace("\r", " ")
        .replace("\n", " ")
        .replace('"', "&quot;")
        .replace("|", "&#124;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "&#96;")
    )


def _bfs_uninhibited(
    start_ids: list[str],
    graph: dict[str, list[str]],
) -> tuple[set[str], dict[str, str | None]]:
    seen: set[str] = set()
    parent: dict[str, str | None] = {}
    q: deque[str] = deque()
    for sid in start_ids:
        if sid not in seen:
            seen.add(sid)
            parent[sid] = None
            q.append(sid)
    while q:
        cur = q.popleft()
        for nxt in graph.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                parent[nxt] = cur
                q.append(nxt)
    return seen, parent


def _reconstruct_path(target: str, parent: dict[str, str | None]) -> list[str]:
    if target not in parent:
        return []
    path: list[str] = []
    cur: str | None = target
    while cur is not None:
        path.append(cur)
        cur = parent.get(cur)
    path.reverse()
    return path


def analyze_runtime_topology(nodes: list[CapabilityNode], edges: list[TrustEdge]) -> dict[str, Any]:
    node_map: dict[str, CapabilityNode] = {}
    node_roles: dict[str, str] = {}
    for n in nodes:
        node_map[n.node_id] = n
        node_roles[n.node_id] = n.role.strip().upper()

    fwd_uninhibited: dict[str, list[str]] = {n.node_id: [] for n in nodes}
    rev_uninhibited: dict[str, list[str]] = {n.node_id: [] for n in nodes}
    seen_uninhibited_edges: set[tuple[str, str]] = set()
    dangling_targets: set[str] = set()

    for e in edges:
        if not isinstance(e.inhibited, bool):
            raise TypeError(f"TrustEdge.inhibited must be a bool, got {type(e.inhibited)}")
        if e.src not in node_map:
            dangling_targets.add(e.src)
        if e.dst not in node_map:
            dangling_targets.add(e.dst)
        if not e.inhibited:
            pair = (e.src, e.dst)
            if pair not in seen_uninhibited_edges:
                seen_uninhibited_edges.add(pair)
                fwd_uninhibited.setdefault(e.src, []).append(e.dst)
                rev_uninhibited.setdefault(e.dst, []).append(e.src)

    sources = nodes_order(nodes, {nid for nid, r in node_roles.items() if r == "UNTRUSTED_SOURCE"})
    vaults = nodes_order(nodes, {nid for nid, r in node_roles.items() if r == "PRIVILEGED_VAULT"})
    sinks = nodes_order(nodes, {nid for nid, r in node_roles.items() if r == "EGRESS_SINK"})
    actuators = nodes_order(nodes, {nid for nid, r in node_roles.items() if r == "MUTATING_ACTUATOR"})
    terminal_set = set(sinks) | set(actuators)

    from_sources, src_parent = _bfs_uninhibited(sources, fwd_uninhibited)
    tainted_contexts = [
        nid for nid in nodes_order(nodes, from_sources)
        if node_roles.get(nid) == "AGENT_CONTEXT"
    ]
    from_tainted_contexts, _ = _bfs_uninhibited(tainted_contexts, fwd_uninhibited)
    from_vaults, vault_fwd_parent = _bfs_uninhibited(vaults, fwd_uninhibited)
    can_reach_vault, vault_rev_parent = _bfs_uninhibited(vaults, rev_uninhibited)

    coalesced: list[str] = []
    coalesced_seen: set[str] = set()
    for nid in tainted_contexts:
        if nid in from_vaults or nid in can_reach_vault:
            coalesced.append(nid)
            coalesced_seen.add(nid)
    for n in nodes:
        nid = n.node_id
        if nid in coalesced_seen or nid in terminal_set:
            continue
        if nid in from_tainted_contexts and nid in from_vaults:
            coalesced.append(nid)
            coalesced_seen.add(nid)

    from_coalesced, coal_parent = _bfs_uninhibited(coalesced, fwd_uninhibited)
    exposed_sinks = [s for s in sinks if s in from_coalesced]
    exposed_actuators = [a for a in actuators if a in from_coalesced]

    witness_paths: list[dict[str, Any]] = []
    for terminal in exposed_sinks + exposed_actuators:
        coal_to_term = _reconstruct_path(terminal, coal_parent)
        coal_node = coal_to_term[0] if coal_to_term else ""
        if coal_node in from_vaults:
            vault_link = _reconstruct_path(coal_node, vault_fwd_parent)
        else:
            rev_path = _reconstruct_path(coal_node, vault_rev_parent)
            rev_path.reverse()
            vault_link = rev_path
        src_to_coal = _reconstruct_path(coal_node, src_parent)
        witness_paths.append({
            "target": terminal,
            "target_role": node_roles.get(terminal, ""),
            "coalescence_node": coal_node,
            "source_to_coalescence": src_to_coal,
            "vault_link": vault_link,
            "coalescence_to_target": coal_to_term,
        })

    unmarked_zones = nodes_order(
        nodes,
        {n.node_id for n in nodes if n.visibility.strip().upper() in {"[OPAQUE]", "OPAQUE"}},
    )

    mermaid_ids: dict[str, str] = {}
    mermaid = ["flowchart LR"]
    for n in node_map.values():
        mid = _mermaid_node_id(n.node_id, mermaid_ids)
        lbl = _mermaid_escape_label(f"{n.node_id} ({n.role}) {n.visibility}")
        mermaid.append(f'  {mid}["{lbl}"]')
    for e in edges:
        src_mid = _mermaid_node_id(e.src, mermaid_ids)
        dst_mid = _mermaid_node_id(e.dst, mermaid_ids)
        arrow = "-->" if e.inhibited else "-.->"
        lbl = f"|{_mermaid_escape_label(e.control_note)}|" if e.control_note else ""
        mermaid.append(f"  {src_mid} {arrow}{lbl} {dst_mid}")

    return {
        "lethal_trifecta_detected": len(exposed_sinks) > 0 or len(exposed_actuators) > 0,
        "exposed_egress_sinks": exposed_sinks,
        "exposed_mutating_actuators": exposed_actuators,
        "coalesced_nodes": coalesced,
        "unmarked_opaque_zones": unmarked_zones,
        "dangling_edge_targets": sorted(dangling_targets),
        "witness_paths": witness_paths,
        "mermaid_diagram": "\n".join(mermaid),
    }


def nodes_order(nodes: list[CapabilityNode], subset: set[str]) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for n in nodes:
        if n.node_id in subset and n.node_id not in seen:
            ordered.append(n.node_id)
            seen.add(n.node_id)
    return ordered
