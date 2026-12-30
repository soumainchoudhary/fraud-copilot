"""Graph intelligence service for entity resolution and money mule ring detection using NetworkX."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import networkx as nx
import structlog

logger = structlog.get_logger(__name__)


class EntityGraphService:
    """Multi-entity relationship graph linking cases, bank accounts, UPIs, devices, and IPs."""

    def __init__(self):
        self.graph = nx.Graph()
        self._lock = threading.RLock()

    def _entity_node_id(self, tenant_id: str, prefix: str, raw_id: str) -> str:
        """Scope non-default tenant entity nodes so risk scores cannot bleed across tenants."""
        if tenant_id and tenant_id != "default":
            return f"{tenant_id}:{prefix}:{raw_id}"
        return f"{prefix}:{raw_id}"

    def add_case_to_graph(self, c: dict[str, Any], target_graph: nx.Graph | None = None) -> None:
        """Insert or update a single case and all its linked entity edges in the graph."""
        with self._lock:
            self._add_case_unlocked(c, target_graph=target_graph)

    def _add_case_unlocked(self, c: dict[str, Any], target_graph: nx.Graph | None = None) -> None:
        g = target_graph if target_graph is not None else self.graph
        case_id = c.get("case_id")
        if not case_id:
            return

        case_node = f"case:{case_id}"
        tenant_id = str(c.get("tenant_id", "default") or "default")
        risk_score = float(c.get("risk_score", 0.0))
        g.add_node(
            case_node,
            id=case_node,
            label=case_id,
            entity_type="case",
            risk_score=risk_score,
            status=c.get("status", "open"),
            amount=float(c.get("amount", 0.0)),
            tenant_id=tenant_id,
            tags=list(c.get("tags", []) or []),
        )

        # 1. Primary Account
        acc = c.get("account_number")
        acc_node = self._entity_node_id(tenant_id, "acc", acc) if acc else ""
        if acc:
            if not g.has_node(acc_node):
                g.add_node(
                    acc_node,
                    id=acc_node,
                    label=acc,
                    entity_type="account",
                    holder=c.get("account_holder", "Unknown"),
                    risk_score=risk_score,
                    tenant_id=tenant_id,
                )
            else:
                g.nodes[acc_node]["risk_score"] = max(g.nodes[acc_node].get("risk_score", 0.0), risk_score)
            g.add_edge(case_node, acc_node, relation="INVOLVES_ACCOUNT")

        # 2. UPI Identifier
        upi = c.get("upi_id")
        if upi:
            upi_node = self._entity_node_id(tenant_id, "upi", upi)
            if not g.has_node(upi_node):
                g.add_node(upi_node, id=upi_node, label=upi, entity_type="upi", risk_score=risk_score, tenant_id=tenant_id)
            else:
                g.nodes[upi_node]["risk_score"] = max(g.nodes[upi_node].get("risk_score", 0.0), risk_score)
            g.add_edge(case_node, upi_node, relation="ROUTED_VIA_UPI")
            if acc:
                g.add_edge(acc_node, upi_node, relation="LINKED_UPI")

        # 3. Linked Accounts (Mule network bridges)
        for linked in c.get("linked_accounts", []):
            if linked and linked != acc:
                linked_node = self._entity_node_id(tenant_id, "acc", linked)
                if not g.has_node(linked_node):
                    g.add_node(linked_node, id=linked_node, label=linked, entity_type="account", risk_score=risk_score * 0.9, tenant_id=tenant_id)
                g.add_edge(case_node, linked_node, relation="MULE_HOP")
                if acc:
                    g.add_edge(acc_node, linked_node, relation="TRANSFERRED_TO")

        # 4. Device IDs
        for dev in c.get("device_ids", []):
            if dev:
                dev_node = self._entity_node_id(tenant_id, "dev", dev)
                if not g.has_node(dev_node):
                    g.add_node(dev_node, id=dev_node, label=dev, entity_type="device", risk_score=risk_score, tenant_id=tenant_id)
                g.add_edge(case_node, dev_node, relation="ACCESSED_FROM_DEVICE")

        # 5. IP Addresses
        for ip in c.get("ip_addresses", []):
            if ip:
                ip_node = self._entity_node_id(tenant_id, "ip", ip)
                if not g.has_node(ip_node):
                    g.add_node(ip_node, id=ip_node, label=ip, entity_type="ip", risk_score=risk_score, tenant_id=tenant_id)
                g.add_edge(case_node, ip_node, relation="ORIGINATED_FROM_IP")

        # 6. Phone Numbers
        phone = c.get("phone")
        if phone and phone != "N/A":
            phone_node = self._entity_node_id(tenant_id, "phone", phone)
            if not g.has_node(phone_node):
                g.add_node(phone_node, id=phone_node, label=phone, entity_type="phone", risk_score=risk_score, tenant_id=tenant_id)
            g.add_edge(case_node, phone_node, relation="REGISTERED_PHONE")

    def build_graph(self, cases: list[dict[str, Any]]) -> nx.Graph:
        """Construct graph topology from a list of fraud case dictionaries."""
        g = nx.Graph()
        for c in cases:
            self._add_case_unlocked(c, target_graph=g)
        with self._lock:
            self.graph = g
        logger.info("entity_graph_built", nodes=g.number_of_nodes(), edges=g.number_of_edges())
        return g

    def count_verified_case_neighbors(self, node_id: str, tenant_id: str = "default") -> int:
        """Count verified (non-pending-dispute) case nodes linked to an entity within a tenant."""
        with self._lock:
            if not self.graph.has_node(node_id):
                return 0
            count = 0
            for neighbor in self.graph.neighbors(node_id):
                if not str(neighbor).startswith("case:"):
                    continue
                attrs = self.graph.nodes[neighbor]
                if attrs.get("tenant_id", "default") != tenant_id:
                    continue
                tags = set(attrs.get("tags", []) or [])
                if "pending_verification" in tags:
                    continue
                count += 1
            return count

    def get_subgraph_for_case(self, case_id: str, hops: int = 2) -> dict[str, Any]:
        """Extract ego-network subgraph around a case up to specified hop distance."""
        with self._lock:
            g = self.graph
            case_node = f"case:{case_id.upper()}"
            if not g.has_node(case_node):
                matched = [n for n in g.nodes if n.lower() == case_node.lower() or n.lower() == f"case:{case_id.lower()}"]
                if matched:
                    case_node = matched[0]
                else:
                    return {
                        "case_id": case_id,
                        "nodes": [],
                        "edges": [],
                        "metrics": {"total_nodes": 0, "total_edges": 0, "shared_entities": 0},
                    }

            sub_g = nx.ego_graph(g, case_node, radius=hops)

        nodes = []
        for n, attrs in sub_g.nodes(data=True):
            nodes.append({
                "id": n,
                "label": attrs.get("label", n),
                "type": attrs.get("entity_type", "entity"),
                "risk_score": attrs.get("risk_score", 0.0),
                "degree": sub_g.degree(n),
                "is_target": n == case_node,
            })

        edges = []
        for u, v, attrs in sub_g.edges(data=True):
            edges.append({
                "source": u,
                "target": v,
                "relation": attrs.get("relation", "LINKED"),
            })

        # Calculate high-risk shared hubs (nodes with degree > 2 connecting multiple cases)
        shared_hubs = [
            n for n in sub_g.nodes
            if sub_g.degree(n) >= 2 and not n.startswith("case:")
        ]

        metrics = {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "shared_entities": len(shared_hubs),
            "max_degree": max((sub_g.degree(n) for n in sub_g.nodes), default=0),
            "density": round(nx.density(sub_g), 4) if len(nodes) > 1 else 0.0,
        }

        return {
            "case_id": case_id,
            "nodes": nodes,
            "edges": edges,
            "metrics": metrics,
        }

    def detect_mule_rings(self, min_cases: int = 2) -> list[dict[str, Any]]:
        """Identify money mule rings where multiple verified cases connect to shared entities."""
        with self._lock:
            g = self.graph
            rings: list[dict[str, Any]] = []
            if g.number_of_nodes() == 0:
                return rings

            hub_candidates = [
                (node, attrs) for node, attrs in g.nodes(data=True)
                if not str(node).startswith("case:") and g.degree(node) >= min_cases
            ]
            hub_candidates.sort(key=lambda x: g.degree(x[0]), reverse=True)

            seen_rings = set()
            for hub_node, hub_attrs in hub_candidates:
                neighbors = list(g.neighbors(hub_node))
                linked_cases = [
                    n for n in neighbors
                    if str(n).startswith("case:")
                    and "pending_verification" not in set(g.nodes[n].get("tags", []) or [])
                ]

                if len(linked_cases) >= min_cases:
                    ring_key = tuple(sorted(linked_cases))
                    if ring_key in seen_rings:
                        continue
                    seen_rings.add(ring_key)

                    total_amount = sum(g.nodes[c].get("amount", 0.0) for c in linked_cases)
                    avg_risk = sum(g.nodes[c].get("risk_score", 0.0) for c in linked_cases) / len(linked_cases)

                    rings.append({
                        "hub_entity": hub_node,
                        "hub_type": hub_attrs.get("entity_type", "unknown"),
                        "hub_label": hub_attrs.get("label", hub_node),
                        "linked_cases": [c.replace("case:", "") for c in linked_cases],
                        "case_count": len(linked_cases),
                        "total_exposure_amount": round(total_amount, 2),
                        "composite_risk_score": round(avg_risk, 4),
                        "ring_classification": "CRITICAL_MULE_HUB" if avg_risk >= 0.8 else "SUSPICIOUS_CLUSTER",
                    })

            return rings


# Singleton instance
graph_service = EntityGraphService()


def get_graph_service() -> EntityGraphService:
    """Retrieve singleton entity graph service, auto-populated from case database if empty."""
    global graph_service
    if graph_service.graph.number_of_nodes() == 0:
        cases_file = Path("data/synthetic_cases.json")
        if cases_file.exists():
            try:
                with open(cases_file, "r", encoding="utf-8") as f:
                    cases = json.load(f)
                graph_service.build_graph(cases)
            except Exception as e:
                logger.error("failed_initializing_graph_from_file", error=str(e))
    return graph_service
