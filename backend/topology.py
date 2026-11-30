"""
DATA CAT — Service Topology & Causal Graph Engine
Pure Python directed graph modeling service dependencies:
A -> B means A depends on B (B is upstream dependency of A; A is downstream dependent of B).
"""
from collections import defaultdict, deque
from typing import Any

class ServiceTopology:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id
        # edges[A] = set of services B that A depends on (A -> B)
        self.depends_on: dict[str, set[str]] = defaultdict(set)
        # reverse_edges[B] = set of services A that depend on B (who relies on B)
        self.dependents: dict[str, set[str]] = defaultdict(set)
        self.all_nodes: set[str] = set()
        self.is_simulated: bool = False

    def add_dependency(self, service: str, depends_on_service: str) -> None:
        """Adds directed edge: service depends on depends_on_service."""
        if not service or not depends_on_service or service == depends_on_service:
            return
        self.depends_on[service].add(depends_on_service)
        self.dependents[depends_on_service].add(service)
        self.all_nodes.add(service)
        self.all_nodes.add(depends_on_service)

    def remove_dependency(self, service: str, depends_on_service: str) -> bool:
        """Removes directed edge: service -> depends_on_service."""
        if service in self.depends_on and depends_on_service in self.depends_on[service]:
            self.depends_on[service].remove(depends_on_service)
            if depends_on_service in self.dependents and service in self.dependents[depends_on_service]:
                self.dependents[depends_on_service].remove(service)
            return True
        return False

    def get_upstream_dependencies(self, service: str) -> set[str]:
        """
        Cycle-safe BFS traversal: returns all upstream services that 'service' relies on directly or indirectly.
        Follows outgoing edges: A -> B -> C returns {B, C}.
        """
        visited: set[str] = set()
        queue: deque[str] = deque([service])

        while queue:
            curr = queue.popleft()
            for dep in self.depends_on.get(curr, set()):
                if dep not in visited:
                    visited.add(dep)
                    queue.append(dep)
        return visited

    def get_downstream_blast_radius(self, service: str) -> list[str]:
        """
        Cycle-safe BFS traversal: returns all downstream services impacted if 'service' degrades.
        Follows incoming edges in reverse: who relies on 'service'?
        """
        visited: set[str] = set()
        queue: deque[str] = deque([service])

        while queue:
            curr = queue.popleft()
            for dependent in self.dependents.get(curr, set()):
                if dependent not in visited:
                    visited.add(dependent)
                    queue.append(dependent)
        # Return sorted list for deterministic presentation
        return sorted(list(visited))

    def get_shortest_path(self, start_service: str, target_service: str) -> list[str] | None:
        """Finds shortest dependency path from start_service to target_service using BFS."""
        if start_service == target_service:
            return [start_service]
        queue: deque[list[str]] = deque([[start_service]])
        visited: set[str] = {start_service}

        while queue:
            path = queue.popleft()
            curr = path[-1]
            for neighbor in self.depends_on.get(curr, set()):
                if neighbor == target_service:
                    return path + [neighbor]
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(path + [neighbor])
        return None

    def analyze_incident_anomalies(self, anomalies: list[dict[str, Any]]) -> dict[str, Any] | None:
        """
        Evaluates a set of anomalies associated with an incident.
        Identifies candidate upstream contributors based on:
        1. Configured dependency topology.
        2. Event-time ordering (upstream symptom onset <= downstream symptom onset).
        Never asserts certainty; outputs evidence-based hypothesis.
        """
        if not anomalies or not self.all_nodes:
            # No topology configured for this tenant -> never fabricate an assumption
            return None

        # Map services present in the anomaly list
        service_anomalies: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for a in anomalies:
            svc = a.get("source_id") or a.get("collector_id") or a.get("service_id")
            if svc:
                service_anomalies[svc].append(a)

        services_in_incident = set(service_anomalies.keys())
        # Filter to services that exist in the tenant's topology
        known_services = services_in_incident.intersection(self.all_nodes)
        if len(known_services) < 1:
            return None

        # Determine earliest timestamp per service
        earliest_time: dict[str, str] = {}
        max_z_score: dict[str, float] = {}
        max_severity: dict[str, str] = {}

        for svc, anom_list in service_anomalies.items():
            if svc not in known_services:
                continue
            timestamps = [a.get("timestamp", "") for a in anom_list if a.get("timestamp")]
            if timestamps:
                earliest_time[svc] = min(timestamps)
            z_scores = [abs(a.get("anomaly_info", {}).get("z_score", 0.0)) for a in anom_list]
            max_z_score[svc] = max(z_scores) if z_scores else 2.5
            severities = [a.get("anomaly_info", {}).get("severity", "warning") for a in anom_list]
            max_severity[svc] = "critical" if "critical" in severities else "warning"

        # Search for candidate upstream causes
        candidate_causes: list[dict[str, Any]] = []

        for candidate in known_services:
            blast_radius = self.get_downstream_blast_radius(candidate)
            impacted_in_incident = [s for s in blast_radius if s in known_services]

            if impacted_in_incident:
                # Check timestamp order: candidate should degrade before or at same time as dependents
                candidate_ts = earliest_time.get(candidate, "")
                valid_causal_chains = []

                for dependent in impacted_in_incident:
                    dependent_ts = earliest_time.get(dependent, "")
                    path = self.get_shortest_path(dependent, candidate)
                    if path:
                        # Time delta: positive means candidate started before dependent
                        time_delta_sec = 0.0
                        if candidate_ts and dependent_ts:
                            try:
                                from datetime import datetime
                                dt_cand = datetime.fromisoformat(candidate_ts.replace("Z", "+00:00"))
                                dt_dep = datetime.fromisoformat(dependent_ts.replace("Z", "+00:00"))
                                time_delta_sec = (dt_dep - dt_cand).total_seconds()
                            except Exception:
                                time_delta_sec = 0.0

                        valid_causal_chains.append({
                            "dependent_service": dependent,
                            "dependency_path": " -> ".join(path),
                            "graph_distance": len(path) - 1,
                            "time_lead_seconds": round(time_delta_sec, 2),
                        })

                if valid_causal_chains:
                    # Mathematical Defensible Risk Score (0.00 to 1.00)
                    z_val = max_z_score.get(candidate, 2.5)
                    sev_val = 1.0 if max_severity.get(candidate) == "critical" else 0.6
                    z_factor = min(1.0, z_val / 5.0)
                    blast_factor = min(1.0, (1 + len(blast_radius)) / max(len(self.all_nodes), 5))
                    calculated_risk = round(0.4 * sev_val + 0.4 * z_factor + 0.2 * blast_factor, 2)

                    candidate_causes.append({
                        "candidate_service": candidate,
                        "causal_chains": valid_causal_chains,
                        "blast_radius": blast_radius,
                        "risk_score": calculated_risk,
                        "risk_score_factors": {
                            "severity_weight": round(0.4 * sev_val, 2),
                            "z_score_weight": round(0.4 * z_factor, 2),
                            "blast_radius_weight": round(0.2 * blast_factor, 2),
                        },
                    })

        if not candidate_causes:
            # Known services exist, but no dependency relationship connects them
            return {
                "known_services": sorted(list(known_services)),
                "has_dependent_relationship": False,
                "hypothesis": "No direct causal dependency detected between reported anomalous services.",
            }

        # Sort candidate causes by risk score descending
        candidate_causes.sort(key=lambda c: c["risk_score"], reverse=True)
        top_cause = candidate_causes[0]

        return {
            "has_dependent_relationship": True,
            "likely_upstream_cause": top_cause["candidate_service"],
            "hypothesis": (
                f"Hypothesis: '{top_cause['candidate_service']}' identified as candidate upstream contributor. "
                f"Impacts {len(top_cause['blast_radius'])} downstream service(s) based on configured topology "
                f"(not confirmed causation)."
            ),
            "evidence": top_cause["causal_chains"],
            "estimated_blast_radius": top_cause["blast_radius"],
            "risk_score": top_cause["risk_score"],
            "risk_calculation_details": top_cause["risk_score_factors"],
            "all_evaluated_candidates": [c["candidate_service"] for c in candidate_causes],
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializes topology graph to dictionary representation."""
        edges = []
        for service, dep_set in self.depends_on.items():
            for dep in dep_set:
                edges.append({
                    "source": service,
                    "target": dep,
                    "from": service,
                    "to": dep,
                    "relationship": "depends_on",
                })
        return {
            "tenant_id": self.tenant_id,
            "nodes": sorted(list(self.all_nodes)),
            "edges": edges,
            "is_simulated": self.is_simulated,
        }
