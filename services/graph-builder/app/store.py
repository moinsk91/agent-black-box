from __future__ import annotations

from collections import defaultdict, deque
from threading import Lock
from typing import Protocol

from packages.causal_graph import AuthorityPath, CausalPath, EdgeType, GraphEdge, GraphNode, GraphProjection, NodeType


class GraphStore(Protocol):
    def project(self, projection: GraphProjection) -> tuple[int, int]: ...
    def run_graph(self, run_id: str) -> tuple[list[GraphNode], list[GraphEdge]]: ...
    def causal_path(self, run_id: str, *, start_key: str, end_key: str) -> CausalPath | None: ...
    def authority_path(self, run_id: str, *, start_key: str, end_key: str) -> AuthorityPath | None: ...
    def find_state_key(self, run_id: str, resource_id: str) -> str | None: ...


class InMemoryGraphStore:
    """Test store with the same deterministic edge semantics as Neo4j."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[str, GraphEdge] = {}
        self._edge_evidence: dict[str, list[str]] = {}
        self._lock = Lock()

    def clear(self) -> None:
        with self._lock:
            self._nodes.clear()
            self._edges.clear()
            self._edge_evidence.clear()

    def project(self, projection: GraphProjection) -> tuple[int, int]:
        with self._lock:
            for node in projection.nodes:
                previous = self._nodes.get(node.key)
                if previous is None:
                    self._nodes[node.key] = node
                else:
                    merged = {**previous.properties, **node.properties}
                    self._nodes[node.key] = GraphNode(
                        key=node.key,
                        node_type=node.node_type,
                        display_name=node.display_name or previous.display_name,
                        properties=merged,
                    )
            for edge in projection.edges:
                if edge.key not in self._edges:
                    self._edges[edge.key] = edge
                    self._edge_evidence[edge.key] = [edge.event_id]
                elif edge.event_id not in self._edge_evidence[edge.key]:
                    self._edge_evidence[edge.key].append(edge.event_id)
                    existing = self._edges[edge.key]
                    self._edges[edge.key] = GraphEdge(
                        source=existing.source,
                        target=existing.target,
                        edge_type=existing.edge_type,
                        run_id=existing.run_id,
                        event_id=existing.event_id,
                        evidence_class=(
                            "CORROBORATED"
                            if edge.evidence_class == "CORROBORATED" or existing.evidence_class == "CORROBORATED"
                            else existing.evidence_class
                        ),
                        confidence=max(existing.confidence, edge.confidence),
                        integrity="verified" if "verified" in {existing.integrity, edge.integrity} else existing.integrity,
                        properties={**existing.properties, **edge.properties},
                    )
        return len(projection.nodes), len(projection.edges)

    def _run_edges(self, run_id: str) -> list[GraphEdge]:
        return [edge for edge in self._edges.values() if edge.run_id == run_id]

    def run_graph(self, run_id: str) -> tuple[list[GraphNode], list[GraphEdge]]:
        with self._lock:
            edges = self._run_edges(run_id)
            keys = {key for edge in edges for key in (edge.source, edge.target)}
            nodes = [self._nodes[key] for key in keys if key in self._nodes]
            return sorted(nodes, key=lambda n: n.key), sorted(edges, key=lambda e: e.key)

    def find_state_key(self, run_id: str, resource_id: str) -> str | None:
        resource_key = f"resource:{resource_id}"
        with self._lock:
            for edge in self._run_edges(run_id):
                if (
                    edge.source == resource_key
                    and edge.edge_type == EdgeType.STATE_CHANGED_TO
                    and edge.target.startswith("state:")
                ):
                    return edge.target
        return None

    def causal_path(self, run_id: str, *, start_key: str, end_key: str) -> CausalPath | None:
        allowed = {
            EdgeType.RECEIVED_INPUT,
            EdgeType.CONSUMED_BY,
            EdgeType.DELEGATED,
            EdgeType.INVOKED,
            EdgeType.USED_IDENTITY,
            EdgeType.TARGETED,
            EdgeType.STATE_CHANGED_TO,
        }
        with self._lock:
            adjacency: dict[str, list[GraphEdge]] = defaultdict(list)
            for edge in self._run_edges(run_id):
                if edge.edge_type in allowed:
                    adjacency[edge.source].append(edge)

            queue: deque[tuple[str, list[GraphEdge]]] = deque([(start_key, [])])
            visited = {start_key}
            found: list[GraphEdge] | None = None
            while queue:
                current, path = queue.popleft()
                if current == end_key:
                    found = path
                    break
                for edge in adjacency.get(current, []):
                    if edge.target in visited:
                        continue
                    visited.add(edge.target)
                    queue.append((edge.target, [*path, edge]))

            if found is None:
                return None
            node_keys = [start_key, *[edge.target for edge in found]]
            nodes = tuple(self._nodes[key] for key in node_keys)
            confidence = min((edge.confidence for edge in found), default=1.0)
            return CausalPath(run_id=run_id, nodes=nodes, edges=tuple(found), confidence=confidence)

    def authority_path(self, run_id: str, *, start_key: str, end_key: str) -> AuthorityPath | None:
        allowed = {
            EdgeType.ASSIGNED_TO,
            EdgeType.DELEGATED,
            EdgeType.INVOKED,
            EdgeType.USED_IDENTITY,
            EdgeType.GRANTED,
            EdgeType.ALLOWS,
            EdgeType.SCOPED_TO,
        }
        with self._lock:
            adjacency: dict[str, list[GraphEdge]] = defaultdict(list)
            for edge in self._run_edges(run_id):
                if edge.edge_type in allowed:
                    adjacency[edge.source].append(edge)
            for edges in adjacency.values():
                edges.sort(key=lambda edge: edge.key)

            queue: deque[tuple[str, list[GraphEdge]]] = deque([(start_key, [])])
            visited = {start_key}
            found: list[GraphEdge] | None = None
            while queue:
                current, path = queue.popleft()
                if current == end_key:
                    found = path
                    break
                for edge in adjacency.get(current, []):
                    if edge.target in visited:
                        continue
                    visited.add(edge.target)
                    queue.append((edge.target, [*path, edge]))

            if found is None:
                return None
            node_keys = [start_key, *[edge.target for edge in found]]
            nodes = tuple(self._nodes[key] for key in node_keys)
            confidence = min((edge.confidence for edge in found), default=1.0)
            return AuthorityPath(run_id=run_id, nodes=nodes, edges=tuple(found), confidence=confidence)

    def evidence_ids(self, edge_key: str) -> list[str]:
        with self._lock:
            return list(self._edge_evidence.get(edge_key, []))


class Neo4jGraphStore:
    _CONSTRAINTS = (
        "CREATE CONSTRAINT abb_entity_key IF NOT EXISTS FOR (n:Entity) REQUIRE n.entity_key IS UNIQUE",
    )

    def __init__(self, uri: str, user: str, password: str) -> None:
        from neo4j import GraphDatabase

        self._driver = GraphDatabase.driver(uri, auth=(user, password))
        self._schema_ready = False
        self._schema_lock = Lock()

    def close(self) -> None:
        self._driver.close()

    def verify(self) -> bool:
        self._driver.verify_connectivity()
        with self._driver.session() as session:
            return session.run("RETURN 1 AS ok").single()["ok"] == 1

    def _ensure_schema(self) -> None:
        if self._schema_ready:
            return
        with self._schema_lock:
            if self._schema_ready:
                return
            with self._driver.session() as session:
                for statement in self._CONSTRAINTS:
                    session.run(statement).consume()
            self._schema_ready = True

    @staticmethod
    def _node_params(node: GraphNode) -> dict:
        return {
            "key": node.key,
            "node_type": node.node_type.value,
            "display_name": node.display_name,
            "properties": node.properties,
        }

    def project(self, projection: GraphProjection) -> tuple[int, int]:
        self._ensure_schema()

        def write_projection(tx) -> None:
            for node in projection.nodes:
                params = self._node_params(node)
                tx.run(
                    """
                    MERGE (n:Entity {entity_key: $key})
                    SET n.node_type = $node_type,
                        n.display_name = $display_name,
                        n += $properties
                    """,
                    **params,
                ).consume()

            for edge in projection.edges:
                rel_type = edge.edge_type.value
                if rel_type not in {item.value for item in EdgeType}:
                    raise ValueError("unsupported relationship type")
                tx.run(
                    f"""
                    MATCH (a:Entity {{entity_key: $source}})
                    MATCH (b:Entity {{entity_key: $target}})
                    MERGE (a)-[r:{rel_type} {{edge_key: $edge_key}}]->(b)
                    ON CREATE SET r.run_id = $run_id,
                                  r.first_event_id = $event_id,
                                  r.evidence_event_ids = [$event_id],
                                  r.evidence_class = $evidence_class,
                                  r.confidence = $confidence,
                                  r.integrity = $integrity,
                                  r += $properties
                    ON MATCH SET r.evidence_event_ids = CASE
                                      WHEN $event_id IN coalesce(r.evidence_event_ids, [])
                                      THEN coalesce(r.evidence_event_ids, [])
                                      ELSE coalesce(r.evidence_event_ids, []) + $event_id END,
                                 r.evidence_class = CASE
                                      WHEN $evidence_class = 'CORROBORATED' THEN 'CORROBORATED'
                                      ELSE r.evidence_class END,
                                 r.confidence = CASE
                                      WHEN $confidence > coalesce(r.confidence, 0.0) THEN $confidence
                                      ELSE r.confidence END,
                                 r.integrity = CASE
                                      WHEN $integrity = 'verified' THEN 'verified'
                                      ELSE r.integrity END,
                                 r += $properties
                    """,
                    source=edge.source,
                    target=edge.target,
                    edge_key=edge.key,
                    run_id=edge.run_id,
                    event_id=edge.event_id,
                    evidence_class=edge.evidence_class,
                    confidence=edge.confidence,
                    integrity=edge.integrity,
                    properties=edge.properties,
                ).consume()

        with self._driver.session() as session:
            session.execute_write(write_projection)

        return len(projection.nodes), len(projection.edges)

    @staticmethod
    def _node_from_record(raw: dict) -> GraphNode:
        props = dict(raw)
        key = props.pop("entity_key")
        node_type = NodeType(props.pop("node_type"))
        display = props.pop("display_name")
        return GraphNode(key=key, node_type=node_type, display_name=display, properties=props)

    @staticmethod
    def _edge_from_record(source: str, target: str, rel_type: str, raw: dict) -> GraphEdge:
        props = dict(raw)
        event_ids = list(props.pop("evidence_event_ids", []))
        first_event = props.pop("first_event_id", event_ids[0] if event_ids else "unknown")
        props.pop("edge_key", None)
        run_id = props.pop("run_id")
        evidence_class = props.pop("evidence_class", "DIRECT")
        confidence = float(props.pop("confidence", 1.0))
        integrity = props.pop("integrity", "unknown")
        return GraphEdge(
            source=source,
            target=target,
            edge_type=EdgeType(rel_type),
            run_id=run_id,
            event_id=first_event,
            evidence_class=evidence_class,
            confidence=confidence,
            integrity=integrity,
            properties={**props, "evidence_event_ids": event_ids},
        )

    def run_graph(self, run_id: str) -> tuple[list[GraphNode], list[GraphEdge]]:
        self._ensure_schema()
        with self._driver.session() as session:
            records = session.run(
                """
                MATCH (a:Entity)-[r]->(b:Entity)
                WHERE r.run_id = $run_id
                RETURN a, properties(r) AS r, type(r) AS rel_type, b
                ORDER BY r.edge_key
                """,
                run_id=run_id,
            ).data()
        nodes: dict[str, GraphNode] = {}
        edges: list[GraphEdge] = []
        for row in records:
            source = self._node_from_record(dict(row["a"]))
            target = self._node_from_record(dict(row["b"]))
            nodes[source.key] = source
            nodes[target.key] = target
            edges.append(self._edge_from_record(source.key, target.key, row["rel_type"], dict(row["r"].items())))
        return sorted(nodes.values(), key=lambda n: n.key), edges

    def find_state_key(self, run_id: str, resource_id: str) -> str | None:
        self._ensure_schema()
        with self._driver.session() as session:
            record = session.run(
                """
                MATCH (:Entity {entity_key: $resource_key})-[r:STATE_CHANGED_TO]->(s:Entity)
                WHERE r.run_id = $run_id
                RETURN s.entity_key AS state_key
                ORDER BY s.entity_key
                LIMIT 1
                """,
                resource_key=f"resource:{resource_id}",
                run_id=run_id,
            ).single()
        return record["state_key"] if record else None

    def causal_path(self, run_id: str, *, start_key: str, end_key: str) -> CausalPath | None:
        self._ensure_schema()
        allowed = "RECEIVED_INPUT|CONSUMED_BY|DELEGATED|INVOKED|USED_IDENTITY|TARGETED|STATE_CHANGED_TO"
        with self._driver.session() as session:
            record = session.run(
                f"""
                MATCH p = shortestPath((start:Entity {{entity_key: $start_key}})-[:{allowed}*1..12]->(end:Entity {{entity_key: $end_key}}))
                WHERE all(rel IN relationships(p) WHERE rel.run_id = $run_id)
                RETURN nodes(p) AS nodes, relationships(p) AS rels, [rel IN relationships(p) | type(rel)] AS rel_types
                """,
                start_key=start_key,
                end_key=end_key,
                run_id=run_id,
            ).single()
        if not record:
            return None
        raw_nodes = list(record["nodes"])
        raw_rels = list(record["rels"])
        rel_types = list(record["rel_types"])
        nodes = tuple(self._node_from_record(dict(node)) for node in raw_nodes)
        edges: list[GraphEdge] = []
        for index, rel in enumerate(raw_rels):
            source_key = nodes[index].key
            target_key = nodes[index + 1].key
            edges.append(self._edge_from_record(source_key, target_key, rel_types[index], dict(rel.items())))
        confidence = min((edge.confidence for edge in edges), default=1.0)
        return CausalPath(run_id=run_id, nodes=nodes, edges=tuple(edges), confidence=confidence)

    def authority_path(self, run_id: str, *, start_key: str, end_key: str) -> AuthorityPath | None:
        self._ensure_schema()
        allowed = "ASSIGNED_TO|DELEGATED|INVOKED|USED_IDENTITY|GRANTED|ALLOWS|SCOPED_TO"
        with self._driver.session() as session:
            records = session.run(
                f"""
                MATCH (a:Entity)-[r:{allowed}]->(b:Entity)
                WHERE r.run_id = $run_id
                RETURN a.entity_key AS source, properties(r) AS r, type(r) AS rel_type, b.entity_key AS target
                ORDER BY r.edge_key
                """,
                run_id=run_id,
            ).data()

        adjacency: dict[str, list[GraphEdge]] = defaultdict(list)
        nodes_by_key: dict[str, GraphNode] = {}
        with self._driver.session() as session:
            node_records = session.run(
                """
                MATCH (n:Entity)
                WHERE n.entity_key = $start_key OR n.entity_key = $end_key
                   OR EXISTS { MATCH (n)-[r]->() WHERE r.run_id = $run_id }
                   OR EXISTS { MATCH ()-[r]->(n) WHERE r.run_id = $run_id }
                RETURN n
                """,
                start_key=start_key,
                end_key=end_key,
                run_id=run_id,
            ).data()
        for row in node_records:
            node = self._node_from_record(dict(row["n"]))
            nodes_by_key[node.key] = node

        for row in records:
            edge = self._edge_from_record(row["source"], row["target"], row["rel_type"], dict(row["r"].items()))
            adjacency[edge.source].append(edge)
        for edges in adjacency.values():
            edges.sort(key=lambda edge: edge.key)

        queue: deque[tuple[str, list[GraphEdge]]] = deque([(start_key, [])])
        visited = {start_key}
        found: list[GraphEdge] | None = None
        while queue:
            current, path = queue.popleft()
            if current == end_key:
                found = path
                break
            for edge in adjacency.get(current, []):
                if edge.target in visited:
                    continue
                visited.add(edge.target)
                queue.append((edge.target, [*path, edge]))

        if found is None:
            return None
        node_keys = [start_key, *[edge.target for edge in found]]
        nodes = tuple(nodes_by_key[key] for key in node_keys)
        confidence = min((edge.confidence for edge in found), default=1.0)
        return AuthorityPath(run_id=run_id, nodes=nodes, edges=tuple(found), confidence=confidence)




