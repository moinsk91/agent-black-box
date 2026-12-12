from __future__ import annotations

from functools import lru_cache

from .settings import GraphBuilderSettings
from .store import GraphStore, Neo4jGraphStore


@lru_cache
def get_settings() -> GraphBuilderSettings:
    return GraphBuilderSettings()


@lru_cache
def _neo4j_store() -> Neo4jGraphStore:
    settings = get_settings()
    return Neo4jGraphStore(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)


def get_graph_store() -> GraphStore:
    return _neo4j_store()


def check_neo4j() -> bool:
    return _neo4j_store().verify()
