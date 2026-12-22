# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""v1.7.1 regression tests for adaptive pool checkout liveness (Batch 4).

Pure-unit (no PostgreSQL): a real OS socketpair supplies a genuine file descriptor so the
non-blocking `select` peek is exercised for real; the psycopg full-check is injected.
Actual PostgreSQL restart behaviour is verified in CI by scripts/verify_ci_actual_db_backup_restore_and_failover.py.
"""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import time
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

pytest.importorskip("psycopg")
from psycopg import pq  # noqa: E402

from packages.runtime_defense import DefenseConnectionPool, DefensePoolConfig  # noqa: E402


class _FakePgConn:
    def __init__(self, status: Any = pq.ConnStatus.OK) -> None:
        self.status = status
        self.consumed = 0

    def consume_input(self) -> None:
        self.consumed += 1

    def notifies(self) -> None:
        return None


class _FakeConn:
    def __init__(self, sock: socket.socket, *, closed: bool = False, broken: bool = False) -> None:
        self._sock = sock
        self.closed = closed
        self.broken = broken
        self.pgconn = _FakePgConn()

    def fileno(self) -> int:
        return self._sock.fileno()


@pytest.fixture()
def peer_pair():
    a, b = socket.socketpair()
    try:
        yield a, b
    finally:
        a.close()
        b.close()


def _pool(mode: str = "adaptive", **kw: Any) -> tuple[DefenseConnectionPool, list[Any]]:
    cfg = DefensePoolConfig(
        min_size=1, max_size=4, health_check_idle_threshold_seconds=60.0,
        liveness_mode=mode, liveness_peek_idle_threshold_seconds=0.25, **kw,
    )
    pool = DefenseConnectionPool("dbname=unused", cfg, auto_open=False)
    calls: list[Any] = []
    pool._full_check = lambda c: calls.append(c)  # type: ignore[method-assign]
    return pool, calls


def test_adaptive_hot_connection_skips_peek_and_full_check(peer_pair) -> None:
    pool, calls = _pool()
    conn = _FakeConn(peer_pair[0])
    pool._conn_last_used[id(conn)] = time.monotonic() - 0.01
    pool._checkout_liveness(conn)
    assert (pool._liveness_peeks, pool._liveness_fast_skips, len(calls)) == (0, 1, 0)


def test_adaptive_idle_connection_peeks_but_healthy_needs_no_full_check(peer_pair) -> None:
    pool, calls = _pool()
    conn = _FakeConn(peer_pair[0])
    pool._conn_last_used[id(conn)] = time.monotonic() - 1.0
    pool._checkout_liveness(conn)
    assert pool._liveness_peeks == 1 and conn.pgconn.consumed == 1
    assert calls == []


def test_server_side_close_or_data_on_idle_socket_forces_full_check(peer_pair) -> None:
    pool, calls = _pool()
    conn = _FakeConn(peer_pair[0])
    pool._conn_last_used[id(conn)] = time.monotonic() - 1.0
    peer_pair[1].close()  # simulates server FIN / AdminShutdown becoming readable on our socket
    pool._checkout_liveness(conn)
    assert calls == [conn]


def test_bad_pgconn_status_forces_full_check(peer_pair) -> None:
    pool, calls = _pool()
    conn = _FakeConn(peer_pair[0])
    conn.pgconn.status = pq.ConnStatus.BAD
    pool._conn_last_used[id(conn)] = time.monotonic() - 1.0
    pool._checkout_liveness(conn)
    assert calls == [conn]


def test_confirmed_connection_loss_epoch_forces_peek_on_recently_used_connections(peer_pair) -> None:
    pool, calls = _pool()
    conn = _FakeConn(peer_pair[0])
    pool._conn_last_used[id(conn)] = time.monotonic() - 0.01
    pool._invalidate_pool_connections()  # e.g. AdminShutdown observed on a sibling connection
    peer_pair[1].close()
    pool._checkout_liveness(conn)
    assert pool._liveness_peeks == 1 and calls == [conn]
    assert pool.get_metrics()["connection_loss_invalidation_epochs"] == 1


def test_new_connection_always_fully_validated(peer_pair, monkeypatch: pytest.MonkeyPatch) -> None:
    pool, calls = _pool()
    conn = _FakeConn(peer_pair[0])
    # Simulate a freshly booted Linux VM/container where monotonic clock < health_check_idle_threshold_seconds (60s)
    monkeypatch.setattr(time, "monotonic", lambda: 12.0)
    pool._checkout_liveness(conn)
    assert calls == [conn]


def test_closed_or_broken_connection_always_fully_checked_even_when_hot(peer_pair) -> None:
    pool, calls = _pool()
    for kw in ({"closed": True}, {"broken": True}):
        conn = _FakeConn(peer_pair[0], **kw)
        pool._conn_last_used[id(conn)] = time.monotonic()
        pool._checkout_liveness(conn)
        assert conn in calls


def test_always_mode_reproduces_v170_peek_on_every_checkout(peer_pair) -> None:
    pool, _ = _pool("always")
    conn = _FakeConn(peer_pair[0])
    for _ in range(5):
        pool._conn_last_used[id(conn)] = time.monotonic()
        pool._checkout_liveness(conn)
    assert pool._liveness_peeks == 5 and pool._liveness_fast_skips == 0


def test_legacy_v160_mode_never_peeks(peer_pair) -> None:
    pool, calls = _pool("legacy_v160")
    conn = _FakeConn(peer_pair[0])
    pool._conn_last_used[id(conn)] = time.monotonic() - 1.0
    peer_pair[1].close()
    pool._checkout_liveness(conn)
    assert pool._liveness_peeks == 0 and calls == []


def test_invalid_mode_falls_back_to_adaptive_never_to_weaker_mode() -> None:
    assert DefensePoolConfig(liveness_mode="disabled").validated().liveness_mode == "adaptive"


def test_last_used_map_is_bounded(peer_pair) -> None:
    pool, _ = _pool()
    for i in range(10_000):
        pool._conn_last_used[i] = 1.0
    conn = _FakeConn(peer_pair[0])
    pool._checkout_liveness(conn)
    assert len(pool._conn_last_used) < 300


def test_operational_error_is_classified_as_connection_loss() -> None:
    import psycopg

    dummy = type("C", (), {"closed": False, "broken": False})()
    assert DefenseConnectionPool._is_connection_loss(psycopg.OperationalError("x"), dummy) is True
    assert DefenseConnectionPool._is_connection_loss(ValueError("x"), dummy) is False
    dummy.broken = True
    assert DefenseConnectionPool._is_connection_loss(ValueError("x"), dummy) is True
