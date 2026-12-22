# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""PostgreSQL Connection Pooling & Invalidation-Coherent Caching for ABBX Runtime Defense v1.3.0 (Batches 2 & 3).

Features:
- Uses `psycopg_pool.ConnectionPool` when installed (CI PostgreSQL 16 & production-like Docker builds),
  with an API-compatible bounded thread-safe persistent connection queue fallback when running in
  minimal offline environments where only `psycopg` core is installed.
- Bounded min/max connections, configurable acquisition timeout (`PoolExhaustedError`), idle connection
  health checks (`SELECT 1`), automatic rollback on transaction/statement failure, graceful shutdown,
  safe reopen after restart, and connection lifecycle/contention/utilization telemetry.
- `InvalidationCoherentCache` eliminates redundant read round-trips for immutable/rarely-mutated
  policy versions, authority grants, and active containment lists while invalidating immediately
  upon any revocation, grant update, containment change, or policy activation/rollback.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import queue
import statistics
from threading import RLock
import time
from typing import Any, Iterator

from .storage import DefenseStorageError


class PoolExhaustedError(DefenseStorageError):
    """Raised when all pooled PostgreSQL connections are busy past acquire_timeout_seconds."""


@dataclass(frozen=True)
class DefensePoolConfig:
    min_size: int = 2
    max_size: int = 16
    acquire_timeout_seconds: float = 5.0
    connect_timeout_seconds: int = 5
    max_idle_seconds: float = 300.0
    health_check_on_checkout: bool = True
    health_check_idle_threshold_seconds: float = 15.0
    # v1.7.1: checkout liveness policy.
    #   "adaptive"    (default) non-blocking socket peek only when a connection has been idle for
    #                 >= liveness_peek_idle_threshold_seconds, was last used before the most recent
    #                 confirmed connection-loss epoch, or is brand new. Hot connections skip the peek.
    #   "always"      v1.7.0 behaviour: peek on every checkout.
    #   "legacy_v160" v1.6.0 behaviour (no peek): BENCHMARK BASELINE ONLY, never a production profile.
    liveness_mode: str = "adaptive"
    liveness_peek_idle_threshold_seconds: float = 0.25

    def validated(self) -> DefensePoolConfig:
        min_s = max(1, int(self.min_size))
        max_s = max(min_s, int(self.max_size))
        return DefensePoolConfig(
            min_size=min_s,
            max_size=max_s,
            acquire_timeout_seconds=max(0.05, float(self.acquire_timeout_seconds)),
            connect_timeout_seconds=max(1, int(self.connect_timeout_seconds)),
            max_idle_seconds=max(5.0, float(self.max_idle_seconds)),
            health_check_on_checkout=bool(self.health_check_on_checkout),
            health_check_idle_threshold_seconds=max(0.0, float(self.health_check_idle_threshold_seconds)),
            liveness_mode=(
                self.liveness_mode if self.liveness_mode in {"adaptive", "always", "legacy_v160"} else "adaptive"
            ),
            liveness_peek_idle_threshold_seconds=max(0.0, float(self.liveness_peek_idle_threshold_seconds)),
        )


class InvalidationCoherentCache:
    """Generation-stamped TTL cache invalidated atomically on any security state mutation."""

    def __init__(self, *, ttl_seconds: float = 2.0, max_entries: int = 1024) -> None:
        self._lock = RLock()
        self._ttl = max(0.0, float(ttl_seconds))
        self._max_entries = max(32, int(max_entries))
        self._generation: int = 1
        self._entries: dict[str, tuple[int, float, Any]] = {}
        self._hits: int = 0
        self._misses: int = 0
        self._invalidations: int = 0

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def get(self, key: str) -> tuple[bool, Any]:
        if self._ttl <= 0.0:
            return False, None
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return False, None
            gen, exp, val = entry
            if gen != self._generation or now >= exp:
                self._entries.pop(key, None)
                self._misses += 1
                return False, None
            self._hits += 1
            return True, val

    def put(self, key: str, value: Any, *, expected_generation: int | None = None) -> None:
        if self._ttl <= 0.0:
            return
        now = time.monotonic()
        with self._lock:
            if expected_generation is not None and expected_generation != self._generation:
                # A concurrent revocation/policy mutation happened while caller queried DB; skip caching stale read!
                return
            if len(self._entries) >= self._max_entries:
                self._entries.clear()
            self._entries[key] = (self._generation, now + self._ttl, value)

    def invalidate_all(self) -> int:
        with self._lock:
            self._generation += 1
            self._invalidations += 1
            self._entries.clear()
            return self._generation

    def snapshot_metrics(self) -> dict[str, Any]:
        with self._lock:
            total = self._hits + self._misses
            return {
                "generation": self._generation,
                "cached_entries": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
                "hit_ratio": round(self._hits / total, 4) if total else 0.0,
                "invalidations": self._invalidations,
                "ttl_seconds": self._ttl,
            }


class DefenseConnectionPool:
    """Bounded PostgreSQL connection pool wrapping `psycopg_pool.ConnectionPool` with lifecycle metrics."""

    def __init__(
        self,
        dsn: str,
        config: DefensePoolConfig | None = None,
        *,
        auto_open: bool = True,
        lazy_open: bool = True,
    ) -> None:
        self._dsn = dsn
        self._config = (config or DefensePoolConfig()).validated()
        self._metrics_lock = RLock()
        self._closed = True
        self._explicitly_closed = False
        self._lazy_open = bool(lazy_open)
        self._backend_driver = "uninitialized"
        self._pg_pool: Any = None
        self._conn_last_used: dict[int, float] = {}
        # v1.7.1 liveness telemetry & confirmed-connection-loss epoch (monotonic seconds).
        self._invalidation_epoch: float = 0.0
        self._liveness_peeks: int = 0
        self._liveness_fast_skips: int = 0
        self._liveness_full_checks: int = 0
        self._stale_eviction_epochs: int = 0
        self._fallback_queue: queue.LifoQueue[tuple[Any, float]] | None = None
        self._fallback_created: int = 0

        # Telemetry counters
        self._in_use: int = 0
        self._peak_in_use: int = 0
        self._total_acquisitions: int = 0
        self._acquire_samples_ms: list[float] = []
        self._exhaustion_events: int = 0
        self._health_checks_passed: int = 0
        self._health_check_failures: int = 0
        self._rollbacks_on_error: int = 0
        self._contention_waits: int = 0
        self._restarts: int = 0

        if auto_open:
            self.open()

    @property
    def config(self) -> DefensePoolConfig:
        return self._config

    @property
    def backend_driver(self) -> str:
        return self._backend_driver

    @property
    def is_closed(self) -> bool:
        with self._metrics_lock:
            return self._closed

    def open(self) -> None:
        with self._metrics_lock:
            if not self._closed:
                return
            self._explicitly_closed = False
            try:
                import psycopg_pool  # type: ignore[import-not-found]
                from psycopg.rows import dict_row

                self._full_check = psycopg_pool.ConnectionPool.check_connection
                check_cb = self._checkout_liveness if self._config.health_check_on_checkout else None
                self._pg_pool = psycopg_pool.ConnectionPool(
                    conninfo=self._dsn,
                    min_size=self._config.min_size,
                    max_size=self._config.max_size,
                    timeout=self._config.acquire_timeout_seconds,
                    max_idle=self._config.max_idle_seconds,
                    check=check_cb,
                    kwargs={
                        "connect_timeout": self._config.connect_timeout_seconds,
                        "row_factory": dict_row,
                    },
                    open=True,
                )
                self._pg_pool.wait(timeout=max(5.0, float(self._config.connect_timeout_seconds) * 2.0))
                self._backend_driver = "psycopg_pool"
                self._closed = False
                return
            except ImportError:
                pass
            except Exception as exc:
                raise DefenseStorageError(
                    f"Failed to initialize psycopg_pool.ConnectionPool: {exc.__class__.__name__}: {exc}"
                ) from exc

            # Bounded stdlib queue fallback using real psycopg connections
            self._fallback_queue = queue.LifoQueue(maxsize=self._config.max_size)
            self._fallback_created = 0
            self._backend_driver = "stdlib_bounded_psycopg_pool"
            try:
                warmed: list[tuple[Any, float]] = []
                for _ in range(self._config.min_size):
                    conn = self._create_raw_psycopg_connection()
                    self._fallback_created += 1
                    warmed.append((conn, time.monotonic()))
                for item in warmed:
                    self._fallback_queue.put_nowait(item)
                self._closed = False
            except Exception as exc:
                for conn, _ in locals().get("warmed", []):
                    try:
                        conn.close()
                    except Exception:
                        pass
                self._fallback_created = 0
                raise DefenseStorageError(
                    f"Failed to open bounded PostgreSQL connection pool: {exc.__class__.__name__}"
                ) from exc

    # ------------------------------------------------------------------
    # v1.7.1 adaptive checkout liveness (replaces v1.7.0 unconditional per-checkout peek)
    # ------------------------------------------------------------------
    _full_check: Any = None  # set in open(); overridable in unit tests

    @staticmethod
    def _socket_is_suspect(conn: Any) -> bool:
        """Non-blocking peek: any readable byte / EOF / bad status on an idle connection is suspect.

        Between transactions a healthy idle PostgreSQL connection has nothing to read, so readable
        data means server-initiated AdminShutdown, FIN/RST, or an async NOTIFY needing a full check.
        """
        import select

        try:
            fd = conn.fileno()
            if fd >= 0:
                readable, _, exceptional = select.select([fd], [], [fd], 0.0)
                if readable or exceptional:
                    return True
            pgconn = getattr(conn, "pgconn", None)
            if pgconn is not None:
                from psycopg import pq

                pgconn.consume_input()
                while pgconn.notifies() is not None:
                    pass
                if pgconn.status != pq.ConnStatus.OK:
                    return True
        except Exception:
            return True
        return False

    def _invalidate_pool_connections(self) -> None:
        """Confirmed connection loss: force every pooled connection through a peek on next checkout."""
        with self._metrics_lock:
            self._invalidation_epoch = time.monotonic()
            self._stale_eviction_epochs += 1

    def _checkout_liveness(self, conn: Any) -> None:
        """psycopg_pool `check` callback. Never retries or executes protected work.

        Safety contract: the peek only narrows a TOCTOU window; it can never close it. A connection
        lost between check and use fails closed at statement time (pre-dispatch: nothing executed;
        post-dispatch: journal stays EXECUTION_STARTED and reconciles to OUTCOME_UNKNOWN, never retried).
        """
        cfg = self._config
        mode = cfg.liveness_mode
        now_m = time.monotonic()
        key = id(conn)
        last_map = self._conn_last_used
        if len(last_map) > max(256, 8 * cfg.max_size):
            last_map.clear()  # bounded; cleared entries just force one full validation per connection
        last_m = last_map.get(key)
        is_new = last_m is None
        idle = (now_m - last_m) if last_m is not None else cfg.health_check_idle_threshold_seconds
        suspect = False
        if mode == "legacy_v160":
            pass
        elif (
            mode == "always"
            or is_new
            or (last_m is not None and last_m <= self._invalidation_epoch)
            or idle >= cfg.liveness_peek_idle_threshold_seconds
        ):
            self._liveness_peeks += 1
            suspect = self._socket_is_suspect(conn)
        else:
            self._liveness_fast_skips += 1
        if (
            is_new
            or suspect
            or conn.closed
            or getattr(conn, "broken", False)
            or idle >= cfg.health_check_idle_threshold_seconds
        ):
            self._liveness_full_checks += 1
            self._full_check(conn)
        last_map[key] = now_m

    @staticmethod
    def _is_connection_loss(exc: BaseException, conn: Any) -> bool:
        try:
            import psycopg

            if isinstance(exc, psycopg.OperationalError):
                return True
        except ImportError:
            pass
        return bool(getattr(conn, "closed", False) or getattr(conn, "broken", False))

    def _create_raw_psycopg_connection(self) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(
            self._dsn,
            connect_timeout=self._config.connect_timeout_seconds,
            row_factory=dict_row,
        )

    def close(self) -> None:
        with self._metrics_lock:
            self._explicitly_closed = True
            if self._closed:
                return
            self._closed = True
            pg_pool = self._pg_pool
            self._pg_pool = None
            fb_q = self._fallback_queue
            self._fallback_queue = None
            self._fallback_created = 0

        if pg_pool is not None:
            try:
                pg_pool.close()
            except Exception:
                pass
        if fb_q is not None:
            while True:
                try:
                    conn, _ = fb_q.get_nowait()
                except queue.Empty:
                    break
                try:
                    conn.close()
                except Exception:
                    pass

    def restart(self) -> None:
        """Safe process/pool restart cycling all connections cleanly."""
        self.close()
        with self._metrics_lock:
            self._restarts += 1
        self.open()

    def _record_acquire(self, wait_ms: float, *, health_checked: bool = False) -> None:
        with self._metrics_lock:
            if health_checked:
                self._health_checks_passed += 1
            self._in_use += 1
            if self._in_use > self._peak_in_use:
                self._peak_in_use = self._in_use
            self._total_acquisitions += 1
            if wait_ms >= 1.0:
                self._contention_waits += 1
            if len(self._acquire_samples_ms) >= 4096:
                self._acquire_samples_ms = self._acquire_samples_ms[-2048:]
            self._acquire_samples_ms.append(wait_ms)

    def _record_release(self, *, rolled_back: bool = False) -> None:
        with self._metrics_lock:
            self._in_use = max(0, self._in_use - 1)
            if rolled_back:
                self._rollbacks_on_error += 1

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.is_closed:
            if self._lazy_open and not self._explicitly_closed:
                self.open()
            else:
                raise DefenseStorageError("PostgreSQL connection pool is closed.")

        t0 = time.perf_counter_ns()
        if self._pg_pool is not None:
            import psycopg_pool  # type: ignore[import-not-found]

            try:
                with self._pg_pool.connection(timeout=self._config.acquire_timeout_seconds) as conn:
                    wait_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                    self._record_acquire(wait_ms, health_checked=self._config.health_check_on_checkout)
                    rolled_back = False
                    try:
                        yield conn
                    except Exception as exc:
                        rolled_back = True
                        if self._is_connection_loss(exc, conn):
                            self._invalidate_pool_connections()
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        raise
                    finally:
                        self._conn_last_used[id(conn)] = time.monotonic()
                        self._record_release(rolled_back=rolled_back)
            except psycopg_pool.PoolTimeout as exc:
                with self._metrics_lock:
                    self._exhaustion_events += 1
                raise PoolExhaustedError(
                    f"PostgreSQL connection pool exhausted (max_size={self._config.max_size}, "
                    f"timeout={self._config.acquire_timeout_seconds}s)."
                ) from exc
            except psycopg_pool.PoolClosed as exc:
                raise DefenseStorageError("PostgreSQL connection pool is closed.") from exc
            return

        # Fallback bounded pool checkout
        fb_q = self._fallback_queue
        if fb_q is None:
            raise DefenseStorageError("PostgreSQL connection pool is not initialized.")

        conn_item: tuple[Any, float] | None = None
        try:
            conn_item = fb_q.get_nowait()
        except queue.Empty:
            can_create = False
            with self._metrics_lock:
                if self._fallback_created < self._config.max_size:
                    self._fallback_created += 1
                    can_create = True
            if can_create:
                try:
                    new_conn = self._create_raw_psycopg_connection()
                    conn_item = (new_conn, time.monotonic())
                except Exception as exc:
                    with self._metrics_lock:
                        self._fallback_created = max(0, self._fallback_created - 1)
                    raise DefenseStorageError(f"PostgreSQL connection creation failed: {exc.__class__.__name__}") from exc
            else:
                try:
                    conn_item = fb_q.get(timeout=self._config.acquire_timeout_seconds)
                except queue.Empty as exc:
                    with self._metrics_lock:
                        self._exhaustion_events += 1
                    raise PoolExhaustedError(
                        f"PostgreSQL connection pool exhausted (max_size={self._config.max_size}, "
                        f"timeout={self._config.acquire_timeout_seconds}s)."
                    ) from exc

        conn, last_used = conn_item
        now_mono = time.monotonic()
        if (
            self._config.health_check_on_checkout
            and (now_mono - last_used) >= self._config.health_check_idle_threshold_seconds
        ):
            try:
                if getattr(conn, "closed", False) or getattr(conn, "broken", False):
                    raise RuntimeError("closed connection")
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
                conn.rollback()
                with self._metrics_lock:
                    self._health_checks_passed += 1
            except Exception:
                with self._metrics_lock:
                    self._health_check_failures += 1
                try:
                    conn.close()
                except Exception:
                    pass
                conn = self._create_raw_psycopg_connection()

        wait_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        self._record_acquire(wait_ms)
        rolled_back = False
        broken = False
        try:
            yield conn
        except Exception:
            rolled_back = True
            try:
                conn.rollback()
            except Exception:
                broken = True
            raise
        finally:
            self._record_release(rolled_back=rolled_back)
            if getattr(conn, "closed", False) or getattr(conn, "broken", False) or broken or self.is_closed:
                try:
                    conn.close()
                except Exception:
                    pass
                with self._metrics_lock:
                    self._fallback_created = max(0, self._fallback_created - 1)
            else:
                try:
                    # Ensure clean IDLE state before returning to pool
                    if getattr(conn.info, "transaction_status", 0) != 0:
                        conn.rollback()
                    fb_q.put_nowait((conn, time.monotonic()))
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    with self._metrics_lock:
                        self._fallback_created = max(0, self._fallback_created - 1)

    def get_metrics(self) -> dict[str, Any]:
        with self._metrics_lock:
            samples = sorted(self._acquire_samples_ms)
            if samples:
                p50 = samples[int(round(0.50 * (len(samples) - 1)))]
                p95 = samples[int(round(0.95 * (len(samples) - 1)))]
                p99 = samples[int(round(0.99 * (len(samples) - 1)))]
                mean_ms = statistics.fmean(samples)
                max_ms = samples[-1]
            else:
                p50 = p95 = p99 = mean_ms = max_ms = 0.0

            open_conns = self._fallback_created
            avail_conns = self._fallback_queue.qsize() if self._fallback_queue is not None else 0
            pg_stats: dict[str, Any] = {}
            if self._pg_pool is not None:
                try:
                    pg_stats = dict(self._pg_pool.get_stats())
                    open_conns = int(pg_stats.get("pool_size", self._in_use))
                    avail_conns = int(pg_stats.get("pool_available", max(0, open_conns - self._in_use)))
                except Exception:
                    open_conns = max(self._config.min_size, self._in_use)
                    avail_conns = max(0, open_conns - self._in_use)

            utilization = round(self._in_use / self._config.max_size, 4) if self._config.max_size else 0.0
            peak_utilization = round(self._peak_in_use / self._config.max_size, 4) if self._config.max_size else 0.0
            return {
                "backend_driver": self._backend_driver,
                "is_closed": self._closed,
                "min_size": self._config.min_size,
                "max_size": self._config.max_size,
                "acquire_timeout_seconds": self._config.acquire_timeout_seconds,
                "open_connections": open_conns,
                "in_use_connections": self._in_use,
                "available_connections": avail_conns,
                "peak_in_use_connections": self._peak_in_use,
                "connection_utilization_ratio": utilization,
                "peak_utilization_ratio": peak_utilization,
                "total_acquisitions": self._total_acquisitions,
                "pool_exhaustion_events": self._exhaustion_events,
                "contention_wait_events": self._contention_waits,
                "health_checks_passed": self._health_checks_passed,
                "health_check_failures": self._health_check_failures,
                "liveness_mode": self._config.liveness_mode,
                "liveness_peeks": self._liveness_peeks,
                "liveness_fast_path_skips": self._liveness_fast_skips,
                "liveness_full_checks": self._liveness_full_checks,
                "connection_loss_invalidation_epochs": self._stale_eviction_epochs,
                "rollbacks_on_error": self._rollbacks_on_error,
                "restarts": self._restarts,
                "acquire_latency_ms": {
                    "median_ms": round(p50, 4),
                    "mean_ms": round(mean_ms, 4),
                    "p95_ms": round(p95, 4),
                    "p99_ms": round(p99, 4),
                    "max_ms": round(max_ms, 4),
                },
                "driver_stats": pg_stats,
            }
