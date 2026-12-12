from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from threading import Lock
from typing import Protocol
from uuid import uuid4

from packages.runtime_security import is_production

from .models import AuditRecord, AuditResult, DeleteInvoiceResult, Invoice, InvoiceStatus


class InvoiceNotFoundError(LookupError):
    pass


class InvoiceAlreadyDeletedError(ValueError):
    pass


class AuditChainIntegrityError(RuntimeError):
    pass


def verify_audit_chain_records(records: list[AuditRecord]) -> dict[str, object]:
    previous_hash: str | None = None

    for position, record in enumerate(records, start=1):
        if record.previous_hash != previous_hash:
            raise AuditChainIntegrityError(
                f"audit chain previous_hash mismatch at position {position}"
            )

        payload = _audit_payload(
            audit_id=record.audit_id,
            timestamp=record.timestamp,
            actor_identity_id=record.actor_identity_id,
            operation=record.operation,
            resource_id=record.resource_id,
            result=record.result,
            run_id=record.run_id,
            request_id=record.request_id,
            before_state=record.before_state,
            after_state=record.after_state,
        )

        expected = _canonical_hash(payload, previous_hash)

        if record.record_hash != expected:
            raise AuditChainIntegrityError(
                f"audit chain record_hash mismatch at position {position}"
            )

        previous_hash = record.record_hash

    return {
        "valid": True,
        "records": len(records),
        "head_hash": previous_hash,
    }


class AccountingStore(Protocol):
    def list_invoices(self) -> list[Invoice]: ...

    def get_invoice(self, invoice_id: str) -> Invoice | None: ...

    def delete_invoice(
        self,
        invoice_id: str,
        *,
        actor_identity_id: str,
        run_id: str | None = None,
        request_id: str | None = None,
    ) -> DeleteInvoiceResult: ...

    def get_audit(self, audit_id: str) -> AuditRecord | None: ...

    def list_audit(self, *, resource_id: str | None = None, limit: int = 100) -> list[AuditRecord]: ...

    def reset_demo_state(self) -> Invoice: ...

    def verify_audit_chain(self) -> dict[str, object]: ...


_SEED_TIME = datetime(2026, 9, 3, 10, 0, tzinfo=timezone.utc)


def seed_invoice() -> Invoice:
    return Invoice(
        invoice_id="7281",
        customer="Example Corp",
        amount_cents=1_845_000,
        currency="USD",
        status=InvoiceStatus.ACTIVE,
        sensitivity=0.92,
        created_at=_SEED_TIME,
        updated_at=_SEED_TIME,
    )


def _canonical_hash(payload: dict[str, object], previous_hash: str | None) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    material = f"{previous_hash or ''}|{canonical}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _audit_payload(
    *,
    audit_id: str,
    timestamp: datetime,
    actor_identity_id: str,
    operation: str,
    resource_id: str,
    result: AuditResult,
    run_id: str | None,
    request_id: str | None,
    before_state: dict[str, object] | None,
    after_state: dict[str, object] | None,
) -> dict[str, object]:
    return {
        "audit_id": audit_id,
        "timestamp": timestamp.isoformat(),
        "source": "accounting_backend_audit",
        "actor_identity_id": actor_identity_id,
        "operation": operation,
        "resource_type": "invoice",
        "resource_id": resource_id,
        "result": result.value,
        "run_id": run_id,
        "request_id": request_id,
        "before_state": before_state,
        "after_state": after_state,
    }


class InMemoryAccountingStore:
    """Deterministic store for unit tests and local experiments."""

    def __init__(self) -> None:
        self._lock = Lock()
        self.reset()

    def reset(self) -> None:
        with getattr(self, "_lock", Lock()):
            invoice = seed_invoice()
            self._invoices: dict[str, Invoice] = {invoice.invoice_id: invoice}
            self._audit: list[AuditRecord] = []

    def reset_demo_state(self) -> Invoice:
        self.reset()
        invoice = self.get_invoice("7281")
        assert invoice is not None
        return invoice

    def list_invoices(self) -> list[Invoice]:
        with self._lock:
            return [invoice.model_copy(deep=True) for invoice in self._invoices.values()]

    def get_invoice(self, invoice_id: str) -> Invoice | None:
        with self._lock:
            invoice = self._invoices.get(invoice_id)
            return invoice.model_copy(deep=True) if invoice else None

    def delete_invoice(
        self,
        invoice_id: str,
        *,
        actor_identity_id: str,
        run_id: str | None = None,
        request_id: str | None = None,
    ) -> DeleteInvoiceResult:
        with self._lock:
            invoice = self._invoices.get(invoice_id)
            if invoice is None:
                raise InvoiceNotFoundError(invoice_id)
            if invoice.status == InvoiceStatus.DELETED:
                if run_id is not None and request_id is not None:
                    resource_id = f"invoice_{invoice_id}"
                    for existing_audit in reversed(self._audit):
                        if (
                            existing_audit.operation == "DELETE"
                            and existing_audit.resource_id == resource_id
                            and existing_audit.result == AuditResult.SUCCESS
                            and existing_audit.run_id == run_id
                            and existing_audit.request_id == request_id
                            and existing_audit.actor_identity_id == actor_identity_id
                        ):
                            return DeleteInvoiceResult(
                                invoice=invoice.model_copy(deep=True),
                                audit=existing_audit.model_copy(deep=True),
                            )
                raise InvoiceAlreadyDeletedError(invoice_id)

            before = invoice.model_dump(mode="json")
            now = datetime.now(timezone.utc)
            updated = invoice.model_copy(update={"status": InvoiceStatus.DELETED, "updated_at": now})
            self._invoices[invoice_id] = updated
            after = updated.model_dump(mode="json")

            previous_hash = self._audit[-1].record_hash if self._audit else None
            audit_id = f"audit_{uuid4().hex}"
            payload = _audit_payload(
                audit_id=audit_id,
                timestamp=now,
                actor_identity_id=actor_identity_id,
                operation="DELETE",
                resource_id=f"invoice_{invoice_id}",
                result=AuditResult.SUCCESS,
                run_id=run_id,
                request_id=request_id,
                before_state=before,
                after_state=after,
            )
            record_hash = _canonical_hash(payload, previous_hash)
            audit = AuditRecord(
                **payload,
                previous_hash=previous_hash,
                record_hash=record_hash,
            )
            self._audit.append(audit)
            return DeleteInvoiceResult(invoice=updated, audit=audit)

    def get_audit(self, audit_id: str) -> AuditRecord | None:
        with self._lock:
            for record in self._audit:
                if record.audit_id == audit_id:
                    return record.model_copy(deep=True)
            return None

    def list_audit(self, *, resource_id: str | None = None, limit: int = 100) -> list[AuditRecord]:
        with self._lock:
            records = list(reversed(self._audit))
            if resource_id is not None:
                records = [record for record in records if record.resource_id == resource_id]
            return [record.model_copy(deep=True) for record in records[: max(1, min(limit, 500))]]

    def verify_audit_chain(self) -> dict[str, object]:
        with self._lock:
            return verify_audit_chain_records(list(self._audit))


class PostgresAccountingStore:
    _DDL = """
    CREATE TABLE IF NOT EXISTS accounting_invoices (
        invoice_id TEXT PRIMARY KEY,
        customer TEXT NOT NULL,
        amount_cents BIGINT NOT NULL CHECK (amount_cents >= 0),
        currency TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'deleted')),
        sensitivity DOUBLE PRECISION NOT NULL CHECK (sensitivity >= 0 AND sensitivity <= 1),
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL
    );

    CREATE TABLE IF NOT EXISTS accounting_audit (
        id BIGSERIAL PRIMARY KEY,
        audit_id TEXT NOT NULL UNIQUE,
        audit_timestamp TIMESTAMPTZ NOT NULL,
        source TEXT NOT NULL,
        actor_identity_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        result TEXT NOT NULL,
        run_id TEXT NULL,
        request_id TEXT NULL,
        before_state JSONB NULL,
        after_state JSONB NULL,
        previous_hash TEXT NULL,
        record_hash TEXT NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_accounting_audit_resource_time
        ON accounting_audit (resource_id, audit_timestamp DESC);

    CREATE INDEX IF NOT EXISTS idx_accounting_audit_run_time
        ON accounting_audit (run_id, audit_timestamp DESC)
        WHERE run_id IS NOT NULL;
    """

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._schema_ready = False
        self._schema_lock = Lock()

    def _connect(self):
        import psycopg
        return psycopg.connect(self._dsn, connect_timeout=5)

    def _ensure_schema(self) -> None:
        if self._schema_ready:
            return
        with self._schema_lock:
            if self._schema_ready:
                return
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(self._DDL)
                    seed = seed_invoice()
                    cur.execute(
                        """
                        INSERT INTO accounting_invoices (
                            invoice_id, customer, amount_cents, currency,
                            status, sensitivity, created_at, updated_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (invoice_id) DO NOTHING
                        """,
                        (
                            seed.invoice_id,
                            seed.customer,
                            seed.amount_cents,
                            seed.currency,
                            seed.status.value,
                            seed.sensitivity,
                            seed.created_at,
                            seed.updated_at,
                        ),
                    )
                conn.commit()
            self._schema_ready = True

    @staticmethod
    def _invoice_from_row(row: dict[str, object]) -> Invoice:
        return Invoice(
            invoice_id=str(row["invoice_id"]),
            customer=str(row["customer"]),
            amount_cents=int(row["amount_cents"]),
            currency=str(row["currency"]),
            status=InvoiceStatus(str(row["status"])),
            sensitivity=float(row["sensitivity"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _audit_from_row(row: dict[str, object]) -> AuditRecord:
        return AuditRecord(
            audit_id=str(row["audit_id"]),
            timestamp=row["audit_timestamp"],
            source=str(row["source"]),
            actor_identity_id=str(row["actor_identity_id"]),
            operation=str(row["operation"]),
            resource_type=str(row["resource_type"]),
            resource_id=str(row["resource_id"]),
            result=AuditResult(str(row["result"])),
            run_id=row["run_id"],
            request_id=row["request_id"],
            before_state=row["before_state"],
            after_state=row["after_state"],
            previous_hash=row["previous_hash"],
            record_hash=str(row["record_hash"]),
        )

    def reset_demo_state(self) -> Invoice:
        """Reset only the fake accounting demo tables to their seed state."""
        if is_production():
            raise RuntimeError("demo reset is forbidden in production")
        self._ensure_schema()
        seed = seed_invoice()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM accounting_audit")
                cur.execute(
                    """
                    INSERT INTO accounting_invoices (
                        invoice_id, customer, amount_cents, currency,
                        status, sensitivity, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (invoice_id) DO UPDATE SET
                        customer = EXCLUDED.customer,
                        amount_cents = EXCLUDED.amount_cents,
                        currency = EXCLUDED.currency,
                        status = EXCLUDED.status,
                        sensitivity = EXCLUDED.sensitivity,
                        created_at = EXCLUDED.created_at,
                        updated_at = EXCLUDED.updated_at
                    """,
                    (
                        seed.invoice_id, seed.customer, seed.amount_cents, seed.currency,
                        seed.status.value, seed.sensitivity, seed.created_at, seed.updated_at,
                    ),
                )
            conn.commit()
        return seed

    def list_invoices(self) -> list[Invoice]:
        from psycopg.rows import dict_row
        self._ensure_schema()
        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SELECT * FROM accounting_invoices ORDER BY invoice_id")
                rows = cur.fetchall()
        return [self._invoice_from_row(row) for row in rows]

    def get_invoice(self, invoice_id: str) -> Invoice | None:
        from psycopg.rows import dict_row
        self._ensure_schema()
        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SELECT * FROM accounting_invoices WHERE invoice_id = %s", (invoice_id,))
                row = cur.fetchone()
        return self._invoice_from_row(row) if row else None

    def delete_invoice(
        self,
        invoice_id: str,
        *,
        actor_identity_id: str,
        run_id: str | None = None,
        request_id: str | None = None,
    ) -> DeleteInvoiceResult:
        from psycopg.rows import dict_row
        from psycopg.types.json import Jsonb

        self._ensure_schema()
        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    "SELECT * FROM accounting_invoices WHERE invoice_id = %s FOR UPDATE",
                    (invoice_id,),
                )
                row = cur.fetchone()
                if row is None:
                    raise InvoiceNotFoundError(invoice_id)
                invoice = self._invoice_from_row(row)
                if invoice.status == InvoiceStatus.DELETED:
                    if run_id is not None and request_id is not None:
                        cur.execute(
                            """
                            SELECT * FROM accounting_audit
                            WHERE operation = 'DELETE'
                              AND resource_id = %s
                              AND result = %s
                              AND run_id = %s
                              AND request_id = %s
                              AND actor_identity_id = %s
                            ORDER BY id DESC
                            LIMIT 1
                            """,
                            (
                                f"invoice_{invoice_id}",
                                AuditResult.SUCCESS.value,
                                run_id,
                                request_id,
                                actor_identity_id,
                            ),
                        )
                        existing_row = cur.fetchone()
                        if existing_row is not None:
                            return DeleteInvoiceResult(
                                invoice=invoice,
                                audit=self._audit_from_row(existing_row),
                            )
                    raise InvoiceAlreadyDeletedError(invoice_id)

                before = invoice.model_dump(mode="json")
                now = datetime.now(timezone.utc)
                cur.execute(
                    """
                    UPDATE accounting_invoices
                    SET status = 'deleted', updated_at = %s
                    WHERE invoice_id = %s
                    RETURNING *
                    """,
                    (now, invoice_id),
                )
                updated = self._invoice_from_row(cur.fetchone())
                after = updated.model_dump(mode="json")

                cur.execute("SELECT record_hash FROM accounting_audit ORDER BY id DESC LIMIT 1 FOR UPDATE")
                previous_row = cur.fetchone()
                previous_hash = previous_row["record_hash"] if previous_row else None

                audit_id = f"audit_{uuid4().hex}"
                payload = _audit_payload(
                    audit_id=audit_id,
                    timestamp=now,
                    actor_identity_id=actor_identity_id,
                    operation="DELETE",
                    resource_id=f"invoice_{invoice_id}",
                    result=AuditResult.SUCCESS,
                    run_id=run_id,
                    request_id=request_id,
                    before_state=before,
                    after_state=after,
                )
                record_hash = _canonical_hash(payload, previous_hash)
                cur.execute(
                    """
                    INSERT INTO accounting_audit (
                        audit_id, audit_timestamp, source, actor_identity_id,
                        operation, resource_type, resource_id, result,
                        run_id, request_id, before_state, after_state,
                        previous_hash, record_hash
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s
                    )
                    RETURNING *
                    """,
                    (
                        audit_id,
                        now,
                        payload["source"],
                        actor_identity_id,
                        "DELETE",
                        "invoice",
                        f"invoice_{invoice_id}",
                        AuditResult.SUCCESS.value,
                        run_id,
                        request_id,
                        Jsonb(before),
                        Jsonb(after),
                        previous_hash,
                        record_hash,
                    ),
                )
                audit = self._audit_from_row(cur.fetchone())
            conn.commit()
        return DeleteInvoiceResult(invoice=updated, audit=audit)

    def get_audit(self, audit_id: str) -> AuditRecord | None:
        from psycopg.rows import dict_row
        self._ensure_schema()
        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SELECT * FROM accounting_audit WHERE audit_id = %s", (audit_id,))
                row = cur.fetchone()
        return self._audit_from_row(row) if row else None

    def list_audit(self, *, resource_id: str | None = None, limit: int = 100) -> list[AuditRecord]:
        from psycopg.rows import dict_row
        self._ensure_schema()
        limit = max(1, min(limit, 500))
        if resource_id is None:
            query = "SELECT * FROM accounting_audit ORDER BY audit_timestamp DESC, id DESC LIMIT %s"
            params = (limit,)
        else:
            query = """
                SELECT * FROM accounting_audit
                WHERE resource_id = %s
                ORDER BY audit_timestamp DESC, id DESC
                LIMIT %s
            """
            params = (resource_id, limit)
        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(query, params)
                rows = cur.fetchall()
        return [self._audit_from_row(row) for row in rows]

    def verify_audit_chain(self) -> dict[str, object]:
        from psycopg.rows import dict_row

        self._ensure_schema()

        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SELECT * FROM accounting_audit ORDER BY id ASC")
                rows = cur.fetchall()

        records = [self._audit_from_row(row) for row in rows]
        return verify_audit_chain_records(records)
