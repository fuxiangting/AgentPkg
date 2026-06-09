"""Structured audit event bus with OTLP export."""
from __future__ import annotations

import aiosqlite
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from .models import AuditConfig, AuditEvent, AuditQuery

Backend = Literal["sqlite", "postgres", "otlp"]


class AuditBus:
    """Structured audit event bus with OTLP export."""

    def __init__(self, config: AuditConfig):
        self.config = config
        self._db: aiosqlite.Connection | None = None
        self._otlp_exporter = None
        if config.enabled:
            if config.backend == "sqlite":
                import os
                os.makedirs(config.storage_path, exist_ok=True)
                self._db_path = Path(config.storage_path) / "audit.db"
            elif config.backend == "otlp" and config.otlp_endpoint:
                self._otlp_exporter = self._init_otlp(config.otlp_endpoint)

    async def _get_db(self) -> aiosqlite.Connection:
        if self._db is None:
            self._db = await aiosqlite.connect(str(self._db_path))
            self._db.row_factory = aiosqlite.Row
            await self._init_db()
        return self._db

    def emit(self, event: AuditEvent) -> None:
        """Emit an audit event."""
        if not self.config.enabled:
            return
        if self.config.backend == "sqlite":
            import asyncio
            asyncio.create_task(self._emit_sqlite(event))
        elif self.config.backend == "otlp" and self._otlp_exporter:
            self._emit_otlp(event)

    async def _emit_sqlite(self, event: AuditEvent) -> None:
        db = await self._get_db()
        await db.execute(
            "INSERT INTO audit_events (timestamp, event_type, capability, version, session_id, trace_id, risk_level, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event.timestamp.isoformat(),
                event.event_type,
                event.capability,
                event.version,
                event.session_id,
                event.trace_id,
                event.risk_level,
                json.dumps(event.payload),
            ),
        )
        await db.commit()

    def _emit_otlp(self, event: AuditEvent) -> None:
        if self._otlp_exporter:
            self._otlp_exporter.export(event)

    async def query(self, filters: AuditQuery) -> list[AuditEvent]:
        """Query audit events by filters."""
        db = await self._get_db()
        sql = "SELECT * FROM audit_events WHERE 1=1"
        params: list = []
        if filters.event_types:
            placeholders = ",".join(["?"] * len(filters.event_types))
            sql += f" AND event_type IN ({placeholders})"
            params.extend(filters.event_types)
        if filters.capability:
            sql += " AND capability = ?"
            params.append(filters.capability)
        if filters.since:
            sql += " AND timestamp >= ?"
            params.append(filters.since.isoformat())
        if filters.until:
            sql += " AND timestamp <= ?"
            params.append(filters.until.isoformat())
        if filters.session_id:
            sql += " AND session_id = ?"
            params.append(filters.session_id)
        sql += " ORDER BY timestamp DESC LIMIT ?"
        params.append(filters.limit)
        cursor = await db.execute(sql, params)
        rows = await cursor.fetchall()
        return [self._row_to_event(row) for row in rows]

    async def aggregate(
        self, metric: str, window: str = "1h"
    ) -> dict:
        """Aggregate statistics."""
        db = await self._get_db()
        now = datetime.utcnow()
        hours = int(window.rstrip("h")) if window.endswith("h") else 1
        since = (now - timedelta(hours=hours)).isoformat()
        if metric == "event_count":
            cursor = await db.execute(
                "SELECT COUNT(*) FROM audit_events WHERE timestamp >= ?",
                (since,),
            )
            row = await cursor.fetchone()
            return {"metric": metric, "window": window, "value": row[0] if row else 0}
        elif metric == "tool_call_duration":
            cursor = await db.execute(
                "SELECT AVG(payload->>'$.duration_ms') FROM audit_events WHERE timestamp >= ? AND event_type = 'tool_call'",
                (since,),
            )
            row = await cursor.fetchone()
            return {"metric": metric, "window": window, "value": float(row[0]) if row and row[0] else 0.0}
        elif metric == "constraint_violation_rate":
            cursor = await db.execute(
                "SELECT COUNT(*) FROM audit_events WHERE timestamp >= ? AND event_type = 'constraint_violation'",
                (since,),
            )
            total_cursor = await db.execute(
                "SELECT COUNT(*) FROM audit_events WHERE timestamp >= ?",
                (since,),
            )
            viol_row = await cursor.fetchone()
            total_row = await total_cursor.fetchone()
            viol = viol_row[0] if viol_row else 0
            total = total_row[0] if total_row else 0
            rate = viol / total if total > 0 else 0.0
            return {"metric": metric, "window": window, "value": rate}
        return {}

    async def export(
        self, format: str, since: datetime | None = None
    ) -> Path:
        """Export events to JSON/CSV."""
        filters = AuditQuery(limit=999999999, since=since)
        events = await self.query(filters)
        out_dir = Path(self.config.storage_path)
        out_dir.mkdir(parents=True, exist_ok=True)
        if format == "json":
            path = out_dir / f"audit_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
            with open(path, "w") as f:
                json.dump(
                    [
                        {
                            **e.model_dump(),
                            "timestamp": e.timestamp.isoformat(),
                        }
                        for e in events
                    ],
                    f,
                    indent=2,
                )
        elif format == "csv":
            path = out_dir / f"audit_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
            with open(path, "w") as f:
                f.write("timestamp,event_type,capability,version,session_id,trace_id,risk_level\n")
                for e in events:
                    f.write(
                        f"{e.timestamp.isoformat()},{e.event_type},{e.capability},{e.version},{e.session_id},{e.trace_id},{e.risk_level or ''}\n"
                    )
        return path

    async def prune(self) -> int:
        """Prune events older than retention_days."""
        db = await self._get_db()
        cutoff = (datetime.utcnow() - timedelta(days=self.config.retention_days)).isoformat()
        cursor = await db.execute(
            "DELETE FROM audit_events WHERE timestamp < ?",
            (cutoff,),
        )
        await db.commit()
        return cursor.rowcount

    async def _init_db(self) -> None:
        """Initialize SQLite schema."""
        db = self._db
        if db is None:
            return
        await db.execute(
            "CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, event_type TEXT NOT NULL, capability TEXT NOT NULL, version TEXT, session_id TEXT, trace_id TEXT, risk_level TEXT, payload TEXT NOT NULL)"
        )
        await db.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp)")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_audit_capability ON audit_events(capability)")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type)")
        await db.commit()

    def _row_to_event(self, row: aiosqlite.Row) -> AuditEvent:
        return AuditEvent(
            timestamp=datetime.fromisoformat(row["timestamp"]),
            event_type=row["event_type"],
            capability=row["capability"],
            version=row["version"],
            session_id=row["session_id"],
            trace_id=row["trace_id"],
            risk_level=row["risk_level"],
            payload=json.loads(row["payload"]),
        )

    def _init_otlp(self, endpoint: str):
        try:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            return OTLPSpanExporter(endpoint=endpoint)
        except ImportError:
            return None
