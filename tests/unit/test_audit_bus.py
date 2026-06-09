"""Unit tests for AuditBus."""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from agentpkg.audit.bus import AuditBus
from agentpkg.audit.models import AuditEvent, AuditConfig, AuditQuery


@pytest.fixture
def audit_bus(tmp_path: Path) -> AuditBus:
    """Create a test AuditBus instance."""
    config = AuditConfig(
        enabled=True,
        backend="sqlite",
        storage_path=str(tmp_path / "audit"),
        retention_days=90,
    )
    bus = AuditBus(config)
    return bus


@pytest.fixture
def sample_event() -> AuditEvent:
    """Create a sample audit event."""
    return AuditEvent(
        timestamp=datetime.utcnow(),
        event_type="tool_call",
        capability="test-cap",
        version="1.0.0",
        session_id="session-123",
        trace_id="trace-456",
        payload={"tool": "test-tool", "params": {}},
        risk_level="low",
    )


@pytest.mark.asyncio
class TestAuditBusEmit:
    """Tests for AuditBus.emit()."""

    async def test_emit_event(self, audit_bus: AuditBus, sample_event: AuditEvent, tmp_path: Path) -> None:
        """Test emitting an audit event."""
        await audit_bus._init_db()
        await audit_bus._emit_sqlite(sample_event)
        query = AuditQuery(limit=10)
        events = await audit_bus.query(query)
        assert len(events) == 1
        assert events[0].event_type == "tool_call"

    async def test_emit_disabled_bus(self, sample_event: AuditEvent) -> None:
        """Test that emitting to disabled bus does nothing."""
        config = AuditConfig(enabled=False)
        bus = AuditBus(config)
        bus.emit(sample_event)


@pytest.mark.asyncio
class TestAuditBusQuery:
    """Tests for AuditBus.query()."""

    async def test_query_all_events(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test querying all events."""
        await audit_bus._init_db()
        for i in range(5):
            event = AuditEvent(
                timestamp=datetime.utcnow(),
                event_type="tool_call",
                capability=f"cap-{i}",
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        query = AuditQuery(limit=100)
        events = await audit_bus.query(query)
        assert len(events) == 5

    async def test_query_by_event_type(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test querying by event type."""
        await audit_bus._init_db()
        for event_type in ["tool_call", "tool_denied", "tool_call"]:
            event = AuditEvent(
                timestamp=datetime.utcnow(),
                event_type=event_type,
                capability="test",
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        query = AuditQuery(event_types=["tool_call"], limit=100)
        events = await audit_bus.query(query)
        assert all(e.event_type == "tool_call" for e in events)
        assert len(events) == 2

    async def test_query_by_capability(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test querying by capability name."""
        await audit_bus._init_db()
        for cap in ["cap-a", "cap-b", "cap-a"]:
            event = AuditEvent(
                timestamp=datetime.utcnow(),
                event_type="tool_call",
                capability=cap,
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        query = AuditQuery(capability="cap-a", limit=100)
        events = await audit_bus.query(query)
        assert all(e.capability == "cap-a" for e in events)
        assert len(events) == 2

    async def test_query_by_time_range(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test querying by time range."""
        await audit_bus._init_db()
        now = datetime.utcnow()
        for minutes_ago in [0, 10, 20, 30]:
            event = AuditEvent(
                timestamp=now - timedelta(minutes=minutes_ago),
                event_type="tool_call",
                capability="test",
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        since = now - timedelta(minutes=15)
        query = AuditQuery(since=since, limit=100)
        events = await audit_bus.query(query)
        assert all(e.timestamp >= since for e in events)

    async def test_query_with_limit(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test querying with limit."""
        await audit_bus._init_db()
        for i in range(10):
            event = AuditEvent(
                timestamp=datetime.utcnow(),
                event_type="tool_call",
                capability=f"cap-{i}",
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        query = AuditQuery(limit=5)
        events = await audit_bus.query(query)
        assert len(events) == 5


@pytest.mark.asyncio
class TestAuditBusAggregate:
    """Tests for AuditBus.aggregate()."""

    async def test_aggregate_event_count(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test aggregating event count."""
        await audit_bus._init_db()
        for _ in range(5):
            event = AuditEvent(
                timestamp=datetime.utcnow(),
                event_type="tool_call",
                capability="test",
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        result = await audit_bus.aggregate("event_count", window="1h")
        assert result["metric"] == "event_count"
        assert result["value"] == 5

    async def test_aggregate_constraint_violation_rate(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test aggregating constraint violation rate."""
        await audit_bus._init_db()
        for event_type in ["tool_call", "constraint_violation", "tool_call", "constraint_violation"]:
            event = AuditEvent(
                timestamp=datetime.utcnow(),
                event_type=event_type,
                capability="test",
                payload={},
            )
            await audit_bus._emit_sqlite(event)
        result = await audit_bus.aggregate("constraint_violation_rate", window="1h")
        assert result["value"] == 0.5


@pytest.mark.asyncio
class TestAuditBusExport:
    """Tests for AuditBus.export()."""

    async def test_export_json(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test exporting to JSON format."""
        await audit_bus._init_db()
        event = AuditEvent(
            timestamp=datetime.utcnow(),
            event_type="tool_call",
            capability="test",
            payload={"key": "value"},
        )
        await audit_bus._emit_sqlite(event)
        path = await audit_bus.export("json")
        assert path.exists()
        with open(path) as f:
            data = json.load(f)
        assert len(data) == 1

    async def test_export_csv(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test exporting to CSV format."""
        await audit_bus._init_db()
        event = AuditEvent(
            timestamp=datetime.utcnow(),
            event_type="tool_call",
            capability="test",
            payload={},
        )
        await audit_bus._emit_sqlite(event)
        path = await audit_bus.export("csv")
        assert path.exists()
        content = path.read_text()
        assert "timestamp" in content
        assert "tool_call" in content


@pytest.mark.asyncio
class TestAuditBusPrune:
    """Tests for AuditBus.prune()."""

    async def test_prune_old_events(self, audit_bus: AuditBus, tmp_path: Path) -> None:
        """Test pruning old events."""
        await audit_bus._init_db()
        old_event = AuditEvent(
            timestamp=datetime.utcnow() - timedelta(days=100),
            event_type="tool_call",
            capability="old-cap",
            payload={},
        )
        new_event = AuditEvent(
            timestamp=datetime.utcnow(),
            event_type="tool_call",
            capability="new-cap",
            payload={},
        )
        await audit_bus._emit_sqlite(old_event)
        await audit_bus._emit_sqlite(new_event)
        deleted = await audit_bus.prune()
        assert deleted >= 1
        query = AuditQuery(limit=100)
        events = await audit_bus.query(query)
        assert all(e.capability != "old-cap" for e in events)
