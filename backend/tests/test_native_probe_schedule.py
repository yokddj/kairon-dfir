"""The optional native probe schedules its reconciliation only when it is enabled."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.services.memory import native_probe


def test_reconciliation_is_not_queued_when_the_probe_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.core.config as config
    import app.workers.tasks as tasks

    monkeypatch.setattr(config, "get_settings", lambda: SimpleNamespace(memory_native_probe_enabled=False, redis_url="redis://127.0.0.1:1/0"))
    monkeypatch.setattr(tasks, "_enqueue_native_probe_reconciliation", lambda: pytest.fail("must not enqueue"))
    assert native_probe.schedule_periodic_reconciliation_if_needed() is False
