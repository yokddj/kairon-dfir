from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.opensearch import bulk_index_events_with_report
from app.ingest.fingerprints import compute_event_fingerprint
from app.models.case import Case
from app.models.case_host import CaseHost
from app.models.case_host_alias import CaseHostAlias
from app.models.evidence import Evidence, EvidenceType
from app.services import host_identity


CASE_ID = "a1111111-1111-4111-8111-111111111111"
EVIDENCE_ID = "b1111111-1111-4111-8111-111111111111"
EVIDENCE_ID_2 = "b2222222-2222-4222-8222-222222222222"


@pytest.fixture(autouse=True)
def _clear_host_attribution_cache():
    # Many tests here reuse the same fixed CASE_ID against a fresh
    # in-memory DB each time; _host_attribution_snapshot's cache is
    # keyed by case_id alone (a real, stable, globally-unique key in
    # production), so without this it would leak one test's fixture
    # data into the next test using the same CASE_ID.
    host_identity._host_attribution_cache.clear()
    host_identity._observed_hosts_cache.clear()
    yield
    host_identity._host_attribution_cache.clear()
    host_identity._observed_hosts_cache.clear()


def _session(database_url: str = "sqlite:///:memory:"):
    engine = create_engine(database_url, future=True, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)
    db = Session()
    db.add(Case(id=CASE_ID, name="Case Alpha"))
    db.commit()
    return db


def _session_factory(db_path: Path):
    engine = create_engine(f"sqlite:///{db_path}", future=True, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)
    with Session() as db:
        db.add(Case(id=CASE_ID, name="Case Alpha"))
        db.commit()
    return Session


def _session_factory_with_engine(db_path: Path):
    engine = create_engine(f"sqlite:///{db_path}", future=True, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)
    with Session() as db:
        db.add(Case(id=CASE_ID, name="Case Alpha"))
        db.commit()
    return Session, engine


def _add_evidence(db, evidence_id: str, *, provided_host: str | None = "ProvidedHost", detected_host: str | None = "DetectedHost", host_id: str | None = None) -> None:  # noqa: ANN001
    db.add(
        Evidence(
            id=evidence_id,
            case_id=CASE_ID,
            original_filename=f"{evidence_id}.E01",
            stored_path=f"/tmp/{evidence_id}.E01",
            evidence_type=EvidenceType.disk_image,
            size_bytes=1,
            detected_host=detected_host,
            host_id=host_id,
            metadata_json={"provided_host": provided_host} if provided_host is not None else {},
        )
    )


def _bulk_doc(evidence_id: str, idx: int = 1, *, host_name: str | None = None) -> dict:
    doc = {
        "case_id": CASE_ID,
        "evidence_id": evidence_id,
        "event_id": f"evt-{evidence_id}-{idx}",
        "@timestamp": "2026-05-20T08:00:00Z",
        "artifact": {"type": "evtx_raw", "parser": "evtx_raw"},
        "event": {"type": "process_start"},
    }
    if host_name is not None:
        doc["host"] = {"name": host_name}
        doc["observed_host"] = {"name": host_name}
    return doc


class _CapturingClient:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    def bulk(self, *, body, refresh):  # noqa: ANN001, ARG002
        self.docs.extend(body[1::2])
        return {"errors": False, "items": [{"index": {"_id": action["index"]["_id"]}} for action in body[0::2]]}


def _run_bulk(monkeypatch: pytest.MonkeyPatch, Session, docs: list[dict], client: _CapturingClient | None = None) -> _CapturingClient:  # noqa: ANN001, N803
    from app.core import opensearch as opensearch_module

    client = client or _CapturingClient()
    monkeypatch.setattr(opensearch_module, "SessionLocal", Session)
    bulk_index_events_with_report(
        CASE_ID,
        docs,
        index="dfir-events-test",
        client=client,
        refresh=False,
        max_bulk_docs=1000,
        max_bulk_bytes=1024 * 1024,
        apply_fingerprint=False,
    )
    return client


def _evidence_select_counter(engine):  # noqa: ANN001
    counts = {"evidence_selects": 0}

    @event.listens_for(engine, "before_cursor_execute")
    def _count_evidence_selects(_conn, _cursor, statement, _parameters, _context, _executemany):  # noqa: ANN001
        normalized = " ".join(str(statement).lower().split())
        if normalized.startswith("select") and "from evidences" in normalized:
            counts["evidence_selects"] += 1

    return counts


def _observed_counts(host_name: str) -> dict[str, dict]:
    return {
        host_name: {
            "event_count": 10,
            "findings_count": 1,
            "high_risk_count": 1,
            "evidence_ids": ["ev-1"],
            "first_seen": "2026-05-20T08:00:00Z",
            "last_seen": "2026-05-20T08:05:00Z",
        }
    }


def test_normalize_host_alias_lowercases_and_strips_trailing_dot() -> None:
    assert host_identity.normalize_host_alias("HOSTA.EXAMPLE.LOCAL.") == "hosta.example.local"


def test_merge_hosts_creates_canonical_host_and_alias_expansion(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(
        host_identity,
        "_observed_host_counts",
        lambda _db, _case_id: {
            "hosta": {"event_count": 10, "findings_count": 1, "high_risk_count": 1, "evidence_ids": ["ev-1"], "first_seen": "2026-05-20T08:00:00Z", "last_seen": "2026-05-20T08:05:00Z"},
            "desktop-old01": {"event_count": 5, "findings_count": 0, "high_risk_count": 0, "evidence_ids": ["ev-1"], "first_seen": "2026-05-20T08:10:00Z", "last_seen": "2026-05-20T08:12:00Z"},
        },
    )

    hosts = host_identity.get_case_hosts(db, CASE_ID)
    canonical_id = next(item["id"] for item in hosts if item["canonical_name"] == "hosta")
    merged = host_identity.merge_hosts(db, CASE_ID, canonical_id, ["desktop-old01"], reason="same endpoint")

    assert merged["canonical_name"] == "hosta"
    assert "desktop-old01" in merged["aliases"]
    assert host_identity.expand_host_filter(db, CASE_ID, "hosta") == ["desktop-old01", "hosta"]


def test_split_alias_removes_alias_from_canonical_filter(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(
        host_identity,
        "_observed_host_counts",
        lambda _db, _case_id: {
            "hosta": {"event_count": 10, "findings_count": 1, "high_risk_count": 1, "evidence_ids": ["ev-1"], "first_seen": None, "last_seen": None},
            "desktop-old01": {"event_count": 5, "findings_count": 0, "high_risk_count": 0, "evidence_ids": ["ev-1"], "first_seen": None, "last_seen": None},
        },
    )
    hosts = host_identity.get_case_hosts(db, CASE_ID)
    canonical_id = next(item["id"] for item in hosts if item["canonical_name"] == "hosta")
    host_identity.merge_hosts(db, CASE_ID, canonical_id, ["desktop-old01"], reason="same endpoint")
    merged = next(item for item in host_identity.get_case_hosts(db, CASE_ID) if item["canonical_name"] == "hosta")
    alias_id = next(item["id"] for item in merged["alias_rows"] if item["alias"] == "desktop-old01")

    host_identity.split_alias(db, CASE_ID, alias_id, reason="not the same endpoint")

    assert host_identity.expand_host_filter(db, CASE_ID, "hosta") == ["hosta"]


def test_stable_event_id_uses_observed_host_not_mutable_canonical_name() -> None:
    event = {
        "case_id": CASE_ID,
        "evidence_id": "ev-1",
        "@timestamp": "2026-05-20T08:00:00Z",
        "artifact": {"type": "evtx_raw", "parser": "native_evtx"},
        "event": {"type": "process_start"},
        "windows": {"provider_name": "Microsoft-Windows-Security-Auditing", "event_id": 4688, "event_record_id": 101},
        "host": {"name": "hosta"},
        "observed_host": {"name": "DESKTOP-OLD01"},
    }
    original = compute_event_fingerprint(event).stable_event_id
    event["host"]["name"] = "renamed-hosta"
    renamed = compute_event_fingerprint(event).stable_event_id

    assert original == renamed


def test_concurrent_get_or_create_same_case_and_canonical_name_returns_one_host(tmp_path: Path, monkeypatch) -> None:
    Session = _session_factory(tmp_path / "host-identity-concurrency.sqlite")
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: _observed_counts("pc02.example.corp"))

    def _worker() -> str:
        with Session() as db:
            hosts = host_identity.get_case_hosts(db, CASE_ID)
            return next(item["id"] for item in hosts if item["canonical_name"] == "pc02.example.corp")

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: _worker(), range(2)))

    with Session() as db:
        assert len(set(results)) == 1
        assert db.query(CaseHost).filter(CaseHost.case_id == CASE_ID, CaseHost.canonical_name == "pc02.example.corp").count() == 1
        assert db.query(CaseHostAlias).filter(CaseHostAlias.case_id == CASE_ID, CaseHostAlias.normalized_alias == "pc02.example.corp").count() == 1


def test_duplicate_insert_race_recovers_existing_host_after_integrity_error(tmp_path: Path) -> None:
    Session = _session_factory(tmp_path / "host-identity-race.sqlite")
    with Session() as db:
        original_flush = db.flush
        state = {"raised": False}

        class _FakeSavepoint:
            def commit(self) -> None:
                return None

            def rollback(self) -> None:
                return None

        def _racing_flush(*args, **kwargs):  # noqa: ANN002, ANN003
            if not state["raised"]:
                state["raised"] = True
                with Session() as competing_db:
                    competing_db.add(
                        CaseHost(
                            case_id=CASE_ID,
                            canonical_name="pc01",
                            display_name="pc01",
                            confidence="high",
                            source="observed",
                        )
                    )
                    competing_db.commit()
                raise IntegrityError("INSERT INTO case_hosts", {}, Exception("duplicate key"))
            return original_flush(*args, **kwargs)

        db.begin_nested = lambda: _FakeSavepoint()  # type: ignore[method-assign]
        db.flush = _racing_flush  # type: ignore[method-assign]
        host_id = host_identity._fallback_case_host_upsert(db, host_identity._case_host_upsert_values(CASE_ID, "pc01", _observed_counts("pc01")["pc01"]))
        stats = host_identity.get_host_identity_runtime_stats(db)

        assert host_id
        assert stats["conflicts_recovered"] == 1
        assert stats["host_identity_conflict_retries"] == 1
        assert "host_identity_upsert_conflict_recovered" in stats["warnings"]


def test_postgresql_upsert_statement_uses_on_conflict() -> None:
    captured: dict[str, str] = {}

    class _FakeResult:
        def scalar_one(self) -> str:
            return "host-1"

    class _FakeSession:
        def execute(self, stmt):  # noqa: ANN001
            captured["sql"] = str(stmt.compile(dialect=postgresql.dialect()))
            return _FakeResult()

    host_id = host_identity._postgresql_case_host_upsert(
        _FakeSession(),
        host_identity._case_host_upsert_values(CASE_ID, "pc01", _observed_counts("pc01")["pc01"]),
    )

    assert host_id == "host-1"
    assert "ON CONFLICT" in captured["sql"]
    assert "uq_case_hosts_case_canonical_name" in captured["sql"]


def test_sqlite_fallback_upsert_creates_host_and_primary_alias(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: _observed_counts("pc01"))

    hosts = host_identity.get_case_hosts(db, CASE_ID)

    assert len(hosts) == 1
    assert hosts[0]["canonical_name"] == "pc01"
    assert hosts[0]["all_names"] == ["pc01"]


def test_parallel_bulk_ingest_same_host_does_not_fail(tmp_path: Path, monkeypatch) -> None:
    from app.core import opensearch as opensearch_module

    Session = _session_factory(tmp_path / "host-identity-bulk.sqlite")
    monkeypatch.setattr(opensearch_module, "SessionLocal", Session)
    monkeypatch.setattr(opensearch_module, "load_runtime_settings", lambda _db: {"OPENSEARCH_BULK_DOCS": 1000, "OPENSEARCH_BULK_BYTES": 1024 * 1024})
    monkeypatch.setattr(opensearch_module, "ensure_case_index", lambda _case_id: "dfir-events-test")
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: _observed_counts("pc01"))

    class _FakeClient:
        def bulk(self, **_kwargs):
            return {"items": []}

    monkeypatch.setattr(opensearch_module, "get_opensearch_client", lambda **_kwargs: _FakeClient())

    def _document(host_name: str) -> dict:
        return {
            "case_id": CASE_ID,
            "evidence_id": "ev-1",
            "event_id": f"evt-{host_name}",
            "@timestamp": "2026-05-20T08:00:00Z",
            "artifact": {"type": "evtx_raw", "parser": "evtx_raw"},
            "event": {"type": "process_start"},
            "host": {"name": host_name},
            "observed_host": {"name": host_name},
        }

    with ThreadPoolExecutor(max_workers=2) as executor:
        reports = list(
            executor.map(
                lambda docs: bulk_index_events_with_report(CASE_ID, docs, index="dfir-events-test", refresh=False, max_bulk_docs=1000, max_bulk_bytes=1024 * 1024),
                [[_document("pc01")], [_document("pc01")]],
            )
        )

    assert all(report["success"] for report in reports)
    # Host rows are created when the case's hosts are first read, not during ingest.
    with Session() as db:
        assert [host["canonical_name"] for host in host_identity.get_case_hosts(db, CASE_ID)] == ["pc01"]
        assert db.query(CaseHost).filter(CaseHost.case_id == CASE_ID, CaseHost.canonical_name == "pc01").count() == 1


def test_bulk_host_identity_looks_up_evidence_once_for_many_documents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, engine = _session_factory_with_engine(tmp_path / "bulk-host-cache.sqlite")
    with Session() as db:
        _add_evidence(db, EVIDENCE_ID, provided_host="WebServer01", detected_host="DetectedWeb")
        db.commit()
    counts = _evidence_select_counter(engine)

    client = _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, idx) for idx in range(1000)])

    assert counts["evidence_selects"] == 1
    assert len(client.docs) == 1000


def test_bulk_host_identity_reuses_same_host_data_for_many_documents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, _engine = _session_factory_with_engine(tmp_path / "bulk-host-reuse.sqlite")
    host_id = "c1111111-1111-4111-8111-111111111111"
    with Session() as db:
        _add_evidence(db, EVIDENCE_ID, provided_host="WebServer01", detected_host="DetectedWeb", host_id=host_id)
        db.commit()

    client = _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, idx) for idx in range(10)])

    hosts = [doc["host"] for doc in client.docs]
    assert all(host["name"] == "WebServer01" for host in hosts)
    assert all(host["hostname"] == "WebServer01" for host in hosts)
    assert all(host["canonical"] == "WebServer01" for host in hosts)
    assert all(host["evidence_host_id"] == host_id for host in hosts)
    assert all(host["identity_id"] == host_id for host in hosts)


def test_bulk_host_identity_resolves_different_evidence_ids_independently(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, engine = _session_factory_with_engine(tmp_path / "bulk-host-evidence-ids.sqlite")
    with Session() as db:
        _add_evidence(db, EVIDENCE_ID, provided_host="WebServer01")
        _add_evidence(db, EVIDENCE_ID_2, provided_host="DbServer01")
        db.commit()
    counts = _evidence_select_counter(engine)

    client = _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, 1), _bulk_doc(EVIDENCE_ID_2, 1), _bulk_doc(EVIDENCE_ID, 2), _bulk_doc(EVIDENCE_ID_2, 2)])

    assert counts["evidence_selects"] == 2
    assert [doc["host"]["name"] for doc in client.docs] == ["WebServer01", "DbServer01", "WebServer01", "DbServer01"]


def test_bulk_host_identity_resolves_separate_bulks_independently(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, engine = _session_factory_with_engine(tmp_path / "bulk-host-separate-bulks.sqlite")
    with Session() as db:
        _add_evidence(db, EVIDENCE_ID, provided_host="WebServer01")
        db.commit()
    counts = _evidence_select_counter(engine)

    _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, 1)])
    _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, 2)])

    assert counts["evidence_selects"] == 2


def test_bulk_host_identity_caches_missing_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, engine = _session_factory_with_engine(tmp_path / "bulk-host-missing-evidence.sqlite")
    counts = _evidence_select_counter(engine)

    client = _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, idx) for idx in range(5)])

    assert counts["evidence_selects"] == 1
    assert all(doc["host"] == {"source": "unknown", "confidence": "unknown"} for doc in client.docs)
    assert all(doc["observed_host"] == {} for doc in client.docs)


def test_bulk_host_identity_caches_missing_host_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, engine = _session_factory_with_engine(tmp_path / "bulk-host-missing-metadata.sqlite")
    with Session() as db:
        _add_evidence(db, EVIDENCE_ID, provided_host=None, detected_host=None)
        db.commit()
    counts = _evidence_select_counter(engine)

    client = _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, idx) for idx in range(5)])

    assert counts["evidence_selects"] == 1
    assert all(doc["host"] == {"source": "unknown", "confidence": "unknown"} for doc in client.docs)
    assert all(doc["observed_host"] == {} for doc in client.docs)


def test_bulk_host_fields_match_uncached_host_identity_application(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Session, _engine = _session_factory_with_engine(tmp_path / "bulk-host-equivalence.sqlite")
    host_id = "c2222222-2222-4222-8222-222222222222"
    with Session() as db:
        _add_evidence(db, EVIDENCE_ID, provided_host="WebServer01", detected_host="DetectedWeb", host_id=host_id)
        db.commit()
    expected = _bulk_doc(EVIDENCE_ID, 1, host_name="artifact-web")
    with Session() as db:
        host_identity.apply_case_host_identity(db, CASE_ID, expected)

    client = _run_bulk(monkeypatch, Session, [_bulk_doc(EVIDENCE_ID, 1, host_name="artifact-web")])

    assert client.docs[0]["host"] == expected["host"]
    assert client.docs[0]["observed_host"] == expected["observed_host"]


def test_bulk_index_timer_includes_host_identity_work(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    from app.core import opensearch as opensearch_module

    class _FakeSession:
        def __init__(self) -> None:
            self.info: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):  # noqa: ANN001
            return False

    class _FakeSessionLocal:
        def __call__(self):
            return _FakeSession()

    class _FakeClient:
        def bulk(self, *, body, refresh):  # noqa: ANN001, ARG002
            return {"errors": False, "items": [{"index": {"_id": body[0]["index"]["_id"]}}]}

    calls = iter([10.0, 17.0])
    monkeypatch.setattr(opensearch_module, "SessionLocal", _FakeSessionLocal())
    monkeypatch.setattr(opensearch_module, "apply_case_host_identity", lambda _db, _case_id, event: event)
    monkeypatch.setattr(opensearch_module.time, "perf_counter", lambda: next(calls))

    with caplog.at_level("INFO", logger="app.core.opensearch"):
        bulk_index_events_with_report(
            CASE_ID,
            [_bulk_doc(EVIDENCE_ID, 1)],
            index="dfir-events-test",
            client=_FakeClient(),
            refresh=False,
            max_bulk_docs=1000,
            max_bulk_bytes=1024 * 1024,
            apply_fingerprint=False,
        )

    assert "over 7.00s" in caplog.text


def test_apply_case_host_identity_preserves_observed_name_and_aliases(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(
        host_identity,
        "_observed_host_counts",
        lambda _db, _case_id: {
            "hosta": {"event_count": 10, "findings_count": 1, "high_risk_count": 1, "evidence_ids": ["ev-1"], "first_seen": None, "last_seen": None},
            "desktop-old01": {"event_count": 5, "findings_count": 0, "high_risk_count": 0, "evidence_ids": ["ev-1"], "first_seen": None, "last_seen": None},
        },
    )
    hosts = host_identity.get_case_hosts(db, CASE_ID)
    canonical_id = next(item["id"] for item in hosts if item["canonical_name"] == "hosta")
    host_identity.merge_hosts(db, CASE_ID, canonical_id, ["desktop-old01"], reason="same endpoint")

    event = {
        "host": {"name": "desktop-old01"},
        "observed_host": {"name": "desktop-old01"},
    }
    # Ingest keeps the name the artifact recorded, so a merge can be undone
    # without reindexing; the merge applies when events are displayed.
    indexed = host_identity.apply_case_host_identity(db, CASE_ID, deepcopy(event))
    assert indexed["host"]["name"] == "desktop-old01"
    assert indexed["observed_host"]["name"] == "desktop-old01"

    hydrated = host_identity.hydrate_case_host_display(db, CASE_ID, indexed)

    assert hydrated["host"]["name"] == "hosta"
    assert "desktop-old01" in hydrated["host"]["aliases"]
    assert hydrated["observed_host"]["name"] == "desktop-old01"


def test_event_matches_host_filter_uses_alias_expansion(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(
        host_identity,
        "_observed_host_counts",
        lambda _db, _case_id: {
            "pc02.example.corp": {"event_count": 8, "findings_count": 0, "high_risk_count": 0, "evidence_ids": ["ev-1"], "first_seen": None, "last_seen": None},
            "pc02": {"event_count": 3, "findings_count": 0, "high_risk_count": 0, "evidence_ids": ["ev-1"], "first_seen": None, "last_seen": None},
        },
    )
    hosts = host_identity.get_case_hosts(db, CASE_ID)
    canonical_id = next(item["id"] for item in hosts if item["canonical_name"] == "pc02.example.corp")
    host_identity.merge_hosts(db, CASE_ID, canonical_id, ["pc02"], reason="fqdn and short host")

    event = {"host": {"name": "pc02.example.corp"}, "observed_host": {"name": "pc02"}}

    assert host_identity.event_matches_host_filter(db, CASE_ID, event, "pc02.example.corp") is True
    assert host_identity.event_matches_host_filter(db, CASE_ID, event, "pc02") is True
    assert host_identity.event_matches_host_filter(db, CASE_ID, event, "other-host") is False


def test_host_attribution_snapshot_is_cached_within_ttl(monkeypatch) -> None:
    """Regression guard for a real, live-profiled performance bug:
    build_host_attribution runs a genuine OpenSearch aggregation +
    per-candidate sampling pass (confirmed ~9s on a real 4-evidence,
    ~300k-event case) and used to be recomputed on every single call
    to resolve_canonical_host -- including once per finding inside a
    host-filtered findings search before that call was hoisted out of
    the loop (see search_service.search_findings_v2's own N+1 fix).
    _host_attribution_snapshot must serve repeat calls for the same
    case within the TTL from cache, not recompute."""
    calls = {"count": 0}

    def fake_build_host_attribution(case_id, *, evidences, findings, top_host_counts):
        calls["count"] += 1
        return {"hosts": []}

    monkeypatch.setattr("app.services.host_attribution.build_host_attribution", fake_build_host_attribution)
    db = _session()

    host_identity._host_attribution_snapshot(db, CASE_ID)
    host_identity._host_attribution_snapshot(db, CASE_ID)
    host_identity._host_attribution_snapshot(db, CASE_ID)

    assert calls["count"] == 1, f"build_host_attribution should be cached across repeat calls for the same case, was called {calls['count']} times"


def test_host_attribution_snapshot_does_not_cache_explicit_subsets(monkeypatch) -> None:
    """Passing explicit evidences/findings (a scoped subset, not the
    whole-case default) must never be served from or written to the
    whole-case cache."""
    calls = {"count": 0}

    def fake_build_host_attribution(case_id, *, evidences, findings, top_host_counts):
        calls["count"] += 1
        return {"hosts": []}

    monkeypatch.setattr("app.services.host_attribution.build_host_attribution", fake_build_host_attribution)
    db = _session()

    host_identity._host_attribution_snapshot(db, CASE_ID, evidences=[], findings=[])
    host_identity._host_attribution_snapshot(db, CASE_ID, evidences=[], findings=[])

    assert calls["count"] == 2, "explicit evidences/findings subsets must not be cached"


def test_merge_moves_evidence_and_history_off_the_host_it_drops(monkeypatch) -> None:
    # An invented upload name merged with the detected one: the dropped
    # host's assignment history blocked the delete (FK without ON DELETE)
    # and its evidence would have been left unassigned.
    from app.models.assignment_history import AssignmentHistory

    engine = create_engine("sqlite:///:memory:", future=True)
    event.listen(engine, "connect", lambda connection, _record: connection.execute("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)()
    db.add(Case(id=CASE_ID, name="Case Alpha"))
    db.commit()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: {})
    invented, _ = host_identity.create_manual_case_host(db, CASE_ID, "kraken")
    real, _ = host_identity.create_manual_case_host(db, CASE_ID, "desktop-mg4uprr")
    _add_evidence(db, EVIDENCE_ID, provided_host="kraken", host_id=real["id"])
    db.flush()
    db.add(AssignmentHistory(evidence_id=EVIDENCE_ID, case_id=CASE_ID, previous_host_id=invented["id"], new_host_id=real["id"], actor="analyst", method="manual"))
    db.commit()

    host_identity.merge_hosts(db, CASE_ID, invented["id"], ["desktop-mg4uprr"], reason="same endpoint")

    db.expire_all()
    assert db.get(CaseHost, real["id"]) is None
    assert db.get(Evidence, EVIDENCE_ID).host_id == invented["id"]
    history = db.query(AssignmentHistory).one()
    assert (history.previous_host_id, history.new_host_id) == (invented["id"], invented["id"])


def _assigned_evidence(db, evidence_id: str, host_id: str, metadata: dict) -> None:  # noqa: ANN001
    db.add(Evidence(id=evidence_id, case_id=CASE_ID, original_filename=f"{evidence_id[:4]}.zip", stored_path=f"/tmp/{evidence_id}", evidence_type=EvidenceType.disk_image, size_bytes=1, host_id=host_id, metadata_json=metadata))
    db.commit()


@pytest.mark.parametrize(
    "metadata",
    [
        {"uac_collection": {"hostname": "WORKSTATION-7.local"}},  # macOS / Linux UAC header
        {"linux_inventory": {"hostname": "workstation-7"}},  # /etc/hostname
        {"detected_hosts": ["WORKSTATION-7"], "detected_host_counts": {"WORKSTATION-7": 4120}},  # Windows event logs
    ],
)
def test_candidates_flag_an_evidence_that_names_itself_differently(monkeypatch, metadata) -> None:  # noqa: ANN001
    db = _session()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: {})
    typed, _ = host_identity.create_manual_case_host(db, CASE_ID, "laptop-of-someone")
    _assigned_evidence(db, EVIDENCE_ID, typed["id"], metadata)

    [candidate] = host_identity.build_case_host_candidates(db, CASE_ID)

    assert candidate["candidate_type"] == "evidence_hostname_mismatch"
    assert candidate["reported_name"].startswith("workstation-7")
    assert candidate["hosts"][0]["id"] == typed["id"]


def test_candidates_pair_the_host_an_evidence_names_and_stop_once_dismissed(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: {})
    typed, _ = host_identity.create_manual_case_host(db, CASE_ID, "laptop-of-someone")
    real, _ = host_identity.create_manual_case_host(db, CASE_ID, "WORKSTATION-7")
    _assigned_evidence(db, EVIDENCE_ID, typed["id"], {"uac_collection": {"hostname": "WORKSTATION-7"}})

    [candidate] = host_identity.build_case_host_candidates(db, CASE_ID)
    assert candidate["candidate_type"] == "evidence_names_other_host"
    assert {host["id"] for host in candidate["hosts"]} == {typed["id"], real["id"]}

    host_identity.dismiss_host_candidate(db, CASE_ID, candidate["key"], reason="different machines")
    assert host_identity.build_case_host_candidates(db, CASE_ID) == []


def test_candidates_stay_quiet_when_the_evidence_name_is_already_a_host_name(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: {})
    typed, _ = host_identity.create_manual_case_host(db, CASE_ID, "laptop-of-someone")
    host_identity.merge_hosts(db, CASE_ID, typed["id"], ["workstation-7.local"])
    _assigned_evidence(db, EVIDENCE_ID, typed["id"], {"uac_collection": {"hostname": "WORKSTATION-7.local"}})

    assert host_identity.build_case_host_candidates(db, CASE_ID) == []
    assert "workstation-7.local" in next(host for host in host_identity.get_case_hosts(db, CASE_ID) if host["id"] == typed["id"])["aliases"]


def test_candidates_match_a_bare_name_with_its_fqdn(monkeypatch) -> None:
    db = _session()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: {})
    host_identity.create_manual_case_host(db, CASE_ID, "PC01")
    host_identity.create_manual_case_host(db, CASE_ID, "pc01.corp.example")

    [candidate] = host_identity.build_case_host_candidates(db, CASE_ID)

    assert candidate["candidate_type"] == "short_hostname_match"
    assert candidate["shared_short_names"] == ["pc01"]


@pytest.mark.parametrize(
    ("observed", "expected"),
    [
        ({"desktop-abc123": 9000, "typed-name": 400}, "desktop-abc123"),  # a collection or memory image whose records name another machine
        ({"pc-a": 500, "pc-b": 450, "pc-c": 300}, None),  # no name dominates: a log source that sees many machines
        ({"desktop-abc123": 20}, None),  # too few records to say
    ],
)
def test_candidates_use_the_name_that_dominates_the_evidence_records(monkeypatch, observed, expected) -> None:  # noqa: ANN001
    db = _session()
    monkeypatch.setattr(host_identity, "_observed_host_counts", lambda _db, _case_id: {})
    typed, _ = host_identity.create_manual_case_host(db, CASE_ID, "typed-name")
    _assigned_evidence(db, EVIDENCE_ID, typed["id"], {})
    monkeypatch.setattr(host_identity, "_observed_hosts_by_evidence", lambda _case_id: {EVIDENCE_ID: observed})

    candidates = host_identity.build_case_host_candidates(db, CASE_ID)

    assert [item.get("reported_name") for item in candidates] == ([expected] if expected else [])
