from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
import psutil
from redis import Redis
from rq import Queue, Worker
from rq.registry import FailedJobRegistry, FinishedJobRegistry, StartedJobRegistry
from sqlalchemy.orm import Session

from app.core.app_settings import DEPLOYMENT_DEFAULTS, PERFORMANCE_PROFILE_KEY, RUNTIME_DEFAULTS, SETTING_META, TUNABLE_SETTING_KEYS, get_effective_settings, reset_settings, set_setting
from app.core.config import get_settings
from app.core.database import get_db
from app.core.opensearch import get_opensearch_client, get_opensearch_ingest_preflight
from app.core.performance import (
    DISK_CRITICAL_PERCENT,
    DISK_DEGRADED_PERCENT,
    apply_recommended_profile,
    build_recommendation_payload,
    manual_restart_instructions,
    performance_resources,
    performance_state,
    restart_plan,
    save_performance_profile,
)
from app.ingest.raw_parsers.evtxecmd_backend import detect_evtx_parser_backends
from app.disk_images.service import disk_image_readiness
from app.services.parser_backend_evaluation import build_core_parser_backend_evaluation, detect_ez_tools
from app.services.task_registry import build_task_health_snapshot, build_task_registry_summary


settings = get_settings()
router = APIRouter(tags=["system"])


@router.get("/api/system/version")
def system_version() -> dict:
    import os
    return {
        "app_version": settings.app_version,
        "vendor_id": settings.app_vendor_id,
        "build_channel": settings.app_build_channel,
        "build_fingerprint": settings.app_build_fingerprint,
        "notice": settings.build_notice,
        "version": settings.app_version,
        "git_commit": os.environ.get("KAIRON_COMMIT", "unknown"),
        "build_date": os.environ.get("BUILD_DATE", "unknown"),
        "profile": settings.app_build_channel,
        "backend": settings.app_version,
        "frontend": settings.app_version,
    }


@router.get("/api/system/capabilities")
def system_capabilities() -> dict:
    """Declarative activation state for optional capabilities.

    Read-only and dependency-free by design (no DB/Redis/OpenSearch
    access) so the frontend can check it cheaply and early, the same
    way it already checks /api/system/version and /api/system/health.
    """
    return {
        "memory": {"enabled": bool(settings.memory_enabled)},
    }


@router.get("/api/system/health")
def system_health() -> dict:
    return {"status": "ok"}


@router.get("/api/system/schema-health")
def system_schema_health() -> dict:
    """Whether the database still matches the schema this build expects.

    A deployment whose migrations did not run keeps serving until a request
    touches the missing column, and then fails with an opaque database error.
    This makes that visible before it happens.
    """
    from app.core.database import engine
    from app.services.schema_health import check_schema_drift

    return check_schema_drift(engine)


def _resolve_docs_root() -> Path:
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "docs",
        here.parents[3] / "docs",
        Path("/app/docs"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


DOCS_ROOT = _resolve_docs_root()
DOCS_CATALOG = [
    {"slug": "index", "title": "Índice", "summary": "Qué es la plataforma, flujo de trabajo y mapa de documentación.", "filename": "index.md"},
    {"slug": "feature-map", "title": "Feature map", "summary": "Capacidades actuales, estado, rutas, backends, limitaciones y próximos pasos.", "filename": "feature_map.md"},
    {"slug": "parser-coverage", "title": "Parser coverage matrix", "summary": "Cobertura real por familia, formatos, campos normalizados, vistas y limitaciones.", "filename": "artifacts/parser-coverage.md"},
    {"slug": "evidence-platforms", "title": "Evidence platform selection", "summary": "Cómo se guardan provided/detected/effective platform y límites de Windows, Linux, macOS y Other.", "filename": "evidence/evidence-platforms.md"},
    {"slug": "macos-support", "title": "macOS support", "summary": "Colecciones UAC de macOS: detección, lista cerrada de artefactos parseados, live response de UAC y límites.", "filename": "macos/macos-support.md"},
    {"slug": "linux-support", "title": "Linux support", "summary": "Colecciones Linux aceptadas, auto-discovery, inventario, cobertura, parsers y límites actuales.", "filename": "linux/linux-support.md"},
    {"slug": "disk-image-ingestion", "title": "Disk image ingestion", "summary": "Soporte actual de RAW/EWF, volúmenes, OS detection, read-only y trazabilidad.", "filename": "evidence/disk-image-ingestion.md"},
    {"slug": "unified-evidence-ingestion", "title": "Unified evidence ingestion", "summary": "Wizard guiado de 7 pasos (con Server Health Check) para añadir evidencia sin conocer el pipeline interno, con una sola subida de red.", "filename": "evidence/unified-evidence-ingestion.md"},
    {"slug": "preflight-inspection", "title": "Preflight inspection", "summary": "Inspección de solo lectura antes de procesar: clasificación, pipeline preview, chequeo de recursos y diagnósticos accionables.", "filename": "evidence/preflight-inspection.md"},
    {"slug": "investigation-workflow", "title": "Investigation workflow", "summary": "Flujo recomendado para pivotar entre caso, host, evidencia, búsqueda, artefactos, memoria y hallazgos.", "filename": "search-and-investigation/investigation-workflow.md"},
    {"slug": "updates-and-settings", "title": "Updates and instance settings", "summary": "Aviso de commits nuevos en la rama que sigue la instancia y ajustes que se cambian desde la UI en vez de .env.", "filename": "operations/updates-and-settings.md"},
    {"slug": "api-summary", "title": "API summary", "summary": "Mapa de endpoints y workflows principales.", "filename": "operations/api_summary.md"},
    {"slug": "user-guide", "title": "User guide", "summary": "Flujo de analista desde upload hasta reporte.", "filename": "getting-started/user_guide.md"},
    {"slug": "search", "title": "Search workspace", "summary": "Búsqueda principal, frases de comandos, filtros, timeline y Artifact Views.", "filename": "search-and-investigation/search.md"},
    {"slug": "architecture", "title": "Arquitectura", "summary": "Frontend, backend, OpenSearch, almacenamiento y flujo de datos.", "filename": "architecture/overview.md"},
    {"slug": "quickstart", "title": "Primeros pasos", "summary": "Cómo levantar la app, crear un caso y empezar a investigar.", "filename": "getting-started/quickstart.md"},
    {"slug": "ingestion", "title": "Ingesta", "summary": "Qué ocurre al subir evidencia y cómo se detectan parsers y artefactos.", "filename": "evidence/ingestion.md"},
    {"slug": "evtx", "title": "EVTX / EvtxECmd", "summary": "Fuente principal actual para eventos Windows y su normalización.", "filename": "artifacts/evtx.md"},
    {"slug": "prefetch", "title": "Prefetch / PECmd", "summary": "Cómo se normaliza Prefetch parseado con PECmd y Prefetch raw nativo, y cómo se correlaciona con ejecución real.", "filename": "artifacts/prefetch.md"},
    {"slug": "lnk", "title": "LNK / LECmd", "summary": "Cómo se normalizan accesos mediante shortcuts Windows y cómo se usan en el análisis.", "filename": "artifacts/lnk.md"},
    {"slug": "jumplists", "title": "Jump Lists / JLECmd", "summary": "Cómo se normalizan documentos y accesos recientes por aplicación usando Jump Lists parseadas con JLECmd y automaticDestinations raw desde Velociraptor.", "filename": "artifacts/jumplists.md"},
    {"slug": "registry", "title": "Registry / RECmd", "summary": "Cómo se normalizan artefactos de registro de Windows parseados con RECmd y cómo se usan para persistencia, ejecución y actividad de usuario.", "filename": "artifacts/registry.md"},
    {"slug": "filesystem-mft-usn", "title": "Sistema de archivos / MFTECmd", "summary": "Cómo se normalizan $MFT y USN Journal parseados con MFTECmd y cómo se usan para actividad de archivos, borrados, ADS y posibles anomalías temporales.", "filename": "artifacts/filesystem_mft_usn.md"},
    {"slug": "browser", "title": "Browser activity", "summary": "Cómo se normalizan historial, descargas y términos de búsqueda parseados de navegador y cómo se correlacionan con MFT, LNK, Prefetch, EVTX y Defender.", "filename": "artifacts/browser.md"},
    {"slug": "velociraptor-ingest", "title": "Velociraptor ingest", "summary": "Cómo descubrir evidencias dentro de una colección Velociraptor y parsear directamente History/places.sqlite de navegador.", "filename": "evidence/velociraptor_ingest.md"},
    {"slug": "execution-artifacts", "title": "Execution artifacts", "summary": "Cómo se interpretan Amcache, ShimCache/AppCompatCache y RecentFileCache sin exagerar su significado forense.", "filename": "artifacts/execution_artifacts.md"},
    {"slug": "srum", "title": "SRUM / SrumECmd", "summary": "Cómo se interpreta SRUM como uso de red por aplicación, volúmenes de bytes y actividad sospechosa sin afirmar conexiones exactas ni exfiltración confirmada.", "filename": "artifacts/srum.md"},
    {"slug": "scheduled-tasks", "title": "Scheduled Tasks / Task Scheduler", "summary": "Cómo se interpretan XML y CSV de tareas programadas, su persistencia potencial y su correlación con EVTX, Prefetch y descargas.", "filename": "artifacts/scheduled_tasks.md"},
    {"slug": "defender", "title": "Windows Defender Artifacts", "summary": "Cómo se interpretan DetectionHistory, MPLog y CSV/JSON de Defender, incluyendo acciones, remediación y correlaciones.", "filename": "artifacts/defender.md"},
    {"slug": "powershell-artifacts", "title": "PowerShell artifacts", "summary": "Cómo se interpretan PSReadLine, transcripts y scripts PowerShell observados fuera de EVTX, incluyendo indicadores, correlaciones y limitaciones.", "filename": "artifacts/powershell_artifacts.md"},
    {"slug": "semi-automatic-analysis", "title": "Análisis semiautomático", "summary": "Qué busca cada sección y de qué evidencias se alimenta.", "filename": "search-and-investigation/semi_automatic_analysis.md"},
    {"slug": "builtin-rules", "title": "Reglas builtin", "summary": "Builtin detections actuales, cómo interpretarlas y cómo desactivarlas.", "filename": "rules/builtin_rules.md"},
    {"slug": "rule-authoring", "title": "Crear reglas", "summary": "Cómo añadir reglas heuristic, Sigma o YARA usando el formato real del proyecto.", "filename": "rules/rule_authoring.md"},
    {"slug": "app-sections", "title": "Secciones de la app", "summary": "Qué hace cada página del sidebar y cómo usarla en una investigación.", "filename": "search-and-investigation/app_sections.md"},
    {"slug": "mcp-server", "title": "MCP server", "summary": "Connect an MCP client (IDE, desktop assistant) to read a case: service token, stdio or HTTP, client setup, tools and troubleshooting.", "filename": "operations/mcp-server.md"},
    {"slug": "s3-import", "title": "Evidence from S3", "summary": "Import one object from an S3 bucket (AWS or S3-compatible) as evidence.", "filename": "evidence/s3-import.md"},
    {"slug": "azure-blob-import", "title": "Evidence from Azure Blob Storage", "summary": "Import one blob from an Azure Storage container (SAS, Entra ID service principal or account key) as evidence.", "filename": "evidence/azure-blob-import.md"},
    {"slug": "opensearch", "title": "OpenSearch", "summary": "Mapping, índices por caso, campos buscables y troubleshooting de indexación.", "filename": "operations/opensearch.md"},
    {"slug": "troubleshooting", "title": "Troubleshooting", "summary": "Problemas frecuentes y qué comprobar cuando algo no aparece.", "filename": "operations/troubleshooting.md"},
    {"slug": "backup-restore", "title": "Backup and restore", "summary": "Qué respaldar, cómo probar backups y cómo restaurar datos de la plataforma.", "filename": "deployment/backup-restore.md"},
    {"slug": "update-rollback", "title": "Update and rollback", "summary": "Procedimiento de actualización, smoke test y rollback para beta privada.", "filename": "deployment/update-rollback.md"},
    {"slug": "beta-troubleshooting", "title": "Beta troubleshooting", "summary": "Diagnóstico operativo de servicios, colas, disco, parsers y exposición de red.", "filename": "deployment/troubleshooting.md"},
    {"slug": "security", "title": "Security", "summary": "Advertencias de seguridad, manejo de secretos y reporte seguro de bugs.", "filename": "SECURITY.md"},
    {"slug": "known-limitations", "title": "Known limitations", "summary": "Limitaciones beta explícitas por parser, búsqueda, detecciones y despliegue.", "filename": "KNOWN_LIMITATIONS.md"},
    {"slug": "roadmap", "title": "Roadmap", "summary": "Siguientes evidencias y prioridades recomendadas.", "filename": "roadmap.md"},
    {"slug": "documentation-maintenance", "title": "Mantenimiento de documentación", "summary": "Checklist para que la documentación no se quede atrás.", "filename": "maintenance/documentation-maintenance.md"},
]

DEMO_DOC_SLUGS: set[str] = set()


def _visible_docs_catalog() -> list[dict]:
    if get_settings().demo_cases_enabled:
        return DOCS_CATALOG
    return [item for item in DOCS_CATALOG if item["slug"] not in DEMO_DOC_SLUGS]


def _queue_stats(connection: Redis, name: str) -> dict:
    queue = Queue(name, connection=connection)
    return {
        "queued": queue.count,
        "started": len(StartedJobRegistry(name, connection=connection)),
        "failed": len(FailedJobRegistry(name, connection=connection)),
        "finished": len(FinishedJobRegistry(name, connection=connection)),
    }


def _disk_status(used_percent: float) -> str:
    if used_percent >= DISK_CRITICAL_PERCENT:
        return "critical"
    if used_percent >= DISK_DEGRADED_PERCENT:
        return "degraded"
    return "healthy"


def _opensearch_watermark_risk(disk_used_percent: float, write_blocked: bool | None = None) -> str:
    if write_blocked or disk_used_percent >= DISK_CRITICAL_PERCENT:
        return "high"
    if disk_used_percent >= DISK_DEGRADED_PERCENT:
        return "medium"
    return "low"


@router.get("/api/system/status")
def system_status(db: Session = Depends(get_db)) -> dict:
    data_dir = Path(settings.backend_data_dir)
    disk = psutil.disk_usage(str(data_dir))
    vm = psutil.virtual_memory()
    connection = Redis.from_url(settings.redis_url)
    queues = {
        "dfir-ingest": _queue_stats(connection, "dfir-ingest"),
        "dfir-rules": _queue_stats(connection, "dfir-rules"),
        "dfir-analysis": _queue_stats(connection, "dfir-analysis"),
    }
    workers = Worker.all(connection=connection)
    opensearch_info = {
        "available": False,
        "cluster_status": "unknown",
        "heap_used_percent": None,
        "indices": 0,
        "docs_count": 0,
        "cluster_create_index_blocked": None,
        "cluster_write_blocked": None,
        "target_index_write_blocked": None,
        "target_index_read_only_allow_delete": None,
        "bulk_indexing_permitted": None,
        "ingest_writable": None,
        "blocking_reasons": [],
        "disk_allocation": [],
    }
    try:
        client = get_opensearch_client()
        health = client.cluster.health()
        indices = client.cat.indices(format="json")
        nodes = client.nodes.stats(metric="jvm")
        preflight = get_opensearch_ingest_preflight(None)
        heap_used_percent = None
        for node in (nodes.get("nodes") or {}).values():
            heap_used_percent = node.get("jvm", {}).get("mem", {}).get("heap_used_percent")
            if heap_used_percent is not None:
                break
        opensearch_info = {
            "available": True,
            "cluster_status": health.get("status", "unknown"),
            "heap_used_percent": heap_used_percent,
            "indices": len(indices),
            "docs_count": sum(int(item.get("docs.count", 0) or 0) for item in indices),
            "cluster_create_index_blocked": preflight.get("cluster_create_index_blocked"),
            "cluster_write_blocked": preflight.get("cluster_write_blocked") or preflight.get("cluster_read_only_allow_delete"),
            "target_index_write_blocked": preflight.get("target_index_write_blocked"),
            "target_index_read_only_allow_delete": preflight.get("target_index_read_only_allow_delete"),
            "bulk_indexing_permitted": preflight.get("bulk_indexing_permitted"),
            "ingest_writable": preflight.get("ingest_writable"),
            "blocking_reasons": list(preflight.get("blocking_reasons") or []),
            "disk_allocation": list(preflight.get("disk_allocation") or []),
            "write_blocked": bool(
                preflight.get("cluster_create_index_blocked")
                or preflight.get("cluster_write_blocked")
                or preflight.get("cluster_read_only_allow_delete")
                or preflight.get("target_index_write_blocked")
                or preflight.get("target_index_read_only_allow_delete")
            ),
            "watermark_risk": _opensearch_watermark_risk(
                float(disk.percent),
                bool(
                    preflight.get("cluster_create_index_blocked")
                    or preflight.get("cluster_write_blocked")
                    or preflight.get("cluster_read_only_allow_delete")
                    or preflight.get("target_index_write_blocked")
                    or preflight.get("target_index_read_only_allow_delete")
                ),
            ),
        }
    except Exception:  # noqa: BLE001
        pass
    effective = get_effective_settings(db)
    return {
        "cpu": {"percent": psutil.cpu_percent(interval=0.1), "count": psutil.cpu_count() or 1},
        "memory": {"total": vm.total, "used": vm.used, "percent": vm.percent},
        "disk": {
            "data_dir_total": disk.total,
            "data_dir_used": disk.used,
            "data_dir_free": disk.free,
            "data_dir_percent": disk.percent,
            "status": _disk_status(float(disk.percent)),
            "warning_threshold_percent": DISK_DEGRADED_PERCENT,
            "critical_threshold_percent": DISK_CRITICAL_PERCENT,
        },
        "queues": queues,
        "opensearch": opensearch_info,
        "evtx_parser_backends": detect_evtx_parser_backends(),
        "ez_parser_tools": detect_ez_tools(),
        "core_parser_backend_evaluation": build_core_parser_backend_evaluation(),
        "disk_image_adapters": disk_image_readiness(),
        "workers": {"active": len(workers), "known": [worker.name for worker in workers]},
        "settings": {
            "ingest_batch_size": effective["INGEST_BATCH_SIZE"],
            "opensearch_bulk_docs": effective["OPENSEARCH_BULK_DOCS"],
            "opensearch_bulk_bytes": effective["OPENSEARCH_BULK_BYTES"],
            "max_parallel_artifacts": effective["MAX_PARALLEL_ARTIFACTS"],
            "max_parallel_rule_runs": effective["MAX_PARALLEL_RULE_RUNS"],
        },
        "deployment": {
            "opensearch_java_heap": effective["OPENSEARCH_JAVA_HEAP"],
            "backend_uvicorn_workers": effective["BACKEND_UVICORN_WORKERS"],
            "worker_scale_hint": "Use docker compose up -d --scale worker=N",
        },
    }


@router.get("/api/system/task-registry")
def system_task_registry() -> dict:
    return build_task_registry_summary()


@router.get("/api/system/task-health")
def system_task_health() -> dict:
    return build_task_health_snapshot()


@router.get("/api/system/settings")
def system_settings(db: Session = Depends(get_db)) -> dict:
    effective = get_effective_settings(db)
    runtime = {key: effective[key] for key in RUNTIME_DEFAULTS}
    deployment = {key: effective[key] for key in DEPLOYMENT_DEFAULTS}
    meta = {
        key: {
            "category": value.get("category"),
            "description": value.get("description"),
            "requires_restart": bool(value.get("requires_restart")),
            "restart_scope": value.get("restart_scope", "none"),
            "applies_immediately": bool(value.get("applies_immediately", True)),
        }
        for key, value in SETTING_META.items()
        if key != PERFORMANCE_PROFILE_KEY
    }
    return {
        "runtime": runtime,
        "deployment": deployment,
        "meta": meta,
    }


def require_settings_admin(request: Request, db: Session = Depends(get_db)) -> None:
    """Changing or resetting instance settings is for administrators; a no-op when authentication
    is disabled (tests, dev)."""
    if not get_settings().auth_enabled:
        return
    from app.services.auth_dependencies import get_current_user

    if not get_current_user(request, db).is_admin:
        raise HTTPException(status_code=403, detail="Admin required")


@router.patch("/api/system/settings")
def patch_system_settings(payload: dict, db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    changed = payload.get("settings", {})
    if not isinstance(changed, dict):
        raise HTTPException(status_code=400, detail="settings must be an object")
    unknown = sorted(str(key) for key in changed if key not in TUNABLE_SETTING_KEYS)
    if unknown:
        raise HTTPException(status_code=400, detail=f"Not a tunable setting: {', '.join(unknown)}")
    updated = []
    runtime_applied = []
    requires_restart = []
    restart_scopes = []
    warnings = []
    for key, value in changed.items():
        set_setting(db, key, value)
        updated.append(key)
        meta = SETTING_META.get(key, {})
        if meta.get("applies_immediately", True):
            runtime_applied.append(key)
        else:
            requires_restart.append(key)
            restart_scope = meta.get("restart_scope", key)
            if restart_scope not in restart_scopes:
                restart_scopes.append(restart_scope)
    if "worker" in restart_scopes:
        warnings.append(f"Run: docker compose up -d --scale worker={changed.get('WORKER_SCALE')}")
    if "opensearch" in restart_scopes:
        warnings.append("Update desired OpenSearch heap and restart opensearch: docker compose up -d --force-recreate opensearch")
    effective = get_effective_settings(db)
    return {
        "updated": updated,
        "requires_restart": requires_restart,
        "restart_scopes": restart_scopes,
        "runtime_applied": runtime_applied,
        "warnings": warnings,
        "settings": effective,
    }


def settings_admin_name(request: Request, db: Session = Depends(get_db)) -> str:
    """Like require_settings_admin, and returns who it is for the activity log."""
    if not get_settings().auth_enabled:
        return "system"
    from app.services.auth_dependencies import get_current_user

    user = get_current_user(request, db)
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin required")
    return str(getattr(user, "username", None) or "admin")


@router.get("/api/system/update-status")
def get_update_status(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    from app.services.update_check import update_status

    return update_status(db)


@router.post("/api/system/update-status/check")
def check_update_status(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    from app.services.update_check import update_status

    return update_status(db, force=True)


@router.get("/api/admin/instance-settings")
def get_instance_settings(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    from app.core.instance_settings import describe

    return describe(db)


@router.patch("/api/admin/instance-settings")
def patch_instance_settings(payload: dict, db: Session = Depends(get_db), actor: str = Depends(settings_admin_name)) -> dict:
    """{"settings": {"KEY": value}}; a null value removes the one saved from the UI (back to .env).
    All or nothing: one invalid value rejects the whole request."""
    from app.core.activity import log_activity
    from app.core.config import Settings
    from app.core.instance_settings import BY_KEY, describe, stored_overrides, store_override, validate_value

    changed = payload.get("settings")
    if not isinstance(changed, dict) or not changed:
        raise HTTPException(status_code=400, detail="settings must be a non-empty object")
    unknown = sorted(str(key) for key in changed if key not in BY_KEY)
    if unknown:
        raise HTTPException(status_code=400, detail=f"Not an instance setting: {', '.join(unknown)}")
    values: dict = {}
    for key, value in changed.items():
        try:
            values[key] = None if value is None else validate_value(BY_KEY[key], value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Settings' own validators (e.g. memory upload limits that depend on each other), with every
    # value saved after this request.
    after = {**stored_overrides(db), **values}
    try:
        Settings(**{BY_KEY[key].field: value for key, value in after.items() if value is not None})
    except Exception as exc:  # pydantic ValidationError
        raise HTTPException(status_code=400, detail=f"Invalid combination of settings: {exc}") from exc
    before = stored_overrides(db)
    for key, value in values.items():
        store_override(db, key, value)
    db.commit()
    changes = [f"{key}: {before.get(key, '.env')} -> {'.env' if value is None else value}" for key, value in values.items() if before.get(key) != value]
    if changes:
        log_activity(
            db,
            activity_type="instance_settings_changed",
            title="Instance settings changed",
            message="; ".join(changes),
            actor=actor,
            metadata={"keys": sorted(values)},
        )
    return describe(db)


@router.get("/api/admin/host-agent")
def get_host_agent(_admin: None = Depends(require_settings_admin)) -> dict:
    from app.services.host_agent import state

    return state()


@router.get("/api/admin/memory-module")
def get_memory_module(_admin: None = Depends(require_settings_admin)) -> dict:
    from app.services.host_agent import memory_module

    return memory_module()


@router.post("/api/admin/host-agent/requests", status_code=202)
def post_host_agent_request(payload: dict, db: Session = Depends(get_db), actor: str = Depends(settings_admin_name)) -> dict:
    """{"action": "restart", "services": [...]}, {"action": "upgrade"} or {"action": "memory", "memory": "on"|"off"}:
    carried out by the host agent."""
    from app.core.activity import log_activity
    from app.services.host_agent import HostAgentError, create_request

    action = str(payload.get("action") or "")
    services = payload.get("services")
    if services is not None and not (isinstance(services, list) and all(isinstance(item, str) for item in services)):
        raise HTTPException(status_code=400, detail="services must be a list of names")
    memory = payload.get("memory")
    if memory is not None and not isinstance(memory, str):
        raise HTTPException(status_code=400, detail="memory must be on or off")
    try:
        request = create_request(action, services, actor, memory=memory)
    except HostAgentError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    log_activity(
        db,
        activity_type=f"host_agent_{action}_requested",
        title={"upgrade": "Upgrade requested", "memory": f"Memory analysis {memory} requested"}.get(action, "Restart requested"),
        message=" ".join([action, *(request.get("services") or []), request.get("memory") or ""]).strip() + f" (request {request['id']})",
        actor=actor,
        metadata={"request_id": request["id"]},
    )
    return request


@router.post("/api/system/settings/reset")
def reset_system_settings(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    reset = reset_settings(db)
    return {
        "updated": reset,
        "requires_restart": [],
        "runtime_applied": reset,
        "warnings": [],
        "settings": get_effective_settings(db),
    }


@router.get("/api/docs")
def list_docs() -> list[dict]:
    return [{"slug": item["slug"], "title": item["title"], "summary": item["summary"]} for item in _visible_docs_catalog()]


@router.get("/api/docs/{slug}")
def get_doc(slug: str) -> dict:
    for item in _visible_docs_catalog():
        if item["slug"] != slug:
            continue
        path = DOCS_ROOT / item["filename"]
        if not path.exists():
            return {
                "slug": item["slug"],
                "title": item["title"],
                "summary": item["summary"],
                "content": f"# Documento no encontrado\n\nNo se encontró `{item['filename']}` en la carpeta `docs/`.",
            }
        return {
            "slug": item["slug"],
            "title": item["title"],
            "summary": item["summary"],
            "content": path.read_text(encoding="utf-8"),
        }
    return {
        "slug": slug,
        "title": "Documento no encontrado",
        "summary": "El slug solicitado no existe en el catálogo de documentación.",
        "content": f"# Documento no encontrado\n\nNo existe documentación registrada para `{slug}`.",
    }


@router.get("/api/admin/performance")
def get_admin_performance(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    return performance_state(db)


@router.patch("/api/admin/performance")
def patch_admin_performance(payload: dict, db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    try:
        return save_performance_profile(
            db,
            payload.get("profile") or "balanced",
            payload.get("settings") or {},
            confirm_max=bool(payload.get("confirm_max")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/admin/performance/apply")
def apply_admin_performance(payload: dict, db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    try:
        return save_performance_profile(
            db,
            payload.get("profile") or "balanced",
            payload.get("settings") or {},
            confirm_max=bool(payload.get("confirm_max")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/admin/performance/apply-profile")
def apply_admin_performance_profile(payload: dict, db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    try:
        return save_performance_profile(
            db,
            payload.get("profile") or "balanced",
            payload.get("settings") or {},
            confirm_max=bool(payload.get("confirm_max")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/admin/performance/apply-recommended")
def apply_admin_performance_recommended(payload: dict | None = None, db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    try:
        return apply_recommended_profile(db, confirm_max=bool((payload or {}).get("confirm_max")))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/admin/performance/restart")
def restart_admin_performance(payload: dict, _admin: None = Depends(require_settings_admin)) -> dict:
    try:
        return restart_plan(payload.get("services") or [])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/admin/performance/restart-instructions")
def admin_performance_restart_instructions(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    state = performance_state(db)
    return manual_restart_instructions(list(state.get("services_to_restart") or []))




@router.get("/api/admin/performance/recommendation")
def admin_performance_recommendation(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    return performance_state(db)["recommendation"]


@router.get("/api/admin/performance/resources")
def admin_performance_resources(db: Session = Depends(get_db), _admin: None = Depends(require_settings_admin)) -> dict:
    return performance_resources(db)
