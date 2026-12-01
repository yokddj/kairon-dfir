from functools import lru_cache
from pathlib import Path
import os
import re

from pydantic import Field
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_version: str = "1.2.0"
    app_vendor_id: str = "yokddj"
    app_build_channel: str = "public-beta"
    app_build_fingerprint: str = "kairon-dfir-public-beta"

    postgres_db: str = "dfir"
    postgres_user: str = "dfir"
    postgres_password: str = "dfir"
    postgres_host: str = "postgres"
    postgres_port: int = 5432

    redis_url: str = "redis://redis:6379/0"

    opensearch_host: str = "opensearch"
    opensearch_port: int = 9200
    opensearch_user: str = "admin"
    opensearch_password: str = "admin"
    opensearch_ssl: bool = False
    opensearch_verify_certs: bool = False
    opensearch_index_prefix: str = "dfir-events"
    opensearch_memory_index_prefix: str = "dfir-memory"
    # Must not start with opensearch_index_prefix: Search queries "<prefix>-*".
    opensearch_table_index_prefix: str = "dfir-tables"
    report_brand_name: str = "Kairon DFIR"
    report_brand_subtitle: str = "Digital Forensics & Incident Response"
    report_brand_primary_color: str = "#0f172a"
    report_include_logo: bool = False
    report_logo_path: str = ""

    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    backend_cors_origins: str = "*"
    # Empty by default: the browser reaches the API on the page's own origin (/api through Nginx or
    # the Vite proxy), so only the KAIRON_ALLOWED_ORIGINS list is ever needed. A catch-all pattern
    # here would let any web page make requests with the analyst's session.
    backend_cors_origin_regex: str = ""
    session_secret_key: str = os.getenv("KAIRON_SESSION_SECRET", "CHANGE_ME_SESSION_SECRET")
    auth_enabled: bool = os.getenv("KAIRON_AUTH_ENABLED", "true").lower() not in ("0", "false", "no")
    bootstrap_admin_username: str = os.getenv("KAIRON_BOOTSTRAP_ADMIN_USERNAME", "")
    bootstrap_admin_password: str = os.getenv("KAIRON_BOOTSTRAP_ADMIN_PASSWORD", "")
    bootstrap_admin_email: str = os.getenv("KAIRON_BOOTSTRAP_ADMIN_EMAIL", "")
    allowed_origins_env: str = os.getenv("KAIRON_ALLOWED_ORIGINS", "http://localhost:5173")
    # Seals AI provider API keys at rest (app.services.ai.crypto). Falls back
    # to session_secret_key when unset so a fresh deployment works out of the
    # box; rotating either secret invalidates the stored provider keys.
    ai_secret_key: str = os.getenv("KAIRON_AI_SECRET_KEY", "")
    # Importing evidence from an S3 bucket makes the backend download from outside the lab, so it is
    # off until the operator turns it on (S3_SOURCE_ENABLED=true); credentials are set in the UI.
    s3_source_enabled: bool = False
    # Same for Azure Blob Storage (AZURE_BLOB_SOURCE_ENABLED=true); credentials are set in the UI.
    azure_blob_source_enabled: bool = False
    # Update check (app.services.update_check): asks GitHub's public API whether the branch the
    # instance follows has commits newer than the running build. Only the commit ids are sent.
    update_check_enabled: bool = True
    update_check_repository: str = "yokddj/kairon-dfir"
    update_check_branch: str = "main"
    update_check_interval_hours: int = 6
    # 256 GiB: memory captures of 32/64 GB machines and full disk images routinely exceed 32 GiB. The
    # real guard is the free-space check every upload runs before it starts.
    backend_max_upload_size: int = Field(default=274877906944)
    backend_upload_idle_timeout_seconds: int = 60
    # Sole authority for activating the Memory capability at application-composition
    # level (router mounting, startup reconciliation, evidence-integration paths).
    # Defaults to True to preserve current deployment behavior, where Memory has
    # always been mounted unconditionally; this is distinct from
    # memory_analysis_enabled below, which gates actual analysis execution
    # (Volatility/MemProcFS) once the capability is already active.
    memory_enabled: bool = True
    memory_analysis_enabled: bool = False
    volatility3_command: str = "vol"
    memprocfs_command: str = "memprocfs"
    # MemProcFS's library, loaded in a child process for FindEvil (see
    # app/services/memory/memprocfs_runner.py). The memory-worker image installs it here.
    memprocfs_library: str = "/opt/memprocfs/vmm.so"
    # If the MemProcFS FindEvil child is killed by a signal (observed: SIGSEGV inside
    # VMMDLL_Initialize's forensic mode on some amd64 hosts, intermittent, see
    # PROJECT_CONTEXT.md), retry it once under gdb: a ptrace'd process is already known
    # to sometimes dodge the same race condition (timing-sensitive crash), and if it
    # crashes again under gdb, a real native backtrace is captured for diagnosis instead
    # of only "killed by signal 11" with empty stderr. gdb must be present in the image
    # (docker/memory-worker/Dockerfile) for this to do anything; if it is missing, the
    # retry is skipped and the original signal is reported as before.
    memprocfs_crash_retry_enabled: bool = True
    memprocfs_gdb_command: str = "gdb"
    # Opt-in, off by default: MemProcFS's forensic scan ships with built-in YARA rules
    # (a curated subset of Elastic Security's protections-artifacts: YR_TROJAN, YR_HACKTOOL,
    # YR_RANSOMWARE, YR_BACKDOOR, YR_SHELLCODE, YR_ROOTKIT...), already present in the binaries
    # the memory-worker image downloads (see docker/memory-worker/fetch_memprocfs.py) but disabled
    # at runtime unless MemProcFS is told the operator accepts the Elastic License 2.0 that
    # covers them (https://www.elastic.co/licensing/elastic-license) -- a separate, non-OSI
    # license from both Kairon's AGPL-3.0 and MemProcFS's own AGPL-3.0, so acceptance has to be an
    # explicit, deliberate operator choice, never a Kairon default silently binding whoever builds
    # the image. The YARA findings themselves (YR_* rows) were already wired end to end
    # (artifact_normalizers.FINDEVIL_TYPES, the memprocfs_tables "yara" table) in anticipation of
    # this flag; without it MemProcFS simply reports none, which is indistinguishable from "no
    # matches" in the UI (by design: the analyst is never told a check was skipped for licensing
    # reasons they did not choose). See docs/memory/memory_analysis.md and
    # docker/memory-worker/THIRD_PARTY_NOTICES.md.
    memprocfs_yara_accept_elastic_license: bool = False
    memory_tools_auto_install_enabled: bool = False
    memory_allow_external_tool_execution: bool = False
    memory_backend_check_timeout_seconds: int = 10
    memory_backend_status_cache_seconds: int = 60
    memory_preferred_backend: str = "volatility3"
    memory_max_upload_size: int = 2147483648
    memory_upload_enabled: bool = False
    memory_upload_max_bytes: int = 274877906944
    memory_upload_chunk_size_bytes: int = 67108864
    memory_upload_chunk_size_min_bytes: int = 1048576
    memory_upload_chunk_size_max_bytes: int = 268435456
    memory_upload_staging_root: str = ""
    memory_upload_cleanup_age_seconds: int = 86400
    memory_upload_request_timeout_seconds: int = 1800
    memory_upload_verification_timeout_seconds: int = 1800
    memory_upload_finalization_timeout_seconds: int = 1800
    memory_upload_stale_timeout_seconds: int = 900
    memory_upload_session_ttl_seconds: int = 86400
    memory_upload_session_ttl_hours: int = 24
    memory_upload_min_free_space_bytes: int = 53687091200
    memory_upload_case_quota_bytes: int = 107374182400
    memory_upload_direct_threshold_bytes: int = 1073741824
    memory_upload_default_concurrency: int = 2
    memory_upload_max_concurrency: int = 4
    memory_upload_max_parallel_chunks: int = 2
    memory_upload_allowed_extensions: str = ".raw,.mem,.dmp,.dump,.bin,.img,.vmem,.lime"
    unified_upload_evidence_memory_dump: bool = False
    unified_upload_evidence_disk_image: bool = False
    unified_upload_evidence_archive: bool = False
    wizard_advanced_options_enabled: bool = False
    memory_job_timeout_seconds: int = 900
    memory_plugin_timeout_seconds: int = 600
    memory_plugin_output_max_bytes: int = 10485760
    memory_profile_timeout_overhead_seconds: int = 300
    memory_job_timeout_cleanup_margin_seconds: int = 300
    memory_plugin_termination_grace_seconds: int = 15
    memory_output_dir: str = ""
    memory_worker_mode: str = "external_command"
    memory_task_queue: str = "memory"
    memory_require_dedicated_worker: bool = True
    memory_worker_concurrency: int = 1
    memory_worker_uid: int = 10001
    memory_worker_gid: int = 10001
    memory_worker_container_name: str = "dfir_app-memory-worker-1"
    memory_evidence_shared_gid: int = 10001
    memory_allowed_plugins: str = (
        "windows.info,windows.pslist,windows.pstree,windows.psscan,windows.cmdline,"
        "windows.envars,windows.getsids,windows.privileges,"
        "windows.netscan,windows.netstat,windows.dlllist,windows.ldrmodules,windows.handles,"
        "windows.modules,windows.driverscan,windows.malfind,windows.vadinfo,windows.consoles,"
        "windows.cmdscan,windows.filescan,kairon.findevil,memprocfs.findevil,kairon.psreadline,memprocfs.console,"
        "linux.pslist,linux.pstree,linux.sockstat,linux.bash,"
        "linux.psaux,linux.psscan,linux.lsof,linux.lsmod,linux.malware.malfind,kairon.linux_findevil,"
        "linux.pagecache.Files"
    )
    memory_allowed_profiles: str = (
        "metadata_only,processes_basic,processes_extended,"
        "network_basic,modules_basic,handles_basic,kernel_basic,suspicious_memory,"
        "shell_history_basic,files_basic,find_evil"
    )
    memory_default_profile: str = "metadata_only"
    memory_process_profile_enabled: bool = False
    memory_max_process_rows: int = 100000
    memory_max_command_line_length: int = 16384
    memory_max_raw_field_length: int = 65536
    memory_raw_output_retention_enabled: bool = True
    memory_symbol_network_access_enabled: bool = False
    memory_symbol_mode: str = "offline_only"
    memory_symbol_managed_download_enabled: bool = False
    # Download the exact Windows kernel PDB from Microsoft's public symbol server, from the memory
    # worker, when an evidence needs one the cache lacks. Only the PDB name, GUID and age leave the
    # server. A plain alternative to the egress-gateway managed mode, for servers allowed to reach
    # msdl.microsoft.com (and its *.blob.core.windows.net redirects).
    memory_symbol_direct_download_enabled: bool = False
    # Engine of Windows memory analysis: memprocfs (no kernel symbols needed; Volatility then runs
    # only when the analyst asks for it) or volatility (the previous behaviour).
    memory_windows_default_engine: str = "memprocfs"
    memory_symbol_allowed_hosts: str = ""
    memory_symbol_download_timeout_seconds: int = 180
    memory_symbol_connect_timeout_seconds: int = 15
    memory_symbol_max_redirects: int = 5
    memory_symbol_download_max_bytes: int = 1073741824
    memory_symbol_isf_max_bytes: int = 268435456
    memory_symbol_cache_max_bytes: int = 5368709120
    memory_symbol_cache_root: str = ""
    memory_symbol_download_concurrency: int = 1
    memory_symbol_task_queue: str = "memory-symbols"
    memory_symbol_partial_ttl_seconds: int = 86400
    memory_symbol_request_stale_seconds: int = 900
    memory_symbol_initial_host: str = "msdl.microsoft.com"
    memory_symbol_redirect_suffixes: str = ".blob.core.windows.net"
    # Egress gateway (symbol-fetcher -> symbol-egress-gateway -> Internet).
    # The fetcher never makes outbound connections except to the gateway.
    memory_symbol_egress_gateway_url: str = "http://symbol-egress-gateway:8443"
    memory_symbol_egress_gateway_secret: str = ""
    memory_symbol_egress_gateway_timeout_seconds: int = 60
    memory_symbol_egress_replay_window_seconds: int = 60
    memory_symbol_egress_max_response_bytes: int = 1073741824
    # Local-operator approval. Disabled by default.  When disabled, the CLI
    # refuses to approve requests.  This is an interim server-administrator
    # authorization mechanism, not a replacement for future application RBAC.
    memory_symbol_local_approval_enabled: bool = False
    memory_symbol_approval_ttl_seconds: int = 600
    memory_symbol_approval_single_use: bool = True
    # This is deliberately separate from feature enablement.  It may only be
    # true when deployment-level egress enforcement has been independently
    # verified; application URL checks are not a network sandbox.
    memory_symbol_network_isolation_ready: bool = False
    # Kairon does not currently provide authenticated administrator roles.
    # Keep the mutation unavailable until that control exists.
    memory_symbol_admin_authorization_enforced: bool = False
    memory_symbol_admin_authorization_required: bool = True
    # Automatic Windows symbol resolution: auto-probe on upload and
    # auto-acquire (managed, server-side) when the cache misses.
    # Both default to FALSE in the v1 stabilization sprint so the
    # minimal critical path is preserved.  When the operator
    # enables MEMORY_AUTO_PREPARATION the symbol probe and
    # acquisition are turned back on.
    memory_auto_symbol_probe: bool = True
    memory_auto_symbol_acquire: bool = False
    # Master switch for the entire post-registration automation
    # pipeline (probe, content identity, symbol preparation
    # enqueue, OpenSearch initialization, active-result
    # materialization).  When False, the memory upload lifecycle
    # only registers the Evidence row and never schedules
    # background work as part of the critical path.
    memory_auto_preparation: bool = True
    # Run all (sequential profile batch) is enabled in the v1
    # stabilization sprint.  The UI only exposes the action when
    # the evidence preparation is "ready" (effective_state=ready);
    # for non-ready evidences the per-profile Run actions remain
    # the only way to execute a memory profile.
    memory_run_all_enabled: bool = True
    # How long a preparation row may stay in queued / probing /
    # acquiring before reconciliation considers it stale.  The
    # reconciliation is gated by facts (a successful metadata run
    # always wins) but this threshold is the last-resort safety
    # net for queues that never produced a heartbeat.
    memory_preparation_stale_seconds: int = 600
    # Cap on concurrent managed acquisitions (per backend process).
    memory_symbol_max_concurrent_acquisitions: int = 1
    # How many times a single preparation can fail before it goes
    # into the "unsupported" terminal state.  The negative cache
    # also has a TTL below.
    memory_symbol_acquisition_retry_limit: int = 2
    # Negative cache TTL for symbols that the configured source
    # does not provide.  During this window the system will not
    # retry the acquisition.
    memory_symbol_negative_cache_ttl_seconds: int = 86400
    # How often the global reconciliation pass may run (seconds).
    memory_symbol_reconcile_interval_seconds: int = 300

    # --- Exact Symbol Recovery Sources v1 ---
    # Manual import: enabled only when an administrator is ready
    # to receive operator-supplied PDBs / ISFs / packages.  The
    # front-end does not control this; only server-side config.
    memory_symbol_manual_import_enabled: bool = False
    # Corporate / SymProxy source: enabled only when the operator
    # has configured at least one source row in
    # ``memory_symbol_recovery_sources``.  This flag is the master
    # switch.
    memory_symbol_corporate_source_enabled: bool = False
    # Allow automatic fallback across recovery sources.  When
    # ``False`` the orchestrator stops at the first failure; the
    # operator must explicitly re-trigger recovery.
    memory_symbol_automatic_fallback_enabled: bool = False
    # Maximum bytes for an administrator-uploaded PDB.
    memory_symbol_pdb_upload_max_bytes: int = 536870912  # 512 MiB
    # Maximum bytes for an administrator-uploaded ISF (JSON or
    # JSON.xz).
    memory_symbol_isf_upload_max_bytes: int = 268435456  # 256 MiB
    # Maximum bytes for an offline symbol package archive.
    memory_symbol_package_max_bytes: int = 1073741824  # 1 GiB
    # Maximum total uncompressed bytes the package extractor will
    # emit (zip-bomb protection).
    memory_symbol_package_extract_max_bytes: int = 5368709120  # 5 GiB
    # Maximum number of files in a single offline package.
    memory_symbol_package_max_files: int = 100
    # Allowed file extensions in an offline package.  No
    # executables, no scripts.
    memory_symbol_package_allowed_extensions: str = ".pdb,.isf,.json,.xz"
    # Quarantine directory for administrator imports.  Defaults
    # to ``<backend_temp_dir>/symbol-import-quarantine``.
    memory_symbol_import_quarantine_root: str = ""
    # Corporate symbol server connect/read timeouts.
    memory_symbol_corporate_connect_timeout_seconds: int = 15
    memory_symbol_corporate_read_timeout_seconds: int = 120

    # --- Hardening v1: explicit feature gates ---
    # The Kairon application does not currently provide a mature
    # authenticated administrator role.  Every administrative
    # recovery endpoint (manual PDB/ISF/package import, corporate
    # source configuration, recovery orchestration for non-Microsoft
    # sources) is gated on ``memory_symbol_admin_recovery_enabled``,
    # which defaults to ``False``.  When the flag is ``False`` the
    # endpoints return 404 (not 403) so the existence of the
    # feature is not advertised to untrusted callers.
    memory_symbol_admin_recovery_enabled: bool = False
    # Hard cap on the number of objects in a parsed ISF.  Defends
    # against maliciously nested JSON.
    memory_symbol_isf_max_objects: int = 200000
    # Hard cap on the maximum nesting depth of a parsed ISF.
    memory_symbol_isf_max_depth: int = 32
    # Hard cap on the maximum length of any string in the ISF.
    memory_symbol_isf_max_string_bytes: int = 1_048_576  # 1 MiB
    # Hard cap on the maximum number of keys in any object.
    memory_symbol_isf_max_object_keys: int = 10000
    # Hard cap on the maximum length of any array.
    memory_symbol_isf_max_array_length: int = 100000
    backend_multipart_max_files: int = 10000
    backend_multipart_max_fields: int = 20000
    backend_multipart_max_part_size: int = 1048576
    backend_enable_experimental_folder_upload: bool = False
    backend_experimental_folder_upload_max_files: int = 2000
    disk_image_ingest_enabled: bool = True
    disk_image_max_bytes: int = 1099511627776
    disk_image_max_segments: int = 64
    disk_image_max_partitions: int = 64
    # Disk file explorer (app.services.disk_file_explorer): limits of one export.
    disk_file_export_max_bytes: int = 2 * 1024**3
    disk_file_export_max_files: int = 5000
    disk_file_browser_max_entries: int = 10000
    disk_image_max_files_per_volume: int = 50000
    disk_image_max_bytes_per_volume: int = 10737418240
    disk_image_max_directory_depth: int = 16
    disk_image_max_path_length: int = 4096
    disk_image_job_timeout_seconds: int = 14400
    disk_image_inspection_timeout_seconds: int = 900
    disk_image_export_timeout_seconds: int = 7200
    disk_image_allowed_extensions: str = ".dd,.img,.raw,.e01,.ex01,.e02,.e03,.e04,.e05,.vmdk,.vhd,.vhdx,.qcow,.qcow2,.vdi"
    disk_image_virtual_size_max_bytes: int = 1099511627776
    disk_image_virtual_physical_ratio_max: int = 100
    disk_image_min_free_space_reserve: int = 268435456
    disk_image_convert_timeout: int = 3600
    disk_image_check_timeout: int = 600
    disk_image_max_chain_depth: int = 3
    disk_image_max_extents: int = 64
    backend_experimental_folder_upload_max_total_bytes: int = 2147483648
    # Experimental Mismatched-Symbol Analysis v1.  When ``False``
    # (the default) the experimental endpoints return 404, the
    # operator CLI refuses to create candidates, and no
    # ``MemoryExperimentalSymbolCandidate`` / ``MemoryExperimentalRun``
    # rows can be created.  The flag is the single authoritative
    # switch for the entire trust domain boundary.
    memory_symbol_experimental_mismatch_enabled: bool = False
    # Worker queue for experimental analysis tasks.  Isolated from
    # the validated memory queue so experimental work cannot starve
    # validated analysis.
    memory_experimental_task_queue: str = "memory-experimental"
    # OpenSearch index prefix for the experimental results.  The
    # full index name is ``{prefix}-{case_id}``.
    opensearch_memory_experimental_index_prefix: str = "dfir-memory-experimental"
    # Per-run timeout (seconds) for the experimental canary and
    # full-run profile dispatch.  Defaults are conservative
    # ceilings; the worker task timeouts override them.
    memory_experimental_canary_timeout_seconds: int = 600
    memory_experimental_run_timeout_seconds: int = 3600
    # Acknowledgement contract.  The frontend must echo the
    # warning text verbatim.  The default is the canonical
    # "experimental-mismatch-ack-v1" string.
    memory_experimental_ack_warning_version: str = "experimental-mismatch-ack-v1"
    # Volatility-native compatibility probe.  When a Windows
    # requirement is blocked because the internal PDB parser reports
    # an age mismatch, the native probe runs the pinned Volatility
    # engine to test whether the symbol material is actually usable.
    # If Volatility succeeds, normal validated analysis can proceed
    # with readiness reason ``VOLATILITY_NATIVE_SYMBOL_COMPATIBLE``.
    memory_native_probe_enabled: bool = False
    memory_native_probe_timeout_seconds: int = 600
    memory_native_probe_max_output_bytes: int = 10485760
    memory_native_probe_plugin: str = "windows.pslist.PsList"
    memory_native_probe_malformed_row_ratio: float = 0.5
    memory_native_probe_min_process_rows: int = 3
    memory_native_probe_cache_root: str = "/volatility-cache/volatility3"
    memory_native_probe_task_queue: str = "memory-native-probe"
    memory_native_probe_stale_seconds: int = 900
    memory_native_probe_worker_concurrency: int = 1
    # Linux Volatility ISF cache.  This is intentionally separate from the
    # Windows PDB resolver/acquisition settings above; Linux imports are
    # prebuilt ISF tables promoted into the worker's offline symbols cache.
    memory_linux_symbol_cache_root: str = ""
    memory_linux_symbol_manual_import_enabled: bool = False
    memory_linux_symbol_external_download_enabled: bool = False
    memory_linux_symbol_isf_upload_max_bytes: int = 268435456
    # Bounds the DECOMPRESSED size of a .json.xz ISF upload separately from
    # the compressed upload size above -- a small compressed file can still
    # expand to an unbounded size (decompression bomb). Enforced by
    # streaming the decompressor in fixed-size chunks and aborting as soon
    # as the running total exceeds this limit, so memory usage is bounded
    # by the limit itself, not by the (attacker-controlled) claimed size.
    memory_linux_symbol_isf_decompressed_max_bytes: int = 536870912
    # Wall-clock bound on parsing + validating one Linux ISF (read, decompress,
    # JSON-decode, derive identity, shape-check). Enforced by running the
    # validation in its own OS process (see
    # app.services.memory.subprocess_isolation) and SIGKILLing it if this
    # elapses -- a real, enforceable timeout, not a thread-based one that
    # only stops the caller from waiting while the work keeps running.
    memory_linux_symbol_validation_timeout_seconds: int = 30
    # Grace period between SIGTERM and SIGKILL when the isolated validation
    # subprocess is terminated for exceeding the timeout above. Mirrors
    # memory_plugin_termination_grace_seconds' role for Volatility plugins.
    memory_linux_symbol_validation_termination_grace_seconds: int = 5
    # Staging directory for an evidence-scoped Linux ISF upload awaiting
    # validation. Deliberately NOT memory_symbol_import_quarantine_path
    # (the admin importer's quarantine dir): that one only ever needs to
    # be read by the backend process itself (the admin import runs
    # synchronously, in-process). This one must be readable AND writable
    # from the memory-worker container too, since validation and cleanup
    # run there -- backend_temp_dir is process-local tmpfs on the worker
    # (see docker-compose.yml's memory-worker tmpfs mounts) and is never
    # shared, so a dedicated bind-mounted directory is required. See the
    # "linux-symbol-staging" volume mounted into both the backend and
    # memory-worker services.
    memory_linux_symbol_staging_root: str = ""

    @property
    def memory_native_probe_cache_path(self) -> Path:
        value = str(self.memory_native_probe_cache_root or "").strip()
        return Path(value) if value else Path("/volatility-cache/volatility3")

    @property
    def memory_linux_symbol_cache_path(self) -> Path:
        value = str(self.memory_linux_symbol_cache_root or "").strip()
        return Path(value) if value else self.memory_native_probe_cache_path / "symbols" / "linux"

    @property
    def memory_native_probe_queue_name(self) -> str:
        value = str(self.memory_native_probe_task_queue or "memory-native-probe").strip()
        return value if value else "memory-native-probe"
    backend_max_extracted_files: int = 50000
    backend_max_extracted_bytes: int = 10737418240
    max_archive_depth: int = 5
    # Bounds the external `7z` extraction subprocess so a hung or
    # pathologically slow archive produces a classified timeout error
    # instead of blocking the ingest worker indefinitely.
    archive_extraction_timeout_seconds: int = 1800
    backend_data_dir: Path = Path("/app/data")
    backend_temp_dir: Path = Path("/app/data/tmp")
    evidence_upload_session_ttl_seconds: int = 7200
    backend_log_level: str = "INFO"
    auto_create_heuristic_detections: bool = True
    mft_fast_path: bool = True
    ingest_batch_size: int = 1000
    ingest_job_timeout_seconds: int = 10800
    artifact_retry_job_timeout_seconds: int = 10800
    opensearch_bulk_docs: int = 1000
    opensearch_bulk_bytes: int = 10485760
    evtx_artifact_max_seconds: int = 180
    evtx_artifact_stall_seconds: int = 45
    evtx_long_tail_warning_seconds: int = 900
    evtx_no_progress_stall_seconds: int = 600
    evtx_max_active_runtime_seconds: int = 3600
    evtx_defer_after_seconds: int = 3600
    evtx_min_progress_delta_records: int = 100
    evtx_fast_max_records_per_file: int = 5000
    evtx_fast_max_seconds_per_file: int = 120
    evtx_fast_max_total_records: int = 25000
    evtx_fast_max_total_seconds: int = 600
    evtx_parser_backend: str = "auto"
    evtxecmd_executable: str = ""
    evtxecmd_dotnet_dll: str = "/opt/evtxecmd/EvtxECmd.dll"
    evtxecmd_timeout_seconds: int = 0
    mftecmd_dotnet_dll: str = "/opt/eztools/MFTECmd/MFTECmd.dll"
    mftecmd_timeout_seconds: int = 0
    srumecmd_dotnet_dll: str = "/opt/eztools/SrumECmd/SrumECmd.dll"
    srumecmd_timeout_seconds: int = 0
    sbecmd_dotnet_dll: str = "/opt/eztools/SBECmd/SBECmd.dll"
    sbecmd_timeout_seconds: int = 0
    # PyrsistenceSniper runs from its own virtual environment (backend/Dockerfile); 0 = no timeout.
    pyrsistencesniper_python: str = "/opt/pyrsistencesniper/bin/python"
    pyrsistencesniper_timeout_seconds: int = 1800
    mft_summary_max_records: int = 10000
    mft_summary_max_seconds: int = 1800
    opensearch_java_heap: str = "2g"
    backend_uvicorn_workers: int = 1
    max_parallel_artifacts: int = 1
    max_parallel_rule_runs: int = 1
    rule_run_stale_after_minutes: int = 10
    hunting_evaluation_timeout_seconds: int = 7200
    sigma_max_matches_per_rule: int = 5000
    sigma_max_detections_per_rule: int = 1000
    sigma_noisy_rule_threshold: int = 10000
    search_default_page_size: int = 50
    search_max_page_size: int = 200
    dfir_allow_host_path_import: bool = False
    dfir_allowed_evidence_roots: str = "/mnt/evidence,/data/evidence,/cases"
    dfir_enable_demo_cases: bool = False
    dfir_default_case_mode: str = "investigation"
    kairon_public_url: str = os.getenv("KAIRON_PUBLIC_URL", "http://localhost:5173")
    kairon_deployment_mode: str = os.getenv("KAIRON_DEPLOYMENT_MODE", "localhost")

    @property
    def public_url(self) -> str:
        return str(self.kairon_public_url or "http://localhost:5173").strip()

    @property
    def deployment_mode(self) -> str:
        mode = str(self.kairon_deployment_mode or "localhost").strip().lower()
        return mode if mode in {"localhost", "lan", "https"} else "localhost"

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def cors_origins(self) -> list[str]:
        value = self.allowed_origins_env.strip()
        if value == "*":
            return ["*"]
        return [origin.strip() for origin in value.split(",") if origin.strip()]

    @property
    def cors_origin_regex(self) -> str | None:
        value = self.backend_cors_origin_regex.strip()
        if not value:
            return None
        re.compile(value)
        return value

    @property
    def allow_host_path_import(self) -> bool:
        return bool(self.dfir_allow_host_path_import)

    @property
    def demo_cases_enabled(self) -> bool:
        return bool(self.dfir_enable_demo_cases)

    @property
    def default_case_mode(self) -> str:
        mode = str(self.dfir_default_case_mode or "investigation").strip().lower()
        if mode in {"investigation", "demo", "training", "validation"}:
            return mode
        return "investigation"

    @property
    def preferred_memory_backend(self) -> str | None:
        backend = str(self.memory_preferred_backend or "").strip().lower()
        if backend in {"volatility3", "memprocfs"}:
            return backend
        return "volatility3"

    @property
    def allowed_memory_plugins(self) -> list[str]:
        allowed = {
            "windows.info",
            "windows.pslist",
            "windows.pstree",
            "windows.psscan",
            "windows.cmdline",
            "windows.envars",
            "windows.getsids",
            "windows.privileges",
            "windows.netscan",
            "windows.netstat",
            "windows.dlllist",
            "windows.ldrmodules",
            "windows.handles",
            "windows.modules",
            "windows.driverscan",
            "windows.malfind",
            "windows.vadinfo",
            "windows.consoles",
            "windows.cmdscan",
            "windows.filescan",
            "kairon.findevil",
            "memprocfs.findevil",
            "kairon.psreadline",
            "memprocfs.console",
            "linux.pslist",
            "linux.pstree",
            "linux.sockstat",
            "linux.bash",
            "linux.psaux",
            "linux.psscan",
            "linux.lsof",
            "linux.lsmod",
            "linux.malware.malfind",
            "kairon.linux_findevil",
            "linux.pagecache.Files",
        }
        values = self.memory_allowed_plugins
        if isinstance(values, str):
            plugins = [item.strip() for item in values.split(",") if item.strip()]
        else:
            plugins = [str(item).strip() for item in values if str(item).strip()]
        plugins = _with_new_defaults(plugins, _ADDED_MEMORY_PLUGINS)
        plugins = [plugin for plugin in plugins if plugin in allowed] or ["windows.info"]
        # MemProcFS's version of an analysis is allowed with the Volatility plugin it stands in for,
        # so an allowlist written before MemProcFS became the Windows engine keeps working.
        return plugins + [engine for engine, counterpart in _MEMPROCFS_COUNTERPARTS.items() if counterpart in plugins and engine not in plugins]

    @property
    def allowed_memory_profiles(self) -> list[str]:
        allowed = {
            "metadata_only",
            "processes_basic",
            "processes_extended",
            "network_basic",
            "modules_basic",
            "handles_basic",
            "kernel_basic",
            "suspicious_memory",
            "shell_history_basic",
            "files_basic",
            "find_evil",
        }
        profiles = [item.strip() for item in str(self.memory_allowed_profiles or "").split(",") if item.strip()]
        profiles = _with_new_defaults(profiles, _ADDED_MEMORY_PROFILES)
        return [profile for profile in profiles if profile in allowed] or ["metadata_only"]

    @property
    def default_memory_profile(self) -> str:
        profile = str(self.memory_default_profile or "metadata_only").strip()
        return profile if profile in self.allowed_memory_profiles else "metadata_only"

    @property
    def memory_execution_mode(self) -> str:
        mode = str(self.memory_worker_mode or "external_command").strip().lower()
        return mode if mode in {"external_command", "dedicated_worker"} else "external_command"

    @property
    def memory_queue_name(self) -> str:
        value = str(self.memory_task_queue or "memory").strip()
        if not value or any(token in value for token in " ;&|`$<>\n\r/\\"):
            return "memory"
        return value

    @property
    def memory_experimental_queue_name(self) -> str:
        value = str(self.memory_experimental_task_queue or "memory-experimental").strip()
        if not value or any(token in value for token in " ;&|`$<>\n\r/\\"):
            return "memory-experimental"
        return value

    @property
    def opensearch_memory_experimental_index(self) -> str:
        """Default case-shared index for experimental results.

        A per-case index is created on demand by
        ``ensure_memory_experimental_index(case_id)``.  The
        prefix is shared with all per-case indices.
        """
        return str(self.opensearch_memory_experimental_index_prefix or "dfir-memory-experimental")

    @property
    def memory_output_root(self) -> Path | None:
        value = str(self.memory_output_dir or "").strip()
        return Path(value) if value else None

    @property
    def memory_symbol_cache_path(self) -> Path:
        value = str(self.memory_symbol_cache_root or "").strip()
        return Path(value) if value else self.backend_data_dir / "memory-symbol-cache"

    @property
    def memory_symbol_execution_mode(self) -> str:
        mode = str(self.memory_symbol_mode or "offline_only").strip().lower()
        return mode if mode in {"offline_only", "managed_download"} else "offline_only"

    @property
    def memory_symbol_hosts(self) -> list[str]:
        hosts: list[str] = []
        for raw in str(self.memory_symbol_allowed_hosts or "").split(","):
            host = raw.strip().lower().rstrip(".")
            if not host or "*" in host or "://" in host or "/" in host:
                continue
            if re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
                hosts.append(host)
        return sorted(set(hosts))

    @property
    def memory_symbol_queue_name(self) -> str:
        value = str(self.memory_symbol_task_queue or "memory-symbols").strip()
        if not value or any(token in value for token in " ;&|`$<>\n\r/\\"):
            return "memory-symbols"
        return value

    @property
    def memory_symbol_redirect_host_suffixes(self) -> list[str]:
        suffixes: list[str] = []
        for raw in str(self.memory_symbol_redirect_suffixes or "").split(","):
            suffix = raw.strip().lower().rstrip(".")
            if not suffix.startswith(".") or "*" in suffix or "/" in suffix or ":" in suffix:
                continue
            if re.fullmatch(r"\.[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?", suffix):
                suffixes.append(suffix)
        return sorted(set(suffixes))

    @property
    def memory_upload_staging_path(self) -> Path:
        value = str(self.memory_upload_staging_root or "").strip()
        return Path(value) if value else self.backend_temp_dir / "memory-uploads"

    @property
    def memory_upload_extensions(self) -> set[str]:
        values = str(self.memory_upload_allowed_extensions or "").split(",")
        extensions = {item.strip().lower() for item in values if item.strip()}
        return {item if item.startswith(".") else f".{item}" for item in extensions}

    @model_validator(mode="after")
    def validate_memory_upload_settings(self) -> "Settings":
        if self.memory_upload_max_bytes < 10 * 1024 * 1024 * 1024:
            raise ValueError("MEMORY_UPLOAD_MAX_BYTES must be at least 10 GiB")
        if self.memory_upload_chunk_size_bytes < self.memory_upload_chunk_size_min_bytes:
            raise ValueError(
                f"MEMORY_UPLOAD_CHUNK_BYTES must be at least "
                f"{self.memory_upload_chunk_size_min_bytes} bytes "
                f"({self.memory_upload_chunk_size_min_bytes // 1048576} MiB)"
            )
        if self.memory_upload_chunk_size_bytes > self.memory_upload_chunk_size_max_bytes:
            raise ValueError(
                f"MEMORY_UPLOAD_CHUNK_BYTES must not exceed "
                f"{self.memory_upload_chunk_size_max_bytes} bytes "
                f"({self.memory_upload_chunk_size_max_bytes // 1048576} MiB)"
            )
        if self.memory_upload_chunk_size_bytes > self.memory_upload_max_bytes:
            raise ValueError("MEMORY_UPLOAD_CHUNK_BYTES must not exceed MEMORY_UPLOAD_MAX_BYTES")
        if self.memory_upload_session_ttl_seconds <= 0:
            raise ValueError("MEMORY_UPLOAD_SESSION_TTL_SECONDS must be greater than zero")
        if self.memory_upload_session_ttl_hours <= 0:
            raise ValueError("MEMORY_UPLOAD_SESSION_TTL_HOURS must be greater than zero")
        if self.memory_upload_direct_threshold_bytes <= 0:
            raise ValueError("MEMORY_UPLOAD_DIRECT_THRESHOLD_BYTES must be greater than zero")
        if self.memory_upload_request_timeout_seconds <= 0:
            raise ValueError("MEMORY_UPLOAD_REQUEST_TIMEOUT_SECONDS must be greater than zero")
        if self.memory_upload_min_free_space_bytes < 0:
            raise ValueError("MEMORY_UPLOAD_MIN_FREE_SPACE_BYTES must not be negative")
        if self.memory_upload_case_quota_bytes <= 0:
            raise ValueError("MEMORY_UPLOAD_CASE_QUOTA_BYTES must be greater than zero")
        if self.memory_upload_max_parallel_chunks <= 0:
            raise ValueError("MEMORY_UPLOAD_MAX_PARALLEL_CHUNKS must be greater than zero")
        if self.memory_upload_default_concurrency <= 0:
            raise ValueError("MEMORY_UPLOAD_DEFAULT_CONCURRENCY must be greater than zero")
        if self.memory_upload_max_concurrency < self.memory_upload_default_concurrency:
            raise ValueError("MEMORY_UPLOAD_MAX_CONCURRENCY must be greater than or equal to MEMORY_UPLOAD_DEFAULT_CONCURRENCY")
        if self.memory_upload_max_concurrency > 4:
            raise ValueError("MEMORY_UPLOAD_MAX_CONCURRENCY must not exceed 4")
        if self.memory_profile_timeout_overhead_seconds <= 0:
            raise ValueError("MEMORY_PROFILE_TIMEOUT_OVERHEAD_SECONDS must be greater than zero")
        if self.memory_job_timeout_cleanup_margin_seconds <= 0:
            raise ValueError("MEMORY_JOB_TIMEOUT_CLEANUP_MARGIN_SECONDS must be greater than zero")
        if self.memory_plugin_termination_grace_seconds <= 0:
            raise ValueError("MEMORY_PLUGIN_TERMINATION_GRACE_SECONDS must be greater than zero")
        return self

    @property
    def allowed_evidence_roots(self) -> list[Path]:
        roots: list[Path] = []
        for value in self.dfir_allowed_evidence_roots.split(","):
            candidate = value.strip()
            if not candidate:
                continue
            roots.append(Path(candidate))
        return roots

    @property
    def build_notice(self) -> str:
        return "Kairon DFIR public beta. Licensed under AGPL-3.0; see LICENSE for terms."

    @property
    def build_identity(self) -> dict[str, str]:
        return {
            "app_version": self.app_version,
            "vendor_id": self.app_vendor_id,
            "build_channel": self.app_build_channel,
            "build_fingerprint": self.app_build_fingerprint,
            "notice": self.build_notice,
        }

    # --- Exact Symbol Recovery Sources v1: computed properties ---

    @property
    def memory_symbol_package_extensions(self) -> set[str]:
        values = str(self.memory_symbol_package_allowed_extensions or "").split(",")
        extensions = {item.strip().lower() for item in values if item.strip()}
        return {item if item.startswith(".") else f".{item}" for item in extensions}

    @property
    def memory_symbol_import_quarantine_path(self) -> Path:
        value = str(self.memory_symbol_import_quarantine_root or "").strip()
        return Path(value) if value else self.backend_temp_dir / "symbol-import-quarantine"

    @property
    def memory_linux_symbol_staging_path(self) -> Path:
        value = str(self.memory_linux_symbol_staging_root or "").strip()
        return Path(value) if value else Path("/app/data/linux-symbol-staging")


    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if os.getenv("KAIRON_PROFILE") == "release":
            for field_name in ("session_secret_key",):
                value = getattr(self, field_name, "")
                if "CHANGE_ME" in str(value):
                    raise ValueError(
                        f"{field_name} must not be a default CHANGE_ME value in production (profile=release)"
                    )
        return self


# Memory analyses added after a deployment's .env was written. setup.sh wrote the allowlists out in
# full, so a list that is still exactly an earlier default is extended with what came later; a list
# the operator changed is used as it is. (setup.sh --upgrade rewrites such lines too, but only from
# the second upgrade on: the first runs the setup.sh that was there before the pull.)
_ADDED_MEMORY_PROFILES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (
        ("metadata_only", "processes_basic", "processes_extended", "network_basic", "modules_basic", "handles_basic", "kernel_basic", "suspicious_memory", "shell_history_basic", "files_basic"),
        ("find_evil",),
    ),
    (
        ("metadata_only", "processes_basic", "processes_extended", "shell_history_basic", "files_basic"),
        ("find_evil",),
    ),
)
_MEMPROCFS_COUNTERPARTS = {
    "memprocfs.sysinfo": "windows.info",
    "memprocfs.registry": "windows.info",
    "memprocfs.processes": "windows.pslist",
    "memprocfs.network": "windows.netscan",
    "memprocfs.dlllist": "windows.dlllist",
    "memprocfs.handles": "windows.handles",
    "memprocfs.modules": "windows.modules",
    "memprocfs.driverscan": "windows.driverscan",
    "memprocfs.envars": "windows.envars",
    "memprocfs.getsids": "windows.getsids",
    "memprocfs.privileges": "windows.privileges",
}

_ADDED_MEMORY_PLUGINS: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.envars", "windows.getsids", "windows.privileges", "windows.netscan", "windows.netstat", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.modules", "windows.driverscan", "windows.malfind", "windows.vadinfo", "windows.consoles", "windows.filescan", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash"),
        ("memprocfs.findevil",),
    ),
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.consoles", "windows.filescan", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash"),
        ("memprocfs.findevil",),
    ),
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.envars", "windows.getsids", "windows.privileges", "windows.netscan", "windows.netstat", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.modules", "windows.driverscan", "windows.malfind", "windows.vadinfo", "windows.consoles", "windows.filescan", "memprocfs.findevil", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash"),
        ("windows.cmdscan", "kairon.findevil"),
    ),
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.envars", "windows.getsids", "windows.privileges", "windows.netscan", "windows.netstat", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.modules", "windows.driverscan", "windows.malfind", "windows.vadinfo", "windows.consoles", "windows.cmdscan", "windows.filescan", "kairon.findevil", "memprocfs.findevil", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash"),
        ("kairon.psreadline",),
    ),
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.envars", "windows.getsids", "windows.privileges", "windows.netscan", "windows.netstat", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.modules", "windows.driverscan", "windows.malfind", "windows.vadinfo", "windows.consoles", "windows.cmdscan", "windows.filescan", "kairon.findevil", "memprocfs.findevil", "kairon.psreadline", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash"),
        ("linux.psaux", "linux.psscan", "linux.lsof", "linux.lsmod", "linux.malware.malfind", "kairon.linux_findevil"),
    ),
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.envars", "windows.getsids", "windows.privileges", "windows.netscan", "windows.netstat", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.modules", "windows.driverscan", "windows.malfind", "windows.vadinfo", "windows.consoles", "windows.cmdscan", "windows.filescan", "kairon.findevil", "memprocfs.findevil", "kairon.psreadline", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash", "linux.psaux", "linux.psscan", "linux.lsof", "linux.lsmod", "linux.malware.malfind", "kairon.linux_findevil"),
        ("linux.pagecache.Files",),
    ),
    (
        ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.envars", "windows.getsids", "windows.privileges", "windows.netscan", "windows.netstat", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.modules", "windows.driverscan", "windows.malfind", "windows.vadinfo", "windows.consoles", "windows.cmdscan", "windows.filescan", "kairon.findevil", "memprocfs.findevil", "kairon.psreadline", "linux.pslist", "linux.pstree", "linux.sockstat", "linux.bash", "linux.psaux", "linux.psscan", "linux.lsof", "linux.lsmod", "linux.malware.malfind", "kairon.linux_findevil", "linux.pagecache.Files"),
        ("memprocfs.console",),
    ),
)


def _with_new_defaults(values: list[str], upgrades: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...]) -> list[str]:
    # Applied in order, so a list written several releases ago picks up every later addition.
    for previous_default, added in upgrades:
        if set(values) == set(previous_default):
            values = [*values, *(item for item in added if item not in values)]
    return values


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    # Values an administrator saved from the UI (System > Instance settings) over the environment;
    # off in the test suite, which has no database to read them from.
    if os.getenv("KAIRON_INSTANCE_SETTINGS_FROM_DB", "true").strip().lower() not in {"0", "false", "no"}:
        from app.core.instance_settings import apply_overrides

        settings = apply_overrides(settings, Settings)
    settings.backend_data_dir.mkdir(parents=True, exist_ok=True)
    settings.backend_temp_dir.mkdir(parents=True, exist_ok=True)
    (settings.backend_data_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (settings.backend_data_dir / "tmp").mkdir(parents=True, exist_ok=True)
    return settings
