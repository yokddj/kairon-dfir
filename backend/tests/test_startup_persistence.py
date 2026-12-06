from __future__ import annotations

from app.services import startup_persistence


class _Db:
    pass


def _event(artifact_type: str, **fields):
    return {
        "id": fields.get("id", f"{artifact_type}-1"),
        "@timestamp": fields.get("timestamp", "2024-03-22T11:00:00Z"),
        "evidence_id": "ev-1",
        "host": {"name": fields.get("host", "HOSTA")},
        "artifact": {"type": artifact_type},
        "event": {"message": fields.get("message", "")},
        **{key: value for key, value in fields.items() if key not in {"id", "timestamp", "host", "message"}},
    }


def test_scheduled_task_normalized_and_risk_scored(monkeypatch):
    def fake_search(_case_id, params, **_kwargs):
        if "scheduled_task" in (params.get("artifact_type") or []):
            return 1, [_event("scheduled_task", task={"name": "OneDriveUpdateTask", "command": r"powershell.exe -ep bypass C:\Users\Public\maintenance.ps1", "enabled": True})], [], {}
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"page_size": 50})

    item = result["items"][0]
    assert item["type"] == "scheduled_task"
    assert item["enabled"] is True
    assert item["risk_score"] >= 70
    assert "suspicious_powershell_flags" in item["risk_reasons"]
    assert "script_or_suspicious_extension" in item["risk_reasons"]


def test_service_normalized_and_benign_system_item_low_risk(monkeypatch):
    def fake_search(_case_id, params, **_kwargs):
        if "service" in (params.get("artifact_type") or []):
            return 1, [_event("service", service={"name": "Spooler", "image_path": r"C:\Windows\System32\spoolsv.exe", "start_type": "auto"})], [], {}
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"page_size": 50})

    item = result["items"][0]
    assert item["type"] == "service"
    assert item["name"] == "Spooler"
    assert item["risk_score"] <= 20
    assert "common_system_location" in item["risk_reasons"]


def test_run_key_registry_and_startup_folder_lnk_normalized(monkeypatch):
    def fake_search(_case_id, params, **_kwargs):
        artifact_types = params.get("artifact_type") or []
        q = str(params.get("q") or "")
        if "registry" in artifact_types and "Run" in q:
            return 1, [_event("registry", persistence={"name": "Updater", "command": r"C:\Users\Public\updater.cmd", "path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"})], [], {}
        if "lnk" in artifact_types and q == "Startup":
            return 1, [_event("lnk", file={"name": "Updater.lnk", "path": r"C:\Users\usera\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Updater.lnk"})], [], {}
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"page_size": 50, "source": ["registry_autoruns", "startup_folders"]})
    types = {item["type"] for item in result["items"]}

    assert "run_key" in types
    assert "startup_folder" in types


def test_default_startup_persistence_includes_registry_hive_source(monkeypatch):
    seen_sources = []

    def fake_search(_case_id, params, **_kwargs):
        artifact_types = params.get("artifact_type") or []
        if "registry_persistence" in artifact_types:
            seen_sources.append("registry_autoruns")
            return 1, [
                _event(
                    "registry_persistence",
                    registry={
                        "category": "autorun",
                        "value_name": "KaironLab01Run",
                        "value_data": r"powershell.exe -File C:\Users\analyst\Documents\KaironLab01\run_key_payload.ps1",
                        "key_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        "last_write": "2024-03-22T11:00:00Z",
                    },
                )
            ], [], {}
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"page_size": 50})

    assert "registry_autoruns" in seen_sources
    assert result["items"][0]["type"] == "run_key"
    assert result["items"][0]["source_artifact"] == "registry_hive"
    assert result["items"][0]["name"] == "KaironLab01Run"


def test_filters_by_host_type_and_risk(monkeypatch):
    def fake_search(_case_id, params, **_kwargs):
        return 2, [
            _event("service", id="svc-1", host="HOSTA", service={"name": "PSEXESVC", "image_path": r"C:\Users\Public\PSEXESVC.exe"}),
            _event("scheduled_task", id="task-1", host="HOSTB", task={"name": "MicrosoftTask", "command": r"C:\Windows\System32\cmd.exe"}),
        ], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"type": ["service"], "risk_min": 40})

    assert len(result["items"]) == 1
    assert result["items"][0]["type"] == "service"
    assert result["summary"]["suspicious"] == 1


def _realistic_row(artifact_type: str, *, host: str = "HOSTA", evidence_id: str = "ev-1", **doc_fields) -> dict:
    """search_events_v2's actual row shape: a display-summary envelope
    (id/host/timestamp/artifact_type/...) with the real normalized document
    -- task/service/registry/persistence/event/evidence_id/... -- nested one
    level down under "raw". Mirrors real production data, unlike _event()
    above which puts fields at the top level (the shape _normalize_event_row
    used to -- incorrectly -- assume).
    """
    return {
        "id": doc_fields.pop("id", f"{artifact_type}-1"),
        "host": host,
        "artifact_type": artifact_type,
        "timestamp": doc_fields.pop("timestamp", "2024-03-22T11:00:00Z"),
        "raw": {
            "evidence_id": evidence_id,
            "artifact": {"type": artifact_type},
            "event": {"message": doc_fields.pop("message", "")},
            **doc_fields,
        },
    }


def test_field_extraction_reads_the_real_search_events_v2_row_shape(monkeypatch):
    # Regression test: _normalize_event_row used to read task/service/
    # persistence/registry/etc. from the row's top level, but
    # search_events_v2 actually nests the real document one level down
    # under row["raw"] -- so every field but artifact_type/host/timestamp
    # (which happen to also exist at the top level) came back "-" against
    # real data, no matter which source produced the item.
    def fake_search(_case_id, params, **_kwargs):
        if "service" in (params.get("artifact_type") or []):
            return 1, [_realistic_row("service", service={"name": "PSEXESVC", "image_path": r"C:\Windows\PSEXESVC.exe", "start_type": "auto"}, user={"name": "SYSTEM"})], [], {}
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"source": ["services"], "page_size": 50})

    item = result["items"][0]
    assert item["name"] == "PSEXESVC"
    assert item["command_or_target"] == r"C:\Windows\PSEXESVC.exe"
    assert item["user"] == "SYSTEM"
    assert item["evidence_id"] == "ev-1"


def test_windows_event_with_no_structured_service_object_falls_back_to_event_data_summary(monkeypatch):
    # Service Control Manager 7040 ("start type changed") and similar EVTX
    # entries matched only by free text have no structured service/task/
    # persistence object at all -- their only real content is provider-
    # specific windows.event_data. The parser already normalizes one
    # human-readable sentence into event_data.payload_columns.PayloadData1
    # regardless of provider; command_or_target must fall back to it instead
    # of staying "-".
    def fake_search(_case_id, params, **_kwargs):
        if "service" in (params.get("artifact_type") or []):
            return 1, [_realistic_row(
                "windows_event",
                service={"service_type": None, "image_path": None, "name": None, "display_name": None, "start_type": None, "account": None},
                event={"type": "service_start_type_changed", "action": "service_start_type_changed", "message": "Start type of a service has changed"},
                windows={"event_data": {"payload_columns": {"PayloadData1": "The start type of the Background Intelligent Transfer Service was changed from demand start to auto start"}}},
            )], [], {}
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"source": ["services"], "page_size": 50})

    item = result["items"][0]
    assert item["command_or_target"] == "The start type of the Background Intelligent Transfer Service was changed from demand start to auto start"


def test_host_filter_is_passed_as_a_single_string_not_a_list(monkeypatch):
    # search_events_v2's "host" param (EVENT_EXACT_FILTERS) is str(value).strip()
    # against a single value -- passing the whole list made str(['ws01']) become
    # the literal text "['ws01']", which matched nothing, so any host-scoped
    # Persistence view call silently returned zero results regardless of host
    # or which source actually had data for that host.
    seen_host_params = []

    def fake_search(_case_id, params, **_kwargs):
        seen_host_params.append(params.get("host"))
        return 0, [], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"host": ["ws01"], "page_size": 50})

    assert seen_host_params
    for value in seen_host_params:
        assert value == "ws01"
        assert not isinstance(value, list)


def test_report_markdown_includes_suspicious_items():
    markdown = startup_persistence.render_startup_persistence_markdown(
        [
            {
                "host": "HOSTA",
                "type": "scheduled_task",
                "name": "OneDriveUpdateTask",
                "risk_score": 85,
                "command_or_target": "powershell.exe -ep bypass maintenance.ps1",
                "source_artifact": "scheduled_tasks",
            }
        ]
    )

    assert "OneDriveUpdateTask" in markdown
    assert "scheduled_task" in markdown


def test_defender_platform_binaries_are_a_system_location_not_a_settings_change() -> None:
    from app.services.startup_persistence import _classify_type, _score_item

    platform = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24020.7-0"
    task_text = rf'"{platform}\MpCmdRun.exe" -IdleTask -TaskName WdVerification'
    assert _classify_type("scheduled_tasks", "scheduled_task", {}, f"Windows Defender Verification {task_text}") == "scheduled_task"
    task_score, task_reasons = _score_item("scheduled_task", task_text, "", "Windows Defender Verification", "scheduled_tasks")
    service_score, _ = _score_item("service", rf'"{platform}\MsMpEng.exe"', "", "WinDefend", "memory")
    assert task_score <= 20 and "user_writable_path" not in task_reasons
    assert service_score <= 20
    # Elsewhere under ProgramData is still user-writable.
    lookalike, lookalike_reasons = _score_item("scheduled_task", r"C:\ProgramData\Updates\MpCmdRun.exe", "", "Windows Defender Verification", "memory")
    assert lookalike >= 40 and "user_writable_path" in lookalike_reasons
    # A real Defender settings change still scores high.
    exclusion, exclusion_reasons = _score_item("defender_config", r"Set-MpPreference -ExclusionPath C:\Users\Public", "", "Windows Defender", "defender_config")
    assert exclusion >= 40 and "defender_configuration_change" in exclusion_reasons


def test_schtasks_command_names_the_task() -> None:
    from app.services.startup_persistence import _SCHTASKS_TASK_NAME_RE

    quoted = _SCHTASKS_TASK_NAME_RE.search(r'schtasks.exe /Create /tn "Microsoft\Office\Office Feature Updates" /XML "C:\x.xml"')
    bare = _SCHTASKS_TASK_NAME_RE.search(r"schtasks /delete /F /TN Updater")
    assert quoted and quoted.group(1) == r"Microsoft\Office\Office Feature Updates"
    assert bare and bare.group(2) == "Updater"


def test_macos_and_linux_persistence_entries_are_listed_with_their_own_flags(monkeypatch):
    def fake_search(_case_id, params, **_kwargs):
        if "macos_launchd" not in (params.get("artifact_type") or []):
            return 0, [], [], {}
        return 4, [
            _event(
                "macos_launchd", id="ld-1", host="MAC01", risk_score=85,
                persistence={"mechanism": "launch_daemon", "name": "com.apple.fake.helper", "command": "/bin/bash /Users/u/Library/Application Support/.x/.svc", "location": "/Library/LaunchDaemons/com.apple.fake.helper.plist", "enabled": True, "scope": "system"},
                suspicious_reasons=["launchd: apple label impersonation"],
            ),
            _event(
                "macos_launchd", id="ld-2", host="MAC01", risk_score=10,
                persistence={"mechanism": "launch_agent", "name": "com.vendor.updater", "command": "/Applications/Vendor.app/Contents/MacOS/updater", "location": "/Library/LaunchAgents/com.vendor.updater.plist", "enabled": True},
            ),
            _event("linux_cron", id="cr-1", host="LNX01", risk_score=0, linux={"artifact_type": "crontab", "command": "/usr/bin/backup.sh", "source_file": "etc/crontab"}),
            # An ordinary line of a shell init file is not a persistence lead; only flagged ones are listed.
            _event("linux_persistence", id="sh-1", host="LNX01", linux={"artifact_type": "shell_init", "message": "alias ll='ls -l'", "source_file": "home/u/.bashrc"}),
        ], [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(startup_persistence, "get_command_history", lambda *_args, **_kwargs: {"items": []})

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"page_size": 50})

    by_name = {item["name"]: item for item in result["items"]}
    assert set(by_name) == {"com.apple.fake.helper", "com.vendor.updater", "crontab"}
    assert by_name["com.apple.fake.helper"]["type"] == "launch_daemon"
    assert by_name["com.apple.fake.helper"]["risk_score"] >= 70
    assert by_name["com.apple.fake.helper"]["risk_reasons"] == ["launchd: apple label impersonation"]
    assert by_name["com.vendor.updater"]["type"] == "launch_agent" and by_name["com.vendor.updater"]["risk_score"] < 40
    assert by_name["crontab"]["type"] == "cron" and by_name["crontab"]["command_or_target"] == "/usr/bin/backup.sh"
