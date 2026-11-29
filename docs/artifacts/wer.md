# Windows Error Reporting (WER)

## What it is

Windows writes a report every time a program crashes, hangs or raises another problem report. Kairon DFIR reads two sources of them:

- **`Report.wer` files**, in `C:\ProgramData\Microsoft\Windows\WER\ReportArchive\<report>\` and `ReportQueue\<report>\`, and in the same folders under each user's `AppData\Local\Microsoft\Windows\WER\`. They arrive with KAPE and Velociraptor collections and disk images. They are parsed natively; no external tool is needed.
- **The Application event log records** for the same events: *Application Error* 1000 (crash), *Application Hang* 1002 and *Windows Error Reporting* 1001 (one per report). These were indexed before; Kairon now reads their values.

## What it provides

- **The program that failed, by its full path** (`process.path`, `process.name`). A crash or hang report shows the program was running at that time, so it counts as execution evidence (`execution.source: wer`, medium confidence). It can be the only trace left of a binary deleted afterwards.
- **When it failed**: the report's `EventTime`.
- For a crash: the **faulting module**, its version, and the **exception code and offset** (`wer.module_name`, `wer.exception_code`, `wer.exception_offset`).
- For a hang: the hang type (`wer.hang_type`).
- **The modules loaded at the time** (`wer.loaded_modules`, from the `Report.wer` file only). Use it to spot DLLs loaded from unusual paths.
- The user, when the report sits in a user's `AppData`.

The search summary reads, for example, *"Application crash: tool.exe (module tool_core.dll, exception c0000005)"*.

## Severity

A crash is routine, so these records are `low` (crash, hang) or `info` (other report types). One exception: a report about **`lsass.exe`** is marked `high`, with risk score 70 and the reason `wer_report_for_lsass`, because dumping LSASS memory through WER (silent process exit, WerFault) is a known way to steal credentials.

## Field mapping notes

- The signature names in a `Report.wer` (`Sig[n].Name`) are written in the system's language ("Fault Module Name", "Nombre del módulo con errores", …). Kairon reads the signatures **by position** for the documented event types: `APPCRASH`/`MoAppCrash` (code at position 7, offset at 8), `BEX`/`BEX64` (offset at 7, code at 8) and the `AppHang*` types. For other event types it falls back to the English names. Every signature is also kept as `name=value` in `wer.signature`.
- In 1001 records, `P1..P10` mean something different for each report type. Only crash and hang reports fill `process.name` from `P1`. Other types (store, update, setup reports) keep their event name and signature and name no program.
- Older 1000/1002 records store their values without names. Kairon reads them by position, both from the native EVTX parser (`Data1..DataN`) and from EvtxECmd (one comma-joined string). A value that itself contains `", "` would shift the positions that follow it.

## Crash dumps

Crash dumps written next to the reports (`*.dmp`, `*.mdmp`, `*.hdmp` under `WER\`, `CrashDumps\`, `Windows\Minidump\` or `LiveKernelReports\`) are listed as `wer_dump` and kept, but not analysed. Before this change, one of them in a Windows collection made Kairon treat the whole collection as a memory image. A full memory image uploaded on its own (`host.dmp`) is still detected as memory.

## Limitations

- Crash dumps are not opened.
- `Report.wer` files from Windows XP (`.hdmp`/`.mdmp` plus `manifest.txt`, no `Report.wer`) are not read.
- Sorting out which crashes are interesting is left to the analyst. The only automatic mark is the LSASS one.
