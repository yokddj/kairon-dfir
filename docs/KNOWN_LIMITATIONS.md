# Known Limitations

This document describes current known limitations. It is intentionally explicit so users do not mistake missing tooling for failed evidence.

## Parser / Artifact Coverage

- AD1 logical images: multi-segment (`.ad1` + `.ad2`...) and ADCRYPT-encrypted (password only, not a private key/certificate) images are supported; deleted entries inside the image are not recovered. See [evidence/ingestion.md](evidence/ingestion.md#ad1-logical-images).
- Password-protected archives: ZIP, 7z and RAR are detected and decrypted. Decrypting needs free space for the extracted files twice over, briefly.
- SRUM: raw `SRUDB.dat` is read natively (SrumECmd cannot run on Linux). Wi-Fi profile names (SSID) are not resolved and pending ESE log records are not replayed. See [artifacts/srum.md](artifacts/srum.md).
- Shellbags: raw `NTUSER.DAT`/`UsrClass.dat` are parsed with SBECmd. Namespace-only items (known folders such as Downloads, GUID folders) keep their shell path instead of a drive path. See [artifacts/shellbags.md](artifacts/shellbags.md).
- Outlook/OST/PST parsing is pending, and so is the Windows Mail Hx store (`HxStore.hxd`, the Mail app's format from about 2019): both are listed, not read. Windows Mail's older Unistore `store.vol` is read (messages, recipients, attachments, folders), but has only been checked on a real store without mail and on synthetic records. EML and MBOX files are parsed; for other mail clients, email-related analysis relies on filesystem, browser, MFT, MOTW and user-activity evidence. See [Email artifacts](artifacts/email.md).
- Windows Error Reporting: crash dumps next to the reports (`.dmp`, `.mdmp`, `.hdmp`) are kept, not analysed, and Windows XP-era reports (no `Report.wer`) are not read. Signature names are localized, so they are read by position only for the documented report types (APPCRASH, MoAppCrash, BEX, BEX64, AppHang*). Application log records 1000/1001 indexed before 2026-11 only show the program after reprocessing. See [WER](artifacts/wer.md).
- Loose artifacts in a plain ZIP (no Windows or collection tree): Prefetch, LNK, Jump Lists, Amcache, the SYSTEM/SAM/SOFTWARE hives and users' `NTUSER.DAT`/`UsrClass.dat` are read; a bare `UsrClass.dat` names no user. A hive's transaction logs are applied only when they were collected beside it. See [evidence/ingestion.md](evidence/ingestion.md#loose-windows-artifacts-in-a-zip).
- PECmd is available, but raw Prefetch parsing with PECmd is disabled on Linux when Windows decompression support is required. The internal Prefetch backend remains active.
- EZ Tools for LNK, Jumplist, Amcache and Shimcache are advanced rebuild backends, not default activation for every case.

## Linux

- Coverage is partial: not every log format is parsed, ext4 is not parsed natively, binary journals are read without checking their checksums or sealing. The full list is in [linux/linux-support.md](linux/linux-support.md#limitations).
- Cases ingested before a parser existed need their Linux evidence reprocessed to benefit from it.

## macOS

- Experimental, and only UAC collections, read from a closed list of artifacts (launchd jobs, quarantine events, KnowledgeC, TCC, dslocal accounts, recent items, install.log, wifi.log and launchd.log, Unified Logs, shell histories, browsers, UAC live response). FSEvents and the UAC bodyfile are searched on demand, not indexed; Unified Logs are indexed for a set of forensic subsystems only by default; ASL, Biome, Spotlight, Keychains and APFS disk images are not parsed. See [macos/macos-support.md](macos/macos-support.md).
- There are no process-creation events on macOS (UAC does not collect Endpoint Security events), so macOS `process_creation` Sigma rules have nothing to match.
- Validated on one real collection only (recent macOS on Apple silicon, UAC 3.4.0).

## Memory Analysis

- Volatility and MemProcFS execution is off until enabled per deployment ([memory/memory_operations.md](memory/memory_operations.md)).
- Linux images need a symbol file for the exact kernel (Volatility 3 ISF or Volatility 2 profile); Windows symbols come from a local cache or an operator-approved download.
- Windows-only views (DLLs, drivers, VADs, MemProcFS) have no Linux equivalent.
- Detections and SIEM export do not read the memory index (processes, Find Evil, network); the event log records and Amcache entries MemProcFS recovers are normalized like their disk copies and get Sigma and built-in detections.
- PSReadLine history and PowerShell 4104/4103 records recovered from memory have not been validated on an image that contains them.
- Running Kairon with Memory disabled (`memory_enabled=false`) is possible but not a tested configuration.

## AI assistant

- Off until an administrator configures a model provider. With a hosted provider, the question, the case briefing and every tool result leave the deployment; a local provider keeps them in the lab. See [operations/ai-assistant.md](operations/ai-assistant.md).
- Its answers are not evidence: lookups are capped (rows, characters, rounds), so it works from samples.

## Users and access

- Two roles (Administrator, Standard user). Every user with platform access sees every case: per-case access control is not enabled and multi-tenant isolation is not designed.

## Search / Timeline

- Search is the primary exploration workspace. Search Timeline is a filtered view of matching events over time.
- Incident Timeline is curated/reportable. Suggested candidates are not included in reports unless accepted or explicitly selected.
- MFT full indexing can add hundreds of thousands of documents. MFT is not included in broad timeline views by default to avoid flooding.

## Detections

- Detections are analyst-triggered, not a background scan. Sigma smoke tests are intentionally scoped; full rule-pack execution is manual.
- Sigma: a Windows rule field Kairon has no field of its own for is read from the event's EventData, by name. A few names are not EventData values in Kairon's records (`Data`, the unnamed values of classic PowerShell events, plus `Message`, `Level`, `Keywords`, `GrandParentImage`), and a rule using them is marked unsupported and does not run: 36 Windows rules of the SigmaHQ release r2026-07-01. A rule for another product that uses a field Kairon does not map does not run either. Correlation rules are not supported. A rule on script blocks, registry values or other free text reads every record of its log source; when there are more than 10,000 of them it tests the first 10,000 and the run's warnings say so.
- Detections and risk scores assist triage; they do not replace analyst validation.

## Deployment

- Kairon DFIR should run behind VPN, private network or authenticated reverse proxy.
- The app does not provide a complete public-facing security boundary by itself.
- Backups cover the database, configuration and (full backups) the application data; the search indexes are not backed up and are rebuilt by reprocessing evidence. OpenSearch snapshots are recommended for larger deployments. See [Backup and Restore](deployment/backup-restore.md).

