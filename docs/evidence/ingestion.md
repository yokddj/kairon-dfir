# Evidence Ingestion

## What Happens When You Upload a File or Folder

1. The evidence is saved to disk.
2. If it's an archive (ZIP, 7z, tar...), it's extracted. An AD1 logical image is repacked into a ZIP first
   (see [AD1 logical images](#ad1-logical-images)).
3. The structure is walked and artifacts are detected.
4. Each artifact is classified by type and parser.
5. The normalizer generates common events.
6. The events are indexed in OpenSearch.
7. The evidence manifest and platform activity are updated.

## Tar Archives

`.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2` and `.tar.xz`/`.txz` (UAC collections, Linux and
macOS triage) are read once, as a stream, with Python's `tarfile`; every other archive format goes
through 7-Zip. Each member is decided on its own:

- Regular files are written with the time the archive recorded. Empty files and macOS metadata
  (`._*` AppleDouble entries, `.DS_Store`) are listed as ignored, as for ZIPs.
- A symbolic or hard link whose target is a file of the archive gets a copy of that file, since the
  parsers read the link's path (a LaunchAgent can be a link into a framework). A link to an
  absolute path, outside the archive, to a directory or to a file the archive does not hold is
  listed as ignored. No link is created on disk.
- Absolute or `..` paths, devices and FIFOs are listed as ignored; a file that cannot be written is
  listed as ignored and the rest goes on (a full disk stops the extraction).
- An archive cut short, or one that ends without tar's end-of-archive block, keeps every file before
  the cut, and the evidence warns that the archive is incomplete, as for a truncated ZIP. One that
  cannot be read at all fails with that reason.
- A `.tar.gz` that is gzip but not tar is left to 7-Zip.

7-Zip used to extract tars too: it refused every link with `..` in its target, dropped files of
macOS's tar while reporting a "Headers Error", and the two together read as a corrupt archive, so
the whole UAC collection of a Mac run by Velociraptor was skipped.

## AD1 Logical Images

An `.ad1` from FTK Imager (a folder or custom-content image) holds files, not a
filesystem, so it is handled as a collection, not as a disk image:

- Preflight lists its files in place with `dissect.evidence`.
- At registration the live files are repacked into a ZIP in `original/`;
  discovery, selected extraction and the raw hive, SRUM and `$MFT` steps read that
  ZIP like any uploaded collection. The `.ad1` is moved to `source/`: it keeps the
  evidence hash and is what the integrity check verifies.
- A ZIP whose only file is an `.ad1` (how training and CTF images are usually
  shipped) is unwrapped and handled the same way.
- Paths are rebased on the source volume: FTK names the image after where it was
  taken (`C:\NONAME [NTFS]\[root]\Users\alice`); the partition label and `[root]`
  are dropped, so files read `C/Users/alice/NTUSER.DAT`.
- Deleted entries (no reliable content) and reparse points are skipped. FTK stores
  an empty `$I30` index twin next to some files; the copy with content is kept.
  Files whose content cannot be decompressed are listed in
  `metadata_json.ad1_image.failed`.
- **Browse files** on the evidence shows the image's tree with the times, hashes,
  owner and attributes FTK recorded (see
  [disk-image-ingestion.md](disk-image-ingestion.md#collections)).
- **Multi-segment images** (`.ad1` + `.ad2` + `.ad3`...) are supported: selecting
  every segment stages them together (the same mechanism multi-segment EWF/RAW
  disk images use), and all of them are passed to the AD1 reader in order. An
  incomplete segment set is rejected with how many segments the image actually
  has and how many were uploaded.
- **ADCRYPT-encrypted images** (the password FTK Imager asks for when creating an
  encrypted custom-content image) are supported with a passphrase; a private
  key/certificate is not. Preflight detects an encrypted image from its header
  (no password needed) and the wizard asks for the password before processing
  starts, the same way it does for a password-protected archive.

## Password-Protected Archives and AD1 Images

Preflight detects a password-protected ZIP, 7z or RAR (reading the central
directory/listing, no password needed) or an ADCRYPT-encrypted AD1 (from its
header), and the wizard asks for the password before processing starts. With it:

- ZIP and 7z are decrypted with 7-Zip (ZipCrypto and AES for ZIP); RAR is
  decrypted with `unar` instead (7-Zip's own RAR reader cannot decompress RAR's
  encrypted data streams). Decrypted once into a plain ZIP in `original/`.
- An ADCRYPT AD1 is unlocked with the password, then repacked into a ZIP the
  same way any AD1 is (see above).

Either way, the encrypted original is moved to `source/` and keeps the evidence
hash. The password is checked before the upload is registered, so a wrong one can
be corrected without uploading again. It is used for that one decryption and is
not stored. An encrypted upload without its password through the API is rejected
(`archive_password_required` / `ad1_password_required`).

`metadata_json.repacked_from` records the uploaded file(s) and each step taken
(`encrypted_zip`, `encrypted_7z`, `encrypted_rar`, `zip_member`, `ad1`).

## How the Evidence Type Is Detected

Detection combines:

- file name
- path
- CSV/JSON headers
- known Velociraptor and KAPE/EZ Tools conventions

### Loose Windows artifacts in a ZIP

A ZIP that is not a collection (no `Windows\`, `Users\` or Velociraptor tree) is read file by file.
Besides CSV, JSON, EVTX and the other text exports, these binary artifacts are read wherever they
sit in it, recognised by extension or by name and signature:

- `.pf` Prefetch, `.lnk` shortcuts, `.automaticDestinations-ms` and `.customDestinations-ms` Jump
  Lists, by extension. They are checked before the name hints, so `POWERSHELL.EXE-CA1AE517.pf` or
  `Windows PowerShell.lnk` are not taken for PowerShell logs.
- `Amcache.hve`, and `SYSTEM`, `SAM` and `SOFTWARE` exported on their own, by exact name and the
  registry signature (`regf`). A `SYSTEM` hive gives the host facts, ShimCache and services, as in a
  collection; `SAM` gives the local accounts; `SOFTWARE` the user profiles.
- `NTUSER.DAT` and `UsrClass.dat`, also under a prefixed name such as `Administrator_NTUSER.DAT`
  when the file has the registry signature. The ingest lists each as one inventory record; after
  it, the **User activity** (RECmd: UserAssist, RecentDocs, RunMRU, OpenSaveMRU) and **Shellbags**
  (SBECmd) steps read them as they read a profile's hives in a collection. The user is the
  name's prefix (`Administrator`); for a bare `NTUSER.DAT`, the profile folder the hive itself
  records (`Shell Folders`, `C:\Users\<name>\Desktop`). A bare `UsrClass.dat` names no user, so
  its Shellbags have none.

A hive's transaction logs (`.LOG1`, `.LOG2`) are applied when they sit beside it; see
[Transaction logs](../artifacts/registry.md#transaction-logs). On the dfir-lab training samples, a ZIP with `Administrator_NTUSER.DAT`, `NTUSER.DAT` and `UsrClass.dat` gives
101 user activity records (UserAssist, RecentDocs, OpenSaveMRU) of `Administrator` and
`mortysmith`, and 5 Shellbags. Also on those samples, a ZIP of 197 Prefetch files and their PECmd CSV used to
index the CSV only; the `.pf` files are now read too (196; the other one is all zeros). A `SYSTEM`
hive gives 183 ShimCache entries where AppCompatCacheParser lists 266: 83 of the extra rows are
packaged (UWP) apps, which the native parser leaves out, and one comes from the transaction log
(applied, it changes an entry the native parser already lists, so the count stays 183).

A raw `$J` USN journal (`UsnJrnl_J`, `$J`) is read after the ingest by the **USN Journal** step,
with the `MFT` beside it for full paths; see
[USN journal](../artifacts/filesystem_mft_usn.md#usn-journal).

Not read in such a ZIP: packet captures and compressed single files (`SRUDB.dat.gz`).

## Parsers That Exist Today

### Specific Parsers

- `eztools/evtxecmd.py` -> `EvtxECmd_Output.csv`
- `eztools/pecmd.py` -> `PECmd_Output.csv`
- `eztools/lecmd.py` -> `LECmd_Output.csv`
- `eztools/jlecmd.py` -> `JLECmd_Output.csv`
- `eztools/recmd.py` -> `RECmd_Output.csv` and compatible RECmd Batch CSVs

### Generic or Partial Normalizers

Partial routes currently exist for parsed artifacts such as:

- mft
- srum
- recycle bin
- browser
- generic network/process

### Parsers Prepared for the Future

- `raw/evtx.py`
- EZ Tools skeletons:
  - `mftecmd.py`

## What Gets Indexed and What Gets Preserved

### Indexed

- normalized fields
- `event.category`
- `event.type`
- `event.message`
- `windows.event_id`
- `process.*`
- `file.*`
- `network.*`
- `service.*`
- `task.*`
- `tags`
- `suspicious_reasons`
- `search_text`

### Preserved Without Dynamic Indexing

- `raw`
- `windows.event_data`
- `windows.payload`
- raw XML if available

## Current Primary Source: EvtxECmd_Output.csv

`EvtxECmd_Output.csv` is today the primary source of Windows events.

### What the Parser Does

- detects the CSV by name and headers
- parses rows robustly
- extracts the `Payload` JSON
- preserves `PayloadData*`
- validates `Provider/Channel`
- normalizes relevant fields
- generates useful messages and tags

### Important Rules

- `4625` is **only** `logon_failed` if it comes from:
  - `Channel = Security`
  - `Provider = Microsoft-Windows-Security-Auditing`
- `1102` is interpreted as `audit_log_cleared` if it comes from:
  - `Channel = Security`
  - `Provider = Microsoft-Windows-Eventlog` or `Eventlog`

## Current Execution Source: PECmd_Output.csv

`PECmd_Output.csv` already has a specific parser for Prefetch.

### What the Parser Does

- detects the CSV by name and headers
- extracts `ExecutableName`, `RunCount`, `LastRun`, and `PreviousRun*`
- preserves the full row in `raw`
- normalizes `prefetch.*` and `execution.*`
- attempts to infer the referenced binary and paths
- flags LOLBins and suspicious paths
- leaves a post-ingest audit trail per artifact

### What It Feeds

- `Search`
- `Search` (with the artifact type chosen)
- `Timeline`
- `Semi-automatic Analysis > Executed Programs`
- `Semi-automatic Analysis > PowerShell` when the executable is `powershell.exe` or `pwsh.exe`

## Current Registry Source: RECmd_Output.csv

`RECmd_Output.csv` and compatible RECmd Batch CSVs already have a specific parser.

### What the Parser Does

- detects the CSV by name and headers
- classifies priority subtypes
- preserves `raw`
- normalizes `registry.*`, `process.*`, `service.*`, `usb.*`, `volume.*`, and `shellbag.*`
- flags persistence, LOLBins, suspicious paths, and user activity
- leaves a post-ingest audit trail per artifact

### Supported Subtypes

- Run Keys / RunOnce
- Services
- UserAssist
- BAM / DAM
- MUICache
- USBSTOR / USB devices
- MountedDevices
- TypedPaths
- RunMRU
- RecentDocs
- RDP MRU
- Shellbags
- Registry generic

## Typical Ingestion Errors

### 1. OpenSearch Total Fields Limit

Usually indicates an old index or an incorrect mapping.

What to check:

- `dynamic` must be `false`
- `raw`, `windows.event_data`, `windows.payload` must have `enabled: false`

### 2. Old Index with Stale Mapping

If you changed normalized fields and the case still uses an old index, inconsistencies can occur.

What to do:

- recreate the case
- reimport the evidence

### 3. CSV Not Detected as EvtxECmd

What to check:

- the file name
- typical headers
- the evidence's activity and manifest

### 4. Events Don't Appear Due to a Bulk Indexing Failure

What to check:

- `Activity`
- worker/backend errors
- the artifact's post-ingest audit trail
