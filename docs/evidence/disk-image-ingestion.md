# Disk Image Ingestion

## Scope

Implemented now:

- RAW disk images: `.dd`, `.img`, `.raw`
- RAW detection by content where possible
- EWF uploads: `.E01`, `.Ex01`, segmented `E01/E02/E03/...`
- VMware VMDK: monolithic flat/sparse, descriptor+extents
- Hyper-V VHD/VHDX: fixed, dynamic
- QEMU/KVM QCOW/QCOW2: with backing file validation
- VirtualBox VDI: fixed, dynamic
- MBR partition discovery
- GPT partition discovery
- Filesystem-image without partition table
- Multiple volume discovery
- Windows and Linux installation detection
- NTFS data volumes (no operating system on them): their NTFS metadata is read, see [Images with no operating system](#images-with-no-operating-system)
- Reuse of existing Windows/Linux artifact discovery, parsers, normalizers, indexing, search and timeline

Prepared but not supported yet (AD1 logical images are supported as collections, see
[ingestion](ingestion.md#ad1-logical-images)):

- AFF/AFF4
- L01
- RAID
- APFS/HFS+
- BitLocker unlock
- LUKS unlock

## Architecture

High-level flow:

Upload
-> Image format detection
-> Hash original evidence
-> Read-only image inspection
-> Partition and volume discovery
-> Filesystem exposure
-> Operating system detection
-> Existing Windows/Linux discovery
-> Existing parsers
-> Existing normalization
-> Existing indexing

The new layer does not add alternate artifact parsers. It converts disk images into traceable filesystem sources.

## Core Components

### Domain models

- `DiskImage`
- `DiskVolume`
- `OSInstallation`

Artifacts now carry provenance fields linking back to:

- disk image
- disk volume
- OS installation
- original path inside the filesystem
- logical materialized path
- acquisition method

### Format registry

`backend/app/disk_images/registry.py`

Defines a central `ImageFormatRegistry` and adapters:

- `RawImageAdapter`
- `EwfImageAdapter`

Unsupported future formats are registered explicitly as unsupported, not silently ignored.

### Read-only access

Current implementation:

- RAW: direct read-only access through `pytsk3`
- EWF: validated segment set, then direct random-access reads through `pyewf` (see `EwfImgInfo`) -- no temporary RAW file is created
- VMDK/VHD/VHDX/QCOW/QCOW2/VDI: validated, then `qemu-img convert` to a temporary RAW file, then read-only access through `pytsk3`

EWF previously used a controlled `ewfexport` conversion to a temporary RAW file, sized to the disk's logical size, before any byte was read. It now reads directly through `pyewf`'s own random-access `seek()`/`read()`, via a dedicated `EwfImgInfo` (`backend/app/disk_images/ewf_img_info.py`) that satisfies `pytsk3.Img_Info` the same way `_PytskFileReader` and the LVM logical-volume reader already do. No downstream component (volume discovery, installation detection, materialization) needed to change to support this -- they already only require `read(offset, size)`.

The `qemu-img`-backed formats (VMDK/VHD/VHDX/QCOW2/VDI) still materialize a temporary RAW file; no comparable pure-Python binding exists for them today, and reaching streaming for those would need either `qemu-nbd` (a network block device) or dedicated format parsers -- a materially larger undertaking than EWF's.

## Security Model

- original evidence is treated as immutable
- no write mount
- no automount
- no content execution
- no `shell=True`
- subprocess arguments are passed as lists
- temporary workspaces are unique per evidence
- cleanup runs in `finally`
- nested/temporary export files are removed after use
- path materialization uses sanitization and destination-root checks
- segment grouping rejects inconsistent or incomplete sets

### Authorized File Set

Backing files, parent images, and VMDK extents are validated against an explicit authorized set derived from the upload contents.

- VMDK extents: descriptor-parsed paths are checked against the upload directory and explicit companion list
- VHD/VHDX parents: backing file references are resolved and verified against authorized paths
- QCOW/QCOW2 backing files: same authorization check
- absolute paths, `../` traversal, and files outside the upload are explicitly rejected
- symlink escape is prevented via `resolve() == absolute()` check

### Resource Limits

Before `qemu-img convert`:

- virtual size is checked against `disk_image_virtual_size_max_bytes` (default 1 TiB)
- sparse ratio (virtual/physical) is checked against `disk_image_virtual_physical_ratio_max` (default 100x, for images > 10 MB physical)
- free disk space is verified against estimated conversion needs plus `disk_image_min_free_space_reserve`

### Chain Depth and Loop Detection

- VHD/VHDX parent chains are traversed up to `disk_image_max_chain_depth` (default 3)
- QCOW/QCOW2 backing chains are traversed similarly
- Chain loops (a parent pointing back to current) are detected and rejected
- Depth exceeded returns an explicit `chain_depth_exceeded` error

### Integrity

- `qemu-img check` runs before conversion, reporting errors and warnings
- Failed checks with errors block conversion (not silent continuation)
- Check with warnings only proceeds but logs the warnings

### Read-only Verification

- The original evidence file hash is verified unchanged after adapter operations
- `qemu-img convert` treats the source as read-only input
- No write flags are used on the original
- No `shell=True` in any subprocess calls

## States

The ingest flow reports detailed disk-image actions through progress metadata, including:

- `hashing`
- `detecting_format`
- `validating_segments`
- `inspecting_image`
- `discovering_volumes`
- `detecting_operating_systems`
- `discovering_artifacts`

The persisted disk image row also records its own status.

## Errors

The first phase distinguishes at least:

- `unknown_format`
- `unsupported_format`
- `missing_dependency`
- `missing_segment`
- `duplicate_segment`
- `invalid_segment_set`
- `unsupported_filesystem`
- `encrypted_volume`
- `unreadable_volume`
- `corrupt_image`

## RAW

RAW detection combines:

- MBR signature
- GPT signature
- filesystem signatures such as FAT/NTFS/ext
- extension fallback

RAW can be either:

- full disk image with partition table
- filesystem image without partition table

## EWF

Current EWF behavior:

- detect EWF by signature and extension
- group sibling segments in the same directory
- validate contiguous numbering
- reject duplicates and missing segments
- open the segment set directly through `pyewf` (`EwfImgInfo`) -- no temporary RAW file
- pytsk3 reads volumes/filesystems through `EwfImgInfo` exactly as it would through any other `Img_Info`

## VMDK

Current VMDK behavior:

- detect by signature (`KDMV`, `VMDK`) or `qemu-img info` format field
- parse descriptor text for extent references
- reject absolute extent paths
- reject path traversal (`../`)
- reject extents outside the upload directory
- use `qemu-img convert` to a temporary RAW
- process the exported RAW through the common RAW pipeline

Variants supported:

- monolithicFlat
- monolithicSparse
- twoGbMaxExtentFlat (when all extents are within upload directory)
- streamingOptimized

VMDK delta/snapshot chains are detected and reported as diagnostics, but the pipeline follows only the primary image through qemu-img conversion.

## VHD/VHDX

Current VHD/VHDX behavior:

- detect by signature (`conectix`, `vhdxfile`) or `qemu-img info` format field
- validate backing file/parent chain where present
- reject external parents (outside the upload directory)
- use `qemu-img convert` to a temporary RAW
- process the exported RAW through the common RAW pipeline

Variants supported:

- VHD: fixed, dynamic
- VHDX: fixed, dynamic

VHD differencing chains with parents in the same upload directory are processed through qemu-img. External parents are rejected explicitly.

## QCOW/QCOW2

Current QCOW/QCOW2 behavior:

- detect by magic (`QFI\xfb`, `QFI\xfe`) or `qemu-img info` format field
- validate backing file chain where present
- reject external backing files (outside the upload directory)
- accept backing files present in the same upload directory
- use `qemu-img convert` to a temporary RAW
- process the exported RAW through the common RAW pipeline

Snapshots are detected and reported via inspect() but not processed individually.

## VDI

Current VDI behavior:

- detect by signature or `qemu-img info` format field
- validate via `qemu-img check`
- use `qemu-img convert` to a temporary RAW
- process the exported RAW through the common RAW pipeline

Variants supported:

- fixed
- dynamic

## Common virtual format infrastructure

The VMDK, VHD/VHDX, QCOW/QCOW2, and VDI adapters share the same infrastructure:

- `qemu-img info --output=json` for metadata inspection
- `qemu-img check` for integrity validation
- `qemu-img convert -O raw` for temporary RAW conversion
- All conversions produce a temporary RAW file which is cleaned up after ingestion

Virtual size is checked against the configured limit (1 TiB by default) before conversion begins. Physical and virtual sizes are reported in inspect metadata.

## Readiness

`/api/system/status` now reports disk image adapter readiness and tool visibility.

Examples:

- RAW adapter ready when `pytsk3` is available
- EWF adapter ready when `pyewf` (the `libewf-python` package) is importable
- VMDK/VHD/VHDX/QCOW/QCOW2/VDI adapters ready when `qemu-img` is available

Optional dependencies do not mark the whole system unhealthy.

The current volume layer supports:

- MBR
- GPT
- filesystem image without partition table
- multiple readable or unreadable volumes
- encrypted volume detection by recognizable signatures

OS detection is content-based:

Windows markers:

- `/Windows/System32`
- `/Windows/System32/config/SYSTEM`
- `/Windows/System32/config/SOFTWARE`
- `/Users`
- `/ProgramData`

Linux markers:

- `/etc/os-release`
- `/etc/passwd`
- `/var/log`
- `/var/lib/systemd`
- `/home`
- `/boot`

## Images with no operating system

Artifacts are read from the operating system installations found on the image's volumes. A
volume with no installation (a data disk, a USB stick, a carving exercise) used to give nothing at
all: the evidence ended as completed with 0 records and no reason.

Now, on a readable NTFS volume with no installation, NTFS's own metadata files are copied from the
volume root and `$Extend` (`$MFT`, `$MFTMirr`, `$LogFile`, `$UsnJrnl:$J`, `$Boot`...), the same
narrow scan used for a Windows installation under a drive-letter folder. The `$MFT` is then indexed
on demand like any other (**MFT summary** or **Full MFT** in *Indexed on demand*, which the evidence
page shows for such an image even though its platform is unknown).

The evidence page says what happened: no partition found, no readable volume, an NTFS data disk
(with the step to run), or volumes in a file system that is not read (ext4, FAT...).

On the dfir-lab training images (two 10-20 MB NTFS images with no installation), 10 metadata files
are copied from each. The MFT summary of the first gives 36 records with the same two built-in
detections as its exported `$MFT` read on its own: Possible Timestomping on `coreupdater.exe`, and a
deleted `update.ps1`.

## Reuse of existing pipelines

Once files are materialized from a detected installation, the following are reused unchanged:

- Windows discovery
- Linux discovery
- artifact registry
- parsers
- normalizers
- indexing
- Search
- Timeline

## Creating test fixtures

The test suite generates minimal deterministic fixtures on the fly using small FAT filesystem images and partitioned disk images.

Tools used for fixture generation in tests:

- `mkfs.vfat`
- `mtools`
- `parted`
- `ewfacquire`

This avoids storing large binary fixtures in Git.

## Troubleshooting

If a disk image returns zero artifacts, check:

1. format detection result
2. adapter readiness in `/api/system/status`
3. segment validation for EWF
4. discovered volumes and whether they are readable
5. OS installations detected
6. per-volume warnings/errors

If EWF is recognized but not processed, verify that:

- `pyewf` (the `libewf-python` package) is installed and importable
- the segment set is complete and in one directory

## File explorer

**Browse files** in Evidence Detail (or *Open source file in disk explorer* in an event's detail) opens `/cases/<case>/evidence/<evidence>/files`: the filesystem of each readable volume as it is in the image, including deleted entries.

- **Formats:** raw and E01, which are read in place. VMDK/VHD/QCOW/VDI are converted to a temporary RAW only while processing, so they are not browsable.
- **Isolation:** every filesystem read runs in `app.disk_images.file_browser_cli`, a child process the API kills on a timeout (60 s for a directory, 300 s for a search, 30 min for an export). TSK parses attacker-controlled structures; a hang or crash ends that request, not the server.
- **Deleted entries:** each one says how much of it survives.
  - `deleted`: the inode is free. Its content may be recoverable (usual on NTFS and FAT; ext3/ext4 clear the size and block pointers, so it is usually gone).
  - `deleted_inode_reused`: the inode now belongs to another file. It is never exported as this file.
  - `deleted_metadata_lost`: only the name is left.
- **ext3/ext4 journal:** when ext3/ext4 delete a file, they reuse its directory slot and clear the inode, so usually nothing of it is left. The journal (jbd2) still keeps whole copies of the metadata blocks it wrote. `app.disk_images.ext_journal` indexes those copies once per volume (the index is cached under `<temp>/disk-journal-index/`) and uses them in two ways:
  - **Names:** a listing also shows names an older copy of the directory still held, as `deleted_journal`, with when the name was last listed and when it was gone.
  - **Content:** an export of such a name, or of an ext `deleted` entry whose inode was cleared, is rebuilt from an old copy of its inode, followed by its blocks as they are on the volume now.
  - **Tying a copy to the file:** inode numbers are reused, so a copy is only used if it is from the window in which the directory listed the name, or has the same generation as the inode on disk. A name seen only as an already-deleted record has no such window and is not rebuilt.
  - **Confidence:** the result reports how many of the file's blocks are allocated to something else now. `recovered` means none are; `suspect` means some are.
  - **Limit:** the journal is circular. Anything older than what it still holds is gone.
- **Search:** finds by name or glob (`*.php`, or a path glob such as `/etc/*cron*`) across the whole volume. Deleted directories are not descended into.
- **Export:** single files, a selection, or whole folders, as a ZIP protected with the password `infected` (ZipCrypto, so any unzip tool opens it). The export never trusts what the browser sends: each item is looked up again in its directory by name and inode. `kairon-export.json` in the archive lists every file with its inode, MAC times, size, SHA-256/MD5 and its result:
  - `exported`
  - `recovered`: deleted, read through its surviving inode or rebuilt from the journal (`method: ext_journal`, with the transaction)
  - `partial`
  - `suspect`: deleted and read back as all zeros
  - `unrecoverable`
  - `skipped`, with the reason
- **Audit:** each export is written to the audit log as `disk_files_export`, with the user, the case, the evidence and the file list.
- **Limits:** `DISK_FILE_EXPORT_MAX_BYTES` (2 GiB), `DISK_FILE_EXPORT_MAX_FILES` (5000) and `DISK_FILE_BROWSER_MAX_ENTRIES` (10 000 entries per directory).
- **Not included:** carving of unallocated space.

### Collections

The same page browses a collection evidence: a ZIP/7z/TAR archive, an uploaded
folder or an AD1 logical image (`app/services/collection_file_explorer.py`). A
collection holds copies of files, not a filesystem, so it is shown as one volume
built from the archive listing, with no inodes or deleted entries. Find and export
work as for a disk (same password-protected ZIP and `kairon-export.json`).

For an AD1 image the columns show what FTK recorded at acquisition, kept at
registration in `derived/ad1_metadata.json`: created, modified, accessed and MFT
changed times, owner (SID on hover), hidden/system attributes, and the MD5 (SHA1 on
hover). An export compares the MD5 of the bytes it wrote with FTK's and notes a
difference in the manifest. For other collections only the archive's modification
time is known.

## Known limitations

- VMDK/VHD/VHDX/QCOW/QCOW2/VDI still use a controlled `qemu-img convert` temporary export to RAW instead of direct filesystem access (EWF no longer does -- see the Read-only access section above).
- Linux and Windows installation detection is content-driven and currently assumes the installation root is the filesystem root.
- Encrypted volumes are detected and marked, but not unlocked.
- The UI exposes disk image inspection in Evidence Detail, but deeper artifact provenance rendering is still minimal.
