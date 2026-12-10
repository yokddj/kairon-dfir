# MFT / Filesystem

`$MFT` is the NTFS master file table. It records file and directory metadata: names, paths, sizes, flags and timestamps.

## Current support

- Raw `$MFT` detection: stable. A copy exported without the `$` (`MFT`, `MFT.bin`, `C_MFT`) is recognised by the signature of its first record (`FILE`).
- MFTECmd backend: stable.
- MFT summary indexing: stable, capped/high-value selection.
- MFT full indexing: stable advanced action.
- Search over MFT: stable.
- MFT / Filesystem view in Search: stable.
- Timeline: opt-in for MFT/filesystem to avoid flooding.
- USN Journal: MFTECmd output (CSV/JSON) is read on upload; a raw `$UsnJrnl:$J` is read with MFTECmd by the **USN Journal** step of recommended indexing. See [USN journal](#usn-journal).

## USN journal

The USN journal (`$Extend\$UsnJrnl`, records in its `$J` stream) lists the changes made to each
file of the volume, with the time of each: creation, deletion, rename (old and new name), data
written and attributes changed. It keeps them after the file itself is gone, until the journal
wraps (a client's is usually 32 MB, a few hundred thousand records).

Kairon reads it from:

- **MFTECmd output** of the journal (`MFTECmd -f $J --csv`), uploaded as CSV or JSON. MFTECmd's
  current columns (`UpdateSequenceNumber`, `UpdateTimestamp`, `UpdateReasons`, `EntryNumber`...)
  are read; before, such a CSV was taken for `$MFT` output, and its records had no time, reason or
  journal number.
- **The raw `$J`** in a collection, a plain ZIP or a disk image. The **USN Journal** step of
  recommended indexing runs MFTECmd on it; it is started on its own after the ingest when the
  evidence holds a journal, and the evidence page's *Indexed on demand* section has a
  **USN journal ($J)** row to run it again (**Rebuild**). The names recognised are `$UsnJrnl:$J`
  (also URL-encoded, `$UsnJrnl%3A$J`), `$J`, `UsnJrnl_J`, `$UsnJrnl_$J`, and the `$UsnJrnl` file
  Kairon copies out of a disk image.

When the volume's `$MFT` was collected too, in the same folder as the journal or at the volume root
above `$Extend`, MFTECmd gets it as well (`-m`) and each record has its full path. Without it a
record has the file name but not its folder, and the evidence page says so.

Each record becomes a file event (`artifact.type` `usn`): `file_created`, `file_deleted`,
`file_rename_old_name` / `file_rename_new_name`, `file_modified` (data overwritten, extended or
truncated), `file_metadata_changed`, or `usn_record` for the rest, with `usn.reason` (the reasons
MFTECmd lists, comma-separated), `usn.usn`, and the file and parent references as
`entry-sequence`. The built-in rules run on the records as on any ingested artifact. Every record
is indexed.

On dfir-lab's anti-forensics sample (`UsnJrnl_J` and `MFT` in a plain ZIP), the journal gives 120
records with full paths, including the creation and deletion of `case\secret_plans.txt`.

## Summary versus full

Summary mode indexes a high-value subset for fast triage:

- known case indicators
- suspicious extensions
- user-writable paths
- deleted/not-in-use entries
- entries MFTECmd marks `SI<FN` (possible timestomping)
- incident-window rows where known
- representative samples

Full mode indexes all MFTECmd rows for the evidence. It is explicit/advanced because it can add hundreds of thousands of filesystem records.

Both modes run the built-in rules on what they index, as the ingest does for every artifact: a
possible timestomping, a deleted executable or an executable in a user-writable path raises a
detection.

### Timestomping

A record is marked `filesystem.timestomp_suspected` (tag `timestomp_suspected`, built-in rule
*Possible Timestomping SI/FN Mismatch*) when MFTECmd's `SI<FN` column is true: the
`$STANDARD_INFORMATION` creation time is earlier than the `$FILE_NAME` one. Timestomping tools leave
that behind because only `$STANDARD_INFORMATION` can be set from user mode. When MFTECmd's
`uSecZeros` is also true (`$SI` times with no sub-second part) the record says so in its reasons.
On dfir-lab's filesystem sample this flags `Windows\Temp\coreupdater.exe` (`$SI` created
2019-03-15 12:00:00.0000000, `$FN` 2026-06-15). `uSecZeros` alone is not flagged: 18 of the 36
records of the same sample have it.

## Normalized fields

Common fields:

- `artifact.type = mft`
- `artifact.parser = mftecmd_csv`
- `source_file`
- `file.path`
- `file.name`
- `file.extension`
- `file.directory`
- `file.size`
- `file.is_directory`
- `file.deleted`
- `file.profile_user`
- `mft.record_number`
- `mft.sequence_number`
- `mft.parent_record_number`
- `mft.flags`
- `mft.in_use`
- `mft.created_time`
- `mft.modified_time`
- `mft.mft_modified_time`
- `mft.accessed_time`
- `mft.fn_created_time`
- `mft.fn_modified_time`
- `mft.fn_mft_modified_time`
- `mft.fn_accessed_time`
- `mft.summary_score`
- `mft.summary_reasons`

Raw row fields are preserved in controlled raw structures where available.

## Search behavior

Search supports:

- `artifact_type=mft`
- filename/path query, such as `sample.iso`
- `file.extension=iso`
- `file.deleted`
- profile user
- path fragments like `Users\Public` or `Temp`
- MFT record number where exposed

If full MFT is indexed, global Search can find filenames and paths present in MFT. If a file does not appear, verify whether it exists in the MFTECmd source before treating it as a selection bug.

## Timeline behavior

MFT is excluded from default Timeline. Use one of:

- `artifact_type=mft`
- `include_filesystem_timeline=true`
- `Open timeline` from the MFT type in Search

## Interpretation

MFT proves metadata was present in the filesystem table. It does not always prove:

- execution
- user interaction
- recent deletion
- attacker action

Correlate with:

- Security 4688 / Sysmon 1
- Command History
- Prefetch
- LNK/Jumplist
- Defender
- User Activity
- Browser downloads

## Limitations

- `InUse=false` is a deleted/not-in-use candidate, not guaranteed recent deletion.
- `$SI` versus `$FN` timestamp differences require manual interpretation; `SI<FN` is a lead, not proof (some installers and archive tools set `$SI` times too).
- `$LogFile` is read only from LogFileParser's output (`lf_*` columns, `|`-separated): file creation, deletion, rename and alternate data stream creation become file events. Its `$STANDARD_INFORMATION` updates are not judged for timestomping: they usually write only part of the attribute, and LogFileParser shows the times not written as 1601-01-01.
- Full MFT volume can be large.
- The USN journal only holds what it has not overwritten yet: on a busy volume that can be hours or days. A journal collected without the volume's `$MFT` gives file names without their folders.

