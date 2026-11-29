# Unified Evidence Ingestion

![The Add Evidence wizard: drop files or a folder and Kairon inspects each item before processing.](../assets/screenshots/add-evidence.png)

## What this is

A single guided wizard for adding evidence to a case, replacing the need to
understand Kairon's internal ingestion pipeline before uploading anything.
The wizard does not change how evidence is actually processed — it exposes
the existing, mature pipeline (EvidenceClassifier, Platform Registry,
Artifact Registry, ImageFormatRegistry, DiskImageService, volume/OS
discovery, host assignment, processing queue) through a small set of
plain-language questions, and only asks what Kairon cannot determine
automatically.

## The steps

The wizard asks only what Kairon cannot determine. The kind of evidence (disk image, memory image, collection, folder) and its platform are detected from the files themselves by Preflight Inspection, not chosen up front.

1. **Choose evidence**: drop files or a folder, or, under the import options, give an existing server path or pick an object from S3 or Azure Blob (when an administrator enabled them). One upload flow serves every supported format, memory images included. As soon as a single file is selected, Kairon starts computing its SHA-256 client-side, in chunks (see [Client-side SHA-256](#client-side-sha-256) below). The host line always shows where the evidence will be filed and what the evidence calls its machine: *Host: X · detected in the evidence as Y*. A new host is pre-filled with the detected name, with a warning if another one is typed.
2. **Confirmation**: Preflight Inspection runs on the staged copy (see [Preflight inspection](preflight-inspection.md)) and the wizard shows a plain-language summary with one **Start Processing** action. Only failed checks are shown; classification, partitions, pipeline, resource checks and server status are folded under **Technical details**. Processing never starts before this step; a failed check can be overridden explicitly.
3. **Memory preparation** (memory images only): a read-only summary of the registered image before the wizard opens its memory analysis.

Labels and evidence notes are optional fields of the confirmation step. In the code the steps keep their older numbers (4, 5 and 6).

## Where the wizard lives

`frontend/src/components/EvidenceIngestionWizard.tsx`, opened from an
"Add Evidence" button on the case's Evidence page
(`frontend/src/pages/CaseDetail.tsx`). The previous detailed upload form
(`EvidenceUpload.tsx` — Velociraptor candidate selection, EVTX profile
choice, raw folder discovery) remains available underneath a collapsed
"Advanced upload" section for flows the wizard does not yet cover one-to-one.

## Temporary Upload Session: one upload, not two

Evidence is uploaded to the server **exactly once**. Selecting a file (or
folder, or server path) in the first step creates a `EvidenceUploadSession` —
`POST /api/cases/{case_id}/evidence-uploads` — which stages the bytes in a
disposable server-side location, computes their SHA-256 once, and runs
Preflight Inspection against that staged copy. When the analyst confirms
**Start Processing**, `POST /api/cases/{case_id}/evidence-uploads/{id}/promote`
reuses the already-staged file — via an in-process `UploadFile` wrapping the
local staged path, moved (not copied) into evidence storage with
`os.replace()` — instead of asking the browser to send the bytes again. See
[docs/preflight-inspection.md#temporary-upload-session](preflight-inspection.md#temporary-upload-session)
for the full lifecycle, expiry, and cleanup guarantees.

This replaced the original design, where Preflight and Start
Processing were two independent HTTP requests and large evidence was sent
over the network twice. That two-request design is why the wizard used to
call the real, unmodified upload endpoints
(`POST /cases/{id}/evidences/upload`, `/disk-images/upload`,
`/evidences/upload` with `folder_upload=true`,
`/cases/{id}/evidences/register-path`) directly a second time at
Confirmation; those endpoints are still exactly what promotion calls under
the hood — just now with the staged bytes, not a fresh upload.

## Client-side SHA-256

`frontend/src/lib/sha256.ts` implements an incremental (chunked) SHA-256
hasher so the wizard can hash a selected file without loading the whole
file into memory at once (`SubtleCrypto.digest()` only accepts one complete
buffer, which does not scale to 100+ GB evidence). The hash is sent to
`evidence-uploads` as `client_sha256`; the server compares it against the
hash it computed while staging the same bytes and flags
`client_sha256_mismatch` on the session if they disagree — surfaced as a
warning banner on the Preflight Inspection step. The hash is **not**
recomputed anywhere else in the flow.

Multi-file selections (folders, and multi-segment disk images such as
split `.E01`/`.E02` images) are not client-hashed — there is no single
"the file" to hash meaningfully client-side for those cases.
