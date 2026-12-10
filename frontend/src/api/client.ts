import { strToU8, zipSync, type Zippable } from "fflate";

// The frontend uses a relative API base so browsers stay on one
// origin. Production serves /api through Nginx; local dev serves it
// through the Vite proxy.
const configuredApiBase = import.meta.env.VITE_API_BASE_URL;
const fallbackApiBase = "/api";
const preferredApiBases = [
  configuredApiBase,
  fallbackApiBase,
];
const API_BASE_URLS = Array.from(
  new Set(
    preferredApiBases
      .map((value) => (value && value.trim() ? value.trim() : null))
      .filter((value): value is string => Boolean(value)),
  ),
);
export const API_BASE_URL = API_BASE_URLS[0] ?? fallbackApiBase;

function diskFilesQuery(params: Record<string, string | number | undefined>) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") query.set(key, String(value));
  }
  const value = query.toString();
  return value ? `?${value}` : "";
}

function hostScopeQuery(params?: { host_id?: string | null; host?: string | null }) {
  const query = new URLSearchParams();
  if (params?.host_id) query.set("host_id", params.host_id);
  if (params?.host) query.set("host", params.host);
  const value = query.toString();
  return value ? `?${value}` : "";
}

export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  let lastError: unknown;
  const attemptedUrls: string[] = [];
  const failureDetails: string[] = [];
  for (const baseUrl of API_BASE_URLS) {
    attemptedUrls.push(`${baseUrl}${path}`);
    try {
      return await fetch(`${baseUrl}${path}`, { ...init, cache: "no-store" });
    } catch (error) {
      lastError = error;
      failureDetails.push(`${baseUrl}${path} => ${error instanceof Error && error.message ? error.message : String(error)}`);
    }
  }
  // Build a typed network error so the UI can render a friendly
  // "Kairon could not connect to the API" message instead of a
  // raw "Load failed" from the browser.
  const message =
    failureDetails.length
      ? failureDetails.join(" | ")
      : lastError instanceof Error && lastError.message
        ? lastError.message
        : "Network error";
  const error = new Error(`Kairon could not connect to the API. (${message})`);
  (error as Error & { kind?: string; isNetworkError?: boolean }).kind = "network";
  (error as Error & { kind?: string; isNetworkError?: boolean }).isNetworkError = true;
  throw error;
}

/**
 * Typed error for HTTP responses with a structured body.  The
 * backend returns ``{ detail: { error_code, message } }`` for
 * known error codes.  This wrapper exposes the error_code so the
 * UI can render a friendly message instead of the raw URL.
 */
export class ApiError extends Error {
  status: number;
  errorCode: string | null;
  detail: unknown;
  constructor(status: number, errorCode: string | null, message: string, detail: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.detail = detail;
  }
}

type UploadProgress = {
  loaded: number;
  total: number;
  lengthComputable: boolean;
};

type UploadAttemptError = Error & {
  nonRetryable?: boolean;
};

type UploadTransport = "xhr" | "fetch";
export type EvidenceIntent = "raw" | "parsed" | "mounted" | "auto";
export type EvidencePackaging = "single_file" | "archive" | "directory" | "mounted_path";
export type IngestMode = "full_forensic" | "usable_search";
export type EvtxProfile = "fast_high_value" | "full" | "custom";
export type EvidencePlatform = "auto" | "windows" | "linux" | "macos" | "bsd" | "memory" | "mixed" | "unknown";

export type CaseCapabilityPlatform = "windows" | "linux" | "macos" | "unknown" | string;
export type CaseCapabilityEvidenceDomain = "filesystem" | "memory" | string;
export type CaseCapabilityReadiness = "not_applicable" | "not_collected" | "empty" | "has_data" | "degraded" | "on_demand" | string;

export type FseventsRecord = {
  path: string;
  event_id: number;
  flags: string;
  changes: string[];
  item_type: "file" | "folder" | null;
  unknown_flags: string[];
  node_id: number | null;
  page_file: string;
  page_written: string | null;
  version: number;
  volume: string;
};

export type FseventsSearchResponse = {
  evidence_id: string;
  path_contains: string;
  changes: string[];
  item_type: string | null;
  records: FseventsRecord[];
  total_matches: number;
  truncated: boolean;
  records_scanned_in_matching_pages: number;
  elapsed_seconds: number;
};

export type BodyfileRecord = {
  path: string;
  link_target: string | null;
  md5: string | null;
  inode: string;
  mode: string;
  uid: string;
  gid: string;
  size: number | null;
  atime: string | null;
  mtime: string | null;
  ctime: string | null;
  crtime: string | null;
};

export type BodyfileSearchResponse = {
  evidence_id: string;
  available: boolean;
  path_contains?: string;
  sort?: string;
  records: BodyfileRecord[];
  total_matches: number;
  truncated: boolean;
  elapsed_seconds: number;
};

export type FseventsSummary = { evidence_id: string; available: boolean; volumes: { volume: string; page_files: number }[] };

export type CaseCapability = {
  id: string;
  platform: string;
  evidence_domain: CaseCapabilityEvidenceDomain;
  domain: string;
  title: string;
  route: string;
  artifact_families: string[];
  nav: { parent: string; order: number };
  overview?: { priority?: number; featured?: boolean; quick_action?: string };
  search: {
    priority?: number;
    group?: string;
    tags?: string[];
    action_tags?: string[];
    default_filters?: Record<string, string | string[]>;
    preferred_sort?: string;
    filters: Array<Record<string, unknown>>;
    presets: Array<{ title?: string; state?: Record<string, string | string[]> }>;
  };
  availability: string;
  readiness_source: string;
  artifact_count: number;
  record_count: number;
  status_counts: Record<string, unknown>;
  readiness: CaseCapabilityReadiness;
  visible: boolean;
};

export type CaseCapabilitiesResponse = {
  registry_version: string;
  generated_at: string;
  case: { id: string; name: string; status: string };
  platforms: Array<{ id: CaseCapabilityPlatform; label: string; evidence_count: number; shipped: boolean }>;
  evidence_domains: Array<{ id: CaseCapabilityEvidenceDomain; label: string; evidence_count: number }>;
  workbenches: Array<{
    id: string;
    label: string;
    kind: "platform" | "evidence_domain" | string;
    icon: string | null;
    capability_ids: string[];
    domains: Array<{ id: string; capability_ids: string[]; record_count: number }>;
    overview_route?: string;
    overview?: {
      host_count: number;
      evidence_count: number;
      processing_state: string;
      coverage: { capability_count: number; status_counts: Record<string, number> };
      quick_actions: Array<{ id: string; label: string; route: string; priority: number }>;
      warnings: Array<{ id: string; severity: string; title: string; detail: string }>;
      recent_activity: Array<{ kind: string; title: string; route: string; timestamp: string | null }>;
      memory_images: Array<{
        id: string;
        name: string;
        host_id: string | null;
        detected_host: string | null;
        detected_os: string;
        preparation_state: string;
        symbol_state: string;
        plugin_record_count: number;
        run_status_counts: Record<string, number>;
        route: string;
      }>;
    };
  }>;
  capabilities: CaseCapability[];
  search?: {
    facets: Record<string, Array<{ id: string; label: string; count?: number; workbench?: string; domain?: string }>>;
    presets: Array<{ id: string; label: string; capability_id: string; workbench: string; domain: string; state: Record<string, string | string[]> }>;
  };
  hosts: Array<{
    id: string;
    canonical_name: string;
    display_name: string;
    platforms: CaseCapabilityPlatform[];
    evidence_domains: CaseCapabilityEvidenceDomain[];
    evidence_count: number;
  }>;
  evidence: Array<{
    id: string;
    name: string;
    evidence_type: string;
    evidence_domain: CaseCapabilityEvidenceDomain;
    platform: CaseCapabilityPlatform;
    legacy_effective_platform: string;
    ingest_status: string;
    host_id: string | null;
    detected_host: string | null;
  }>;
};

export type EvidencePlatformCategory = {
  id: string;
  label: string;
  group_id: string;
  group_label: string;
  platform: EvidencePlatform | string;
};

export type EvidencePlatformGroup = {
  id: string;
  label: string;
  platform: EvidencePlatform | string;
  categories: EvidencePlatformCategory[];
};

export type EvidencePlatformQuickSelect = {
  id: string;
  label: string;
  platform: EvidencePlatform | string;
  category_ids: string[];
};

export type EvidencePlatformCapabilities = {
  supportsTimeline: boolean;
  supportsSearch: boolean;
  supportsProcesses: boolean;
  supportsNetwork: boolean;
  supportsPersistence: boolean;
  supportsRegistry: boolean;
  supportsJournal: boolean;
  supportsMemory: boolean;
  supportsPackages: boolean;
  supportsServices: boolean;
  supportsUsers: boolean;
  supportsFilesystem: boolean;
  supportsBrowser: boolean;
  supportsCloud: boolean;
  supportsEmail: boolean;
};

export type EvidencePlatformArtifact = {
  id: string;
  label: string;
  platforms: Array<EvidencePlatform | string>;
  aliases: string[];
  category: string;
  group_id: string;
  group_label: string;
  icon: string;
  parser: string | null;
  normalizer: string | null;
  view: string;
  searchable: boolean;
  timeline_capable: boolean;
  severity_support: boolean;
  usable_tier: string;
  filter_fields: string[];
  quick_selects: string[];
  capabilities: EvidencePlatformCapabilities;
};

export type EvidencePlatformProfile = {
  platform: EvidencePlatform | string;
  platforms: Array<EvidencePlatform | string>;
  platform_meta?: Array<{ id: EvidencePlatform | string; label: string; upload_label?: string; upload_description?: string; disabled?: boolean }>;
  capabilities: EvidencePlatformCapabilities;
  groups: EvidencePlatformGroup[];
  quick_selects: EvidencePlatformQuickSelect[];
  categories: EvidencePlatformCategory[];
  artifacts: EvidencePlatformArtifact[];
  available_categories: string[];
};

export type OSInstallation = {
  id: string;
  disk_volume_id: string;
  platform: string;
  hostname?: string | null;
  version?: string | null;
  distro?: string | null;
  root_path: string;
  confidence: string;
  detection_reasons: string[];
  metadata_json?: Record<string, unknown>;
};

export type DiskVolume = {
  id: string;
  disk_image_id: string;
  partition_index: number;
  offset_bytes: number;
  length_bytes: number;
  partition_type?: string | null;
  filesystem_type?: string | null;
  label?: string | null;
  uuid?: string | null;
  encrypted: boolean;
  readable: boolean;
  status: string;
  warnings_json: string[];
  error_json: Record<string, unknown>;
  metadata_json?: Record<string, unknown>;
  installations: OSInstallation[];
};

export type DiskImage = {
  id: string;
  evidence_id: string;
  original_filename: string;
  format: string;
  size_bytes: number;
  sha256?: string | null;
  segment_count: number;
  status: string;
  metadata_json?: Record<string, unknown>;
  tool_metadata?: Record<string, unknown>;
  warnings_json: string[];
  error_json: Record<string, unknown>;
  volumes: DiskVolume[];
};

export type DiskFileVolume = {
  id: string;
  partition_index: number;
  label?: string | null;
  filesystem_type?: string | null;
  partition_type?: string | null;
  length_bytes: number;
  logical_volume?: string | null;
  browsable: boolean;
  unavailable_reason?: string | null;
  installations: Array<{ platform: string; hostname?: string | null; distro?: string | null; version?: string | null; root_path: string }>;
  file_count?: number;
};

export type DiskFileVolumes = {
  evidence_id: string;
  format: string;
  image_name: string;
  volumes: DiskFileVolume[];
  archive_password: string;
  // "collection": an archive, folder or AD1 image shown as one volume, no inodes or deleted entries.
  kind?: "collection";
};

export type DiskFileStatus = "allocated" | "deleted" | "deleted_inode_reused" | "deleted_metadata_lost" | "deleted_journal";

export type DiskFileEntry = {
  name: string;
  path: string;
  inode: number | null;
  parent_inode?: number | null;
  kind: "dir" | "file" | "symlink" | "other";
  status: DiskFileStatus;
  size: number | null;
  mode?: number | null;
  uid?: number | null;
  gid?: number | null;
  mtime: number | null;
  atime: number | null;
  ctime: number | null;
  crtime: number | null;
  journal_last_seen?: number | null;
  journal_gone_by?: number | null;
  journal_last_seq?: number | null;
  // Collections (app.services.collection_file_explorer): what an AD1 image recorded at acquisition.
  md5?: string | null;
  sha1?: string | null;
  owner?: string | null;
  owner_sid?: string | null;
  short_name?: string | null;
  attributes?: string[];
};

export type DiskFileListing = { path: string; inode: number | null; entries: DiskFileEntry[]; total: number; truncated: boolean; journal?: boolean };
export type DiskFileSearch = { results: DiskFileEntry[]; scanned: number; truncated: boolean };
export type DiskFileExportItem = { path: string; inode?: number | null; parent_inode?: number | null };

export type InstallationSummary = {
  id: string;
  evidence_id: string;
  disk_volume_id: string;
  platform: string;
  hostname?: string | null;
  version?: string | null;
  root_path: string;
  confidence: string;
  is_secondary: boolean;
  note?: string | null;
};

type UploadFormDataOptions = {
  onProgress?: (progress: UploadProgress) => void;
  transport?: UploadTransport;
};

type UploadBlobOptions = {
  method?: "PUT" | "POST";
  contentType?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  timeoutMs?: number;
  multipart?: {
    fieldName: string;
    filename: string;
    fields?: Record<string, string | number | boolean | null | undefined>;
  };
  onProgress?: (info: { loaded: number; total: number }) => void;
};

async function buildZipFromFolder(files: File[], archiveName = "raw-folder.zip"): Promise<File> {
  const entries: Zippable = {};
  for (const file of files) {
    const relativePath = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    const normalizedPath = relativePath.replaceAll("\\", "/");
    const bytes = new Uint8Array(await file.arrayBuffer());
    entries[normalizedPath] = [bytes, { level: 0 as const }];
  }
  if (Object.keys(entries).length === 0) {
    entries["empty-folder.txt"] = strToU8("empty");
  }
  const zipped = zipSync(entries, { level: 0 });
  return new File([zipped], archiveName, { type: "application/zip" });
}

async function uploadFormData<T>(path: string, formData: FormData, options?: UploadFormDataOptions): Promise<T> {
  let lastError: UploadAttemptError | unknown;
  const attemptedUrls: string[] = [];
  const transport = options?.transport ?? "xhr";
  for (const baseUrl of API_BASE_URLS) {
    const url = `${baseUrl}${path}`;
    attemptedUrls.push(url);
    try {
      const payload =
        transport === "fetch"
          ? await (async () => {
              const response = await fetch(url, {
                method: "POST",
                headers: { Accept: "application/json" },
                body: formData,
              });
              const bodyText = await response.text();
              const contentType = response.headers.get("content-type") ?? "";
              if (!response.ok) {
                let detail: unknown = bodyText || `HTTP ${response.status}`;
                let errorCode: string | null = null;
                let humanMessage: string | null = null;
                try {
                  const parsed = JSON.parse(bodyText) as { detail?: string | { error_code?: string; message?: string } };
                  if (typeof parsed.detail === "string") {
                    detail = parsed.detail;
                    humanMessage = parsed.detail;
                  } else if (parsed.detail && typeof parsed.detail === "object") {
                    detail = parsed.detail;
                    errorCode = parsed.detail.error_code ?? null;
                    humanMessage = parsed.detail.message ?? null;
                  }
                } catch {
                  // Keep raw response text when JSON parsing fails.
                }
                const error = new ApiError(
                  response.status,
                  errorCode,
                  humanMessage || bodyText || `HTTP ${response.status}`,
                  detail,
                ) as ApiError & UploadAttemptError;
                error.nonRetryable = true;
                throw error;
              }
              if (!bodyText) {
                return undefined as T;
              }
              return contentType.includes("application/json") ? (JSON.parse(bodyText) as T) : (bodyText as T);
            })()
          : await new Promise<T>((resolve, reject) => {
              const xhr = new XMLHttpRequest();
              xhr.open("POST", url, true);
              xhr.setRequestHeader("Accept", "application/json");
              xhr.upload.onprogress = (event) => {
                options?.onProgress?.({
                  loaded: event.loaded,
                  total: event.total,
                  lengthComputable: event.lengthComputable,
                });
              };
              xhr.onerror = () => reject(new Error(`Network error while uploading to ${url}`));
              xhr.onabort = () => reject(new Error("Upload aborted"));
              xhr.onload = () => {
                const contentType = xhr.getResponseHeader("content-type") ?? "";
                 if (xhr.status < 200 || xhr.status >= 300) {
                   let detail: unknown = xhr.responseText || `HTTP ${xhr.status}`;
                   let errorCode: string | null = null;
                   let humanMessage: string | null = null;
                   try {
                     const parsed = JSON.parse(xhr.responseText) as { detail?: string | { error_code?: string; message?: string } };
                     if (typeof parsed.detail === "string") {
                       detail = parsed.detail;
                       humanMessage = parsed.detail;
                     } else if (parsed.detail && typeof parsed.detail === "object") {
                       detail = parsed.detail;
                       errorCode = parsed.detail.error_code ?? null;
                       humanMessage = parsed.detail.message ?? null;
                     }
                   } catch {
                     // Keep raw response text when JSON parsing fails.
                   }
                   const error = new ApiError(
                     xhr.status,
                     errorCode,
                     humanMessage || xhr.responseText || `HTTP ${xhr.status}`,
                     detail,
                   ) as ApiError & UploadAttemptError;
                   error.nonRetryable = true;
                   reject(error);
                   return;
                 }
                if (!xhr.responseText) {
                  resolve(undefined as T);
                  return;
                }
                if (contentType.includes("application/json")) {
                  resolve(JSON.parse(xhr.responseText) as T);
                  return;
                }
                resolve(xhr.responseText as T);
              };
              xhr.send(formData);
            });
      return payload;
    } catch (error) {
      lastError = error;
      if ((error as UploadAttemptError | undefined)?.nonRetryable) {
        throw error;
      }
    }
  }
  const detail = lastError instanceof Error && lastError.message ? ` ${lastError.message}` : "";
  throw new Error(`The backend could not be reached during upload. Tried: ${attemptedUrls.join(" | ")}.${detail}`);
}

const UPLOAD_BLOB_DEFAULT_TIMEOUT_MS = 300_000;
// Independent of xhr.timeout (which measures from send() to completion and
// only fires if the browser's own timer/network stack is still servicing
// the request). A large chunk upload legitimately produces steady
// upload/download progress events throughout its transfer, so this instead
// tracks *inactivity*: if no XHR event of any kind fires for this long, the
// connection is presumed dead and we abort and retry rather than trust the
// browser to eventually notice. This exists because production evidence
// uploads were observed to have the server commit a chunk (200) while the
// client's XHR promise never settled - on some browsers/networks the
// browser's own timeout and error events are not a reliable backstop for a
// connection that has gone silently dead after a large transfer.
const UPLOAD_BLOB_STALL_INACTIVITY_MS = 20_000;

// Chunks up to this size are read into memory before sending. Sending a
// File slice lets the browser stream it from disk while the request is open;
// when it cannot read the file then (moved, lost permission, Safari dropping
// a slice of a large file), the request just fails as a network error.
// Reading first sends bytes the browser already holds and turns a read
// failure into a message that says so.
const UPLOAD_BLOB_BUFFER_MAX_BYTES = 256 * 1024 * 1024;

async function readUploadBody(blob: Blob): Promise<Blob | ArrayBuffer> {
  if (blob.size > UPLOAD_BLOB_BUFFER_MAX_BYTES || typeof blob.arrayBuffer !== "function") return blob;
  try {
    return await blob.arrayBuffer();
  } catch (readError) {
    const name = (blob as File).name ? ` "${(blob as File).name}"` : "";
    const detail = readError as { name?: string; message?: string } | null;
    const reason = detail?.message ? ` (${detail.name || "Error"}: ${detail.message})` : "";
    const error = new Error(
      `The browser could not read the selected file${name}${reason}. It may have been moved, renamed or changed since it was selected. Select it again to resume the upload.`,
    ) as UploadAttemptError;
    error.nonRetryable = true;
    throw error;
  }
}

export async function uploadBlob<T>(path: string, blob: Blob, options?: UploadBlobOptions): Promise<T> {
  let lastError: UploadAttemptError | unknown;
  let lastRetryable = false;
  const rawBody = options?.multipart ? blob : await readUploadBody(blob);
  for (const baseUrl of API_BASE_URLS) {
    const url = `${baseUrl}${path}`;

    try {
      return await new Promise<T>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        let settled = false;
        let lastActivityAt = Date.now();
        const markActivity = () => {
          lastActivityAt = Date.now();
        };
        const stallCheckInterval = setInterval(() => {
          if (settled) return;
          if (Date.now() - lastActivityAt >= UPLOAD_BLOB_STALL_INACTIVITY_MS) {
            finish(() => {
              const error = new Error(
                "Upload timed out. No activity from the server connection was detected; it may have gone silently dead. Retrying.",
              );
              (error as UploadAttemptError).nonRetryable = false;
              reject(error);
            });
            try {
              xhr.abort();
            } catch {
              // abort() should not throw, but never let cleanup fail the reject above.
            }
          }
        }, 1000);
        const cleanup = () => {
          clearInterval(stallCheckInterval);
          if (options?.signal) {
            options.signal.removeEventListener("abort", onParentAbort);
          }
        };
        const finish = (fn: () => void) => {
          if (settled) return;
          settled = true;
          cleanup();
          try {
            fn();
          } catch (settleError) {
            reject(settleError instanceof Error ? settleError : new Error(String(settleError)));
          }
        };
        const onParentAbort = () => {
          xhr.abort();
        };

        if (options?.signal) {
          if (options.signal.aborted) {
            reject(new Error("Upload aborted"));
            return;
          }
          options.signal.addEventListener("abort", onParentAbort, { once: true });
        }

        const body = options?.multipart
          ? (() => {
              const form = new FormData();
              for (const [key, value] of Object.entries(options.multipart.fields ?? {})) {
                if (value != null) form.append(key, String(value));
              }
              form.append(options.multipart.fieldName, blob, options.multipart.filename);
              return form;
            })()
          : rawBody;
        xhr.open(options?.method ?? "PUT", url, true);
        xhr.setRequestHeader("Accept", "application/json");
        xhr.setRequestHeader("Cache-Control", "no-store");
        if (options?.contentType && !options.multipart) {
          xhr.setRequestHeader("Content-Type", options.contentType);
        }
        for (const [key, value] of Object.entries(options?.headers ?? {})) {
          xhr.setRequestHeader(key, value);
        }
        xhr.timeout = options?.timeoutMs ?? UPLOAD_BLOB_DEFAULT_TIMEOUT_MS;

        xhr.onreadystatechange = markActivity;
        xhr.onloadstart = markActivity;
        xhr.onprogress = markActivity;
        xhr.onabort = () => {
          finish(() => reject(new Error("Upload aborted")));
        };
        if (xhr.upload) {
          xhr.upload.onloadstart = markActivity;
          xhr.upload.onprogress = (event) => {
            markActivity();
            if (options?.onProgress && event.lengthComputable) {
              options.onProgress({ loaded: event.loaded, total: event.total });
            }
          };
        }
        xhr.onerror = () => {
          finish(() => reject(new Error(`Network error while uploading to ${url}`)));
        };
        xhr.ontimeout = () => {
          finish(() => {
            const error = new Error("Upload timed out. Your network may be unavailable. Check your connection and try again.");
            (error as UploadAttemptError).nonRetryable = false;
            reject(error);
          });
        };
        xhr.onload = () => {
          finish(() => {
          const contentType = xhr.getResponseHeader("content-type") ?? "";
          const bodyText = xhr.responseText || "";
          if (xhr.status < 200 || xhr.status >= 300) {
            let detail: unknown = bodyText || `HTTP ${xhr.status}`;
            let errorCode: string | null = null;
            let humanMessage: string | null = null;
            try {
              const parsed = JSON.parse(bodyText) as {
                detail?: string | { error_code?: string; message?: string };
              };
              if (typeof parsed.detail === "string") {
                detail = parsed.detail;
                humanMessage = parsed.detail;
              } else if (parsed.detail && typeof parsed.detail === "object") {
                detail = parsed.detail;
                errorCode = parsed.detail.error_code ?? null;
                humanMessage = parsed.detail.message ?? null;
              }
            } catch {
              // Preserve raw text for non-JSON errors.
            }
            const error = new ApiError(
              xhr.status,
              errorCode,
              humanMessage || bodyText || `HTTP ${xhr.status}`,
              detail,
            ) as ApiError & UploadAttemptError;
            error.nonRetryable = true;
            reject(error);
            return;
          }

          if (xhr.status === 204 || !bodyText) {
            resolve(undefined as T);
            return;
          }
          if (!contentType.includes("application/json")) {
            resolve(bodyText as T);
            return;
          }
          try {
            resolve(JSON.parse(bodyText) as T);
          } catch (parseError) {
            const message = parseError instanceof Error && parseError.message ? parseError.message : String(parseError);
            reject(new Error(`Upload response parsing failed after successful HTTP ${xhr.status}. ${message}`));
          }
          });
        };
        xhr.send(body);
      });
    } catch (error) {
      lastError = error;
      lastRetryable = error instanceof Error && error.message.includes("Upload timed out");
      if (error instanceof Error && error.message === "Upload aborted") {
        throw error;
      }
      if (error instanceof Error && error.message.includes("Upload response parsing failed")) {
        throw error;
      }
      if ((error as UploadAttemptError | undefined)?.nonRetryable) {
        throw error;
      }
    }
  }

  if (lastRetryable && lastError instanceof Error) {
    throw lastError;
  }

  const detail =
    lastError instanceof Error && lastError.message
      ? ` ${lastError.message}`
      : "";
  throw new Error(
    `The backend could not be reached during upload. Tried the configured API endpoints.${detail}`,
  );
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers ?? undefined);
  const hasBody = init?.body !== undefined && init?.body !== null;
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  if (hasBody && !(init?.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await apiFetch(path, {
    headers,
    ...init,
  });
  if (!response.ok) {
    const body = await response.text();
    let detail: unknown = undefined;
    let errorCode: string | null = null;
    let humanMessage: string | null = null;
    try {
      const parsed = JSON.parse(body) as {
        detail?: string | { error_code?: string; message?: string };
      };
      if (typeof parsed.detail === "string") {
        detail = parsed.detail;
        humanMessage = parsed.detail;
      } else if (parsed.detail && typeof parsed.detail === "object") {
        detail = parsed.detail;
        errorCode = parsed.detail.error_code ?? null;
        humanMessage = parsed.detail.message ?? null;
      }
    } catch {
      detail = body || undefined;
    }
    if (response.status >= 500) {
      throw new ApiError(
        response.status, errorCode,
        "The analysis request failed on the server. Check the server logs and try again.",
        detail,
      );
    }
    throw new ApiError(
      response.status,
      errorCode,
      humanMessage || body || `HTTP ${response.status}`,
      detail,
    );
  }
  if (response.status === 204) return undefined as T;
  const contentType = response.headers.get("content-type") ?? "";
  return contentType.includes("application/json") ? ((await response.json()) as T) : ((await response.text()) as T);
}

function buildApiUrl(path: string): string {
  return `${API_BASE_URL}${path}`;
}

function extractDownloadFilename(contentDisposition: string | null, fallback: string): string {
  if (!contentDisposition) return fallback;
  const utf8Match = contentDisposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1]);
    } catch {
      return utf8Match[1];
    }
  }
  const basicMatch = contentDisposition.match(/filename="?([^"]+)"?/i);
  return basicMatch?.[1] ? basicMatch[1] : fallback;
}

export type AuthUser = {
  user_id: string;
  username: string;
  display_name: string | null;
  email: string | null;
  is_admin: boolean;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
};

export type DfirCase = {
  id: string;
  name: string;
  description: string | null;
  status: "active" | "open" | "on_hold" | "closed" | "archived";
  priority: "low" | "medium" | "high" | "critical";
  tags: string[];
  case_notes: string | null;
  mode: "investigation" | "demo" | "training" | "validation";
  timezone: string | null;
  // Manual INVESTIGATE/REPORT workflow override, set via "Start
  // investigation" / "Generate report" (PATCH /cases/:caseId). UPLOAD/
  // PREPARE/ANALYZE stay automatic and never set this field.
  investigation_phase_override?: "investigating" | "report" | null;
  evidence_count: number;
  host_count: number;
  processing_summary: Record<string, number>;
  detections_count: number;
  findings_count: number;
  created_at: string;
  updated_at: string;
};

export type CaseListParams = {
  q?: string | null;
  status?: string | null;
  priority?: string | null;
  tag?: string | null;
  include_archived?: boolean;
  sort?: string | null;
};

export type Evidence = {
  id: string;
  /** False when the original file or folder is no longer on disk; null when there is no path to check. */
  source_available?: boolean | null;
  /** Evidence detail only, once progress is old: the ingest job in the queue ("started"/"queued") and its worker heartbeat. */
  worker_job_status?: string | null;
  worker_heartbeat_at?: string | null;
  case_id: string;
  original_filename: string;
  stored_path: string;
  original_path: string | null;
  storage_mode: "uploaded" | "mounted_path" | "shared_path" | "external_reference";
  is_external: boolean;
  copy_to_storage: boolean;
  evidence_type: string;
  sha256: string | null;
  size_bytes: number | null;
  mime_type?: string | null;
  detected_type?: string | null;
  provided_platform?: EvidencePlatform | string;
  detected_platform?: EvidencePlatform | string;
  effective_platform?: Exclude<EvidencePlatform, "auto"> | string;
  platform_profile?: EvidencePlatformProfile;
  disk_image?: DiskImage | null;
  uploaded_by_user_id?: string | null;
  uploaded_at?: string | null;
  first_seen_at?: string | null;
  last_processed_at?: string | null;
  integrity_status?: "unknown" | "verified" | "mismatch" | "missing_file" | "error" | string;
  integrity_checked_at?: string | null;
  notes?: string | null;
  file_count: number | null;
  ingest_status: string;
  display_status?: string | null;
  investigation_ready?: boolean;
  searchable_documents_count?: number;
  status_reason?: string | null;
  warning_count?: number;
  error_count?: number;
  provided_host?: string | null;
  detected_host: string | null;
  detected_user: string | null;
  host_id?: string | null;
  host_assignment_status?: string | null;
  host_assignment_method?: string | null;
  host_assignment_confidence?: string | null;
  host_assignment_reason?: string | null;
  host_assignment_updated_at?: string | null;
  host_assignment_updated_by?: string | null;
  source_tool: string | null;
  path_validation: Record<string, unknown>;
  ingest_source: Record<string, unknown>;
  metadata_json: Record<string, unknown>;
  error_log: Record<string, unknown>;
  created_at: string;
  processed_at: string | null;
};

export type EvidenceCustodyEvent = {
  id: string;
  evidence_id: string;
  event_type: string;
  actor_user_id: string | null;
  timestamp: string | null;
  summary: string;
  details_json: Record<string, unknown>;
};

export type EvidenceIntegrity = {
  evidence_id: string;
  case_id: string;
  sha256: string | null;
  size_bytes: number | null;
  integrity_status: string;
  integrity_checked_at: string | null;
  actual_sha256?: string | null;
  actual_size_bytes?: number | null;
};

export type ProcessingParserRun = {
  run_id?: string;
  parser: string;
  family: string;
  status: string;
  started_at?: string | null;
  finished_at?: string | null;
  duration?: number | null;
  artifacts: number;
  records?: number;
  error?: string | null;
};

export type ProcessingRun = {
  run_id: string;
  evidence_id?: string | null;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  duration: number | null;
  triggered_by: string;
  parser_family: string;
  parser_name: string;
  message: string | null;
  error_summary: string | null;
  error_details: Record<string, unknown>;
  artifact_count: number;
  parser_runs?: ProcessingParserRun[];
  warning_count?: number;
  failed_parser_count?: number;
};

export type ProcessingEvidenceItem = {
  evidence_id: string;
  case_id: string;
  filename: string;
  evidence_type: string;
  host: string | null;
  host_id?: string | null;
  uploaded_at: string | null;
  processing_status: string;
  last_run_status: string;
  last_run_started_at: string | null;
  last_run_finished_at: string | null;
  duration: number | null;
  parser_count: number;
  successful_parser_count: number;
  failed_parser_count: number;
  warning_count: number;
  artifact_count: number;
  last_error: string | null;
  runs: ProcessingRun[];
  parser_runs: ProcessingParserRun[];
  linux_artifacts?: Array<{ name: string; family: string; status: string; paths?: string[]; source_count?: number; records?: number }>;
  errors: Array<{ parser: string; summary: string | null; details: Record<string, unknown> }>;
  links: { evidence: string; artifacts: string; search: string; memory?: string | null };
};

export type CaseProcessingQueue = {
  case_id: string;
  summary: Record<string, number>;
  items: ProcessingEvidenceItem[];
};

export type MemoryEvidence = {
  id: string;
  case_id: string;
  original_filename: string;
  evidence_type: string;
  size_bytes: number;
  ingest_status: string;
  created_at: string;
  detected_host?: string | null;
  host_id?: string | null;
};

export type MemoryEvidenceReadiness = {
  exists: boolean;
  regular_file: boolean;
  // null until the memory worker has checked access itself.
  readable_by_memory_worker: boolean | null;
  size_matches: boolean;
  output_writable_by_memory_worker: boolean | null;
  access_verified?: boolean;
  worker_online: boolean;
  backend_ready: boolean;
  can_analyze: boolean;
  error_code: string | null;
  sanitized_message: string;
  symbols_required: boolean;
  symbol_identifier_present: boolean;
  acquisition_available: boolean;
  acquisition_status: string | null;
  can_analyze_offline: boolean;
  pending_request_id: string | null;
  detected_platform: string | null;
  platform_confidence: string | null;
  platform_readiness: string | null;
  platform_readiness_reason: string | null;
  eligible_capabilities: string[];
  ineligible_capabilities: Record<string, string>;
};

export type MemoryActiveRun = {
  id: string;
  profile: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number;
  plugin_count: number | null;
  plugins_completed: number | null;
  plugins_failed: number | null;
  evidence_id: string;
  case_id: string;
};

export type MemoryImageProbeResult = {
  evidence_id: string;
  case_id: string;
  requested_type: string;
  detected_type: string;
  detected_format: string;
  status: string;
  confidence: string;
  reason: string;
  requires_confirmation: boolean;
  can_analyze: boolean;
  probe_version: string;
  file_size: number;
  extension: string;
  operator_override: boolean;
};

export type MemoryImageConfirmResult = {
  evidence_id: string;
  case_id: string;
  status: string;
  operator_override: boolean;
  operator_override_reason: string | null;
  can_analyze: boolean;
};

export type MemoryFamilyState =
  | "ready"
  | "not_analyzed"
  | "completed"
  | "running"
  | "latest_attempt_failed"
  | "unavailable"
  | "historical_override"
  | "unknown_family"
  | "evidence_scope_required"
  | "analyzed_with_results"
  | "analyzed_empty"
  | "partial"
  | "failed"
  | "historical_override_invalid";

export type MemoryEvidenceTimelineItem = {
  id: string;
  timestamp: string;
  producer: "volatility" | "memprocfs" | string;
  kind: string;
  kind_label: string;
  event_type?: string | null;
  title?: string | null;
  summary?: string | null;
  pid?: number | null;
  process_name?: string | null;
  source?: string | null;
  run_id?: string | null;
};

export type MemoryEvidenceTimeline = {
  items: MemoryEvidenceTimelineItem[];
  next_cursor: string | null;
  page_size: number;
  order: "asc" | "desc";
  selected_kinds: string[];
  total: number;
  counts: Record<string, number>;
  kinds: { key: string; producer: string; label: string; default: boolean }[];
};

export type MemoryPowerShellLogItem = {
  id: string;
  timestamp: string;
  event_id?: number | null;
  channel?: string | null;
  pid?: number | null;
  command?: string | null;
  host_application?: string | null;
  script_block_id?: string | null;
  part?: string | null;
};

export type MemoryPowerShellLog = { items: MemoryPowerShellLogItem[]; total: number; page: number; page_size: number };

// The evidence's one saved MemProcFS scan (every Windows analysis reads it).
export type MemProcFSScanStatus = {
  evidence_id: string;
  exists: boolean;
  scanned_at: string | null;
  memprocfs_version: string | null;
  yara_rules: boolean;
  findevil: boolean | null;
  /** yara_rules_missing: YARA rules now enabled, not in this scan. legacy_inventory: made by an older version. */
  notices: string[];
  files: { path: string; size: number; tabular: boolean; source_path: string }[];
  total_bytes: number;
};

export type MemoryMemProcFSTable = {
  table: string;
  tables: { key: string; label: string; group: string; description: string; count: number }[];
  columns: { key: string; label: string }[];
  items: Record<string, string>[];
  total: number;
  hidden: number;
  page: number;
  page_size: number;
  run: { id: string; status?: string | null; completed_at?: string | null } | null;
  available: boolean;
};

// A family's records grouped by value, with how many processes have each.
export type MemoryStack = {
  family: string;
  field?: string;
  group_field?: string | null;
  order?: "rare" | "common";
  total_values: number;
  truncated: boolean;
  run_process_count: number;
  page: number;
  page_size: number;
  analysis_state?: string | null;
  items: Array<{ value: string; group: string | null; occurrences: number; process_count: number; process_names: string[] }>;
};

export type MemoryFindEvilProcess = {
  // Run-independent identity used as the EventMarking event id.
  triage_id: string;
  pid: number | null;
  process_name: string | null;
  indicator_count: number;
  priority_counts: { high: number; medium: number; low: number };
  top_priority: "high" | "medium" | "low" | null;
  indicator_types: Array<{ value: string; count: number }>;
  marking: { id: string; status: EventMarkingStatus; note: string | null } | null;
};

export type MemoryFindEvilProcesses = {
  case_id: string;
  evidence_id: string;
  active_run: { id: string } | null;
  analysis_state: string | null;
  marking_artifact_type: string;
  processes: MemoryFindEvilProcess[];
  /** AV_DETECT lines parsed and grouped by threat and target (Defender events still in memory). */
  antivirus_detections?: MemoryAntivirusDetection[];
};

export type LateralMovementEdge = {
  target_host: string;
  source_ip: string;
  /** Case hosts observed holding the source address; several means ambiguous. */
  source_hosts: string[];
  source_workstations: string[];
  workstation_hosts: string[];
  workstation_mismatch: boolean;
  source_ambiguous: boolean;
  user: string | null;
  domain: string | null;
  method: string;
  logon_type: string | null;
  successes: number;
  failures: number;
  first_seen: string | null;
  last_seen: string | null;
  routine_reason: string | null;
};

export type LateralMovementResponse = {
  case_id: string;
  edges: LateralMovementEdge[];
  addresses: Array<{ ip: string; hosts: string[]; ambiguous: boolean }>;
  truncated: boolean;
};

export type MemoryAntivirusDetection = {
  threat: string;
  engine: string | null;
  target_kind: string | null;
  target: string;
  first_seen: string;
  last_seen: string;
  sources: string[];
  records: number;
};

export type MemoryActiveResult = {
  case_id: string;
  evidence_id: string;
  artifact_family: string;
  active_run: MemoryActiveRun | null;
  latest_attempt: MemoryActiveRun | null;
  selection_reason: string;
  using_fallback: boolean;
  historical_override: boolean;
  total: number;
  items: unknown[];
  page: number;
  page_size: number;
  count_source: string | null;
  analysis_state: MemoryFamilyState;
  // Values of the requested facet_fields over the active run, with counts.
  facets?: Record<string, Array<{ value: string; count: number }>>;
  // Shell history only: where its commands were recovered from.
  source_facets?: Array<{ value: string; count: number }>;
};

export type MemoryCatalogueGateType =
  | "available"
  | "blocked_symbol_probe_required"
  | "blocked_symbols_missing"
  | "blocked_acquisition_pending"
  | "unavailable";

export type MemoryAnalysisCatalogueItem = {
  profile: string;
  // Windows runs on MemProcFS; Volatility only on the analyst's request.
  engine?: "memprocfs" | "volatility";
  memprocfs_plugins?: string[];
  volatility_only?: boolean;
  volatility_on_request?: boolean;
  volatility_extras?: string[];
  family: string;
  title: string;
  description: string;
  cost_label: string;
  est_duration_seconds: number;
  available: boolean;
  gate_type: MemoryCatalogueGateType;
  availability_reason: string | null;
  last_run: MemoryActiveRun | null;
  last_status: string | null;
  last_count: number;
  requires_windows_symbols?: boolean;
  can_run_without_symbols?: boolean;
  supported_os_families?: string[];
  // False when the profile has no plugin for the evidence's detected
  // platform (Handles on Linux): the analysis modal leaves it out.
  applies_to_platform?: boolean;
  detected_platform?: string;
  plugins?: string[];
  plugin_count?: number;
  available_plugin_count?: number;
  unavailable_plugins?: Array<{ plugin: string; state: string; reason: string }>;
};

export type MemoryAnalysisCatalogue = {
  case_id: string;
  evidence_id: string;
  items: MemoryAnalysisCatalogueItem[];
};

export type MemoryRunAllMode = "missing_or_failed" | "rerun_all";

export type MemoryRunAllPlan = {
  case_id: string;
  evidence_id: string;
  mode: MemoryRunAllMode;
  selected_profiles: string[];
  skipped_profiles: Array<{ profile: string; reason: string }>;
  excluded_profiles: Array<{ profile: string; reason: string }>;
};

export type MemoryAnalysisBatch = {
  id: string;
  case_id: string;
  evidence_id: string;
  mode: MemoryRunAllMode;
  status: "queued" | "running" | "completed" | "completed_with_errors" | "failed" | "cancelled";
  requested_profiles: string[];
  skipped_profiles: Array<{ profile: string; reason: string }>;
  current_profile: string | null;
  completed_profiles: string[];
  failed_profiles: string[];
  continue_on_failure: boolean;
  cancellation_requested: boolean;
  authorization_acknowledged: boolean;
  created_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  plan?: MemoryRunAllPlan;
  first_run_id?: string;
  run_ids?: string[];
  message?: string;
};

export type MemoryEvidenceLandingItem = {
  evidence_id: string;
  case_id: string;
  filename: string;
  detected_host: string | null;
  host_id?: string | null;
  size_bytes: number;
  created_at: string | null;
  processed_at: string | null;
  ingest_status: string | null;
  metadata: Record<string, unknown>;
  families: Array<{
    family: string;
    title: string;
    state: MemoryFamilyState;
    active_run: MemoryActiveRun | null;
    latest_attempt: MemoryActiveRun | null;
    selection_reason: string;
    using_fallback: boolean;
    historical_override: boolean;
    availability_reason: string | null;
  }>;
  run_count: number;
  latest_run_id: string | null;
  latest_run_status: string | null;
  detection_status?: string | null;
  detected_format?: string | null;
  detection_confidence?: string | null;
  detection_reason?: string | null;
  operator_override?: boolean;
  operator_override_reason?: string | null;
  operator_override_at?: string | null;
  probe_version?: string | null;
  probed_at?: string | null;
  can_analyze?: boolean;
  effective_platform?: string | null;
  detected_platform?: string | null;
  platform_capabilities?: Partial<EvidencePlatformCapabilities>;
};

export type MemoryEvidenceLanding = {
  case_id: string;
  items: MemoryEvidenceLandingItem[];
};

export type MemorySymbolCacheStatus = {
  mode: "offline_only" | "managed_download";
  managed_download_enabled: boolean;
  acquisition_enabled: boolean;
  network_isolation_ready: boolean;
  administrator_authorization_available: boolean;
  local_approval_enabled: boolean;
  pending_requests: number;
  awaiting_operator_approval: number;
  approved_pending: number;
  fetcher_online: boolean;
  total_bytes: number;
  configured_max_bytes: number;
  max_bytes: number;
  available_bytes: number;
  symbol_count: number;
  pdb_count: number;
  isf_count: number;
  active_requests: number;
  failed_requests: number;
  last_success_at: string | null;
  error_code: string | null;
  message: string;
};

export type MemorySymbolRequestCreateResponse = {
  request_id: string;
  status: string;
  source_category: string;
  pending_request_id: string;
  requirement_fingerprint: string;
  error_code: string | null;
  message: string;
};

export type MemorySymbolRequestStatus = {
  request_id: string;
  requirement_id: string;
  case_id: string | null;
  evidence_id: string | null;
  status: string;
  source_category: string;
  requirement_fingerprint: string;
  downloaded_bytes: number;
  redirect_count: number;
  error_code: string | null;
  sanitized_message: string | null;
  created_at: string;
  updated_at: string;
  approved_at: string | null;
  approval_expires_at: string | null;
  approval_consumed_at: string | null;
  queued_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  acquisition_id: string | null;
};

export type MemorySymbolRequirement = {
  pdb_name: string;
  pdb_guid: string;
  pdb_age: number;
  architecture: string;
};

export type MemorySymbolCacheMatch = {
  cache_status: "hit" | "miss";
  exact_match: boolean;
  required_identifier: string | null;
  cached_identifiers: string[];
  matched: {
    pdb_name: string;
    pdb_guid: string;
    pdb_age: number;
    architecture: string;
  } | null;
};

export type MemorySymbolReadiness = {
  evidence_id: string;
  state:
    | "unknown"
    | "probing"
    | "cached"
    | "missing"
    | "acquisition_required"
    | "acquisition_pending"
    | "acquiring"
    | "acquired"
    | "incompatible"
    | "unsupported"
    | "failed";
  requirement: MemorySymbolRequirement | null;
  cache: MemorySymbolCacheMatch | null;
  last_probe: string | null;
  last_acquisition: string | null;
  can_analyze_metadata: boolean;
  can_run_all: boolean;
  blocker: string | null;
  error_code: string | null;
  sanitized_message: string | null;
  acquisition_supported: boolean;
  pending_request_id: string | null;
  source: string | null;
  confidence: string | null;
  reconstructed_at: string | null;
};

export type MemorySymbolPreparationState =
  | "pending"
  | "queued"
  | "probing"
  | "acquiring"
  | "converting"
  | "verifying"
  | "ready"
  | "failed"
  | "cancelled"
  | "stale"
  | "blocked"
  | "blocked_symbols"
  | "dispatch_failed"
  | "platform_not_identified"
  | "platform_not_supported"
  // Legacy aliases kept for backwards compatibility with rows
  // written before the v1 reconciliation sprint.
  | "identified"
  | "cache_hit"
  | "acquisition_pending"
  | "isf_creation"
  | "requirement_unknown"
  | "acquisition_failed"
  | "unsupported"
  | "negative_cached";

export type MemorySymbolPreparationUIState = "ready" | "preparing" | "blocked" | "failed";

export type MemorySymbolAcquisitionSummary = {
  status: string | null;
  error_code: string | null;
  sanitized_message: string | null;
  identity_expected: {
    pdb_name: string;
    pdb_guid: string;
    pdb_age: number;
    architecture: string;
  } | null;
  identity_observed: {
    pdb_guid: string;
    pdb_age: number | null;
    architecture: string | null;
  } | null;
  started_at: string | null;
  completed_at: string | null;
};

export type MemorySymbolPreparation = {
  case_id: string;
  evidence_id: string;
  filename: string;
  ui_state: MemorySymbolPreparationUIState;
  preparation_state: MemorySymbolPreparationState;
  // v1 reconciliation: persisted_state is what is stored on disk;
  // effective_state is what the analyst should see (derived from
  // facts like a successful metadata_only run).
  persisted_state: MemorySymbolPreparationState | null;
  effective_state: MemorySymbolPreparationState | null;
  reconciled: boolean;
  source_of_truth: string | null;
  reconciled_at: string | null;
  preparation_id: string | null;
  stale: boolean;
  stale_reason: string | null;
  task_alive: boolean;
  requirement: MemorySymbolRequirement | null;
  cache_status: "hit" | "miss" | "negative" | "unknown";
  exact_match: boolean;
  pending_request_id: string | null;
  blocker: string | null;
  sanitized_message: string | null;
  can_analyze_metadata: boolean;
  can_run_all: boolean;
  progress_label: string;
  progress_percent: number;
  pending_intent_kind: "single_profile" | "run_all" | null;
  link_source: string | null;
  content_reused_by_hash: boolean;
  native_compatible?: boolean;
  native_compatibility_reason?: string | null;
  // Latest acquisition summary surfaced by the canonical preparation
  // endpoint.  The card uses the ``error_code`` to render the
  // structured failure panel and the ``identity_expected`` /
  // ``identity_observed`` payloads to show the analyst exactly
  // what the symbol server returned.
  acquisition?: MemorySymbolAcquisitionSummary;
  // Top-level error code propagated from the latest acquisition.
  // The card surfaces this to drive the identity-mismatch title.
  error_code?: string | null;
};

// Memory Evidence Preparation (backend: app.services.memory.preparation,
// Phase 1/2). This is DELIBERATELY a different type from
// MemorySymbolPreparation above: that one drives the async,
// persisted Windows/Linux symbol-acquisition pipeline (queued ->
// probing -> ... -> ready) rendered by MemoryPreparationCard.tsx.
// MemoryEvidencePreparation is a read-only, platform-agnostic
// snapshot ({@link api.getMemoryEvidencePreparation}) with no
// retry/upload/acquisition actions -- see MemoryEvidencePreparationCard.tsx.
// The similar naming is a known, documented risk (see the Phase 1/2
// technical reports), not an accidental duplicate.
export type MemoryPreparationReadiness = "inspecting" | "ready" | "symbols_required" | "awaiting_user" | "blocked" | "failed";

// vmware_companion_* fields (Phase 2) are purely informational -- see the
// backend dataclass's docstring (app/services/memory/preparation/models.py):
// nothing here can ever change can_start_analysis from true to false.
export type MemoryEvidencePreparation = {
  evidence_id: string;
  platform: string;
  architecture: string;
  readiness: MemoryPreparationReadiness;
  requires_symbols: boolean;
  can_start_analysis: boolean;
  human_message: string;
  has_vmware_companion: boolean;
  vmware_companion_id: string | null;
  vmware_companion_type: string | null;
  vmware_companion_filename: string | null;
  vmware_companion_sha256: string | null;
  vmware_companion_size_bytes: number | null;
  vmware_companion_recommended: boolean;
  vmware_companion_warning: string | null;
  // Zero-result warning (Phase 2): the most recent plugin run's
  // VMWARE_METADATA_MAY_BE_REQUIRED warning, if any. Surfaces "Completed
  // with warning" without waiting for a family-results endpoint that, for
  // the "processes" family specifically, cannot represent a genuinely
  // empty result today (see the backend's _zero_result_warning_fields
  // docstring).
  zero_result_warning_code: string | null;
  zero_result_warning_message: string | null;
  zero_result_warning_plugin: string | null;
  // What analysis can produce for the detected platform (backend
  // capability_registry.platform_result_views); null when the platform is
  // unknown. The memory page hides the views no plugin can fill.
  result_views?: MemoryPlatformResultViews | null;
  // Whether this deployment accepts Linux symbol uploads.
  linux_symbol_upload_enabled?: boolean;
};

export type MemoryPlatformResultViews = {
  presentation_families: string[];
  frameworks: string[];
};

// VMware companion files (backend: app.api.routes_evidence_companions /
// app.services.memory.companion_files, Phase 1). At most one active
// companion per evidence -- uploading another (of the same or a
// different type) replaces it; the backend guarantees this, the
// frontend never deletes-then-creates.
export type VmwareCompanionType = "vmware_vmsn" | "vmware_vmss";

export type EvidenceCompanionFile = {
  id: string;
  case_id: string;
  evidence_id: string;
  companion_type: VmwareCompanionType;
  original_filename: string;
  internal_filename: string;
  sha256: string;
  size_bytes: number;
  source_method: string;
  uploaded_by_user_id: string | null;
  created_at: string;
  updated_at: string;
};

// Memory Evidence Preparation, Phase 3 -- evidence-scoped Linux ISF
// validation. Backed by app.services.memory.linux_symbol_evidence via
// POST .../linux-symbols/validate and GET .../linux-symbols/requirement.
// Deliberately separate from MemorySymbolRequirement/MemoryRecoveryResult
// above -- those are the Windows PDB-requirement-scoped admin recovery
// types; this is Linux-only and requires no admin role.
export type LinuxSymbolIdentity = {
  architecture: string | null;
  kernel_release: string | null;
  banner: string | null;
  build_id: string | null;
};

// "queued"/"validating" are non-terminal -- keep polling. The other four
// are terminal (see LinuxSymbolUploadPanel.tsx's refetchInterval).
export type LinuxSymbolValidationStatus = "queued" | "validating" | "valid" | "invalid" | "unsupported" | "validation_failed";

export type LinuxSymbolValidationEnqueueResult = {
  validation_id: string;
  status: LinuxSymbolValidationStatus;
};

export type LinuxSymbolValidationResult = {
  status: LinuxSymbolValidationStatus;
  expected_identity: LinuxSymbolIdentity | null;
  detected_identity: LinuxSymbolIdentity | null;
  compatible: boolean;
  reason: string;
  cached: boolean;
  cache_key: string | null;
};

export type LinuxSymbolRequirement = {
  expected_identity: LinuxSymbolIdentity | null;
};

export type NativeProbeStatus = {
  probe_id: string | null;
  status: "never_run" | "queued" | "running" | "compatible" | "incompatible" | "failed" | "timeout";
  plugin?: string;
  vol_version?: string;
  exit_code?: number;
  output_row_count?: number;
  structural_validation?: Record<string, unknown>;
  sanitized_error?: string;
  started_at?: string;
  completed_at?: string;
  compatible?: boolean;
  compatibility_details?: Record<string, unknown>;
};

// Exact Symbol Recovery Sources v1 — types

export type MemoryRecoverySourceType =
  | "microsoft_public"
  | "corporate_symbol_server"
  | "manual_pdb_import"
  | "manual_isf_import"
  | "offline_symbol_package";

export type MemoryRecoverySourceRead = {
  id: string;
  source_type: MemoryRecoverySourceType;
  name: string;
  enabled: boolean;
  priority: number;
  host: string | null;
  port: number | null;
  path_prefix: string | null;
  tls_required: boolean;
  credential_secret_name: string | null;
  configured_by: string;
  note: string | null;
};

export type MemoryRecoverySourceCreate = {
  source_type: MemoryRecoverySourceType;
  name: string;
  enabled?: boolean;
  priority?: number;
  host?: string;
  port?: number;
  path_prefix?: string;
  tls_required?: boolean;
  credential_secret_name?: string;
  note?: string;
};

export type MemoryRecoverySourceUpdate = {
  enabled?: boolean;
  priority?: number;
  note?: string;
};

export type MemoryRecoveryAttempt = {
  id: string;
  source_type: string;
  source_category?: string | null;
  source_plugin_or_parser?: string | null;
  evidence_name?: string | null;
  run_id?: string | null;
  process_entity_id?: string | null;
  navigation_target?: Record<string, unknown> | null;
  raw_reference?: Record<string, unknown> | null;
  source_label: string;
  status: string;
  error_code: string | null;
  sanitized_message: string | null;
  created_at: string;
};

export type MemoryRecoveryResult = {
  status:
    | "ready"
    | "exact_symbol_not_found"
    | "identity_mismatch"
    | "source_unavailable"
    | "validation_failed"
    | "import_rejected"
    | "configuration_required";
  requirement_id: string;
  attempts: Array<{
    source_type: string;
    source_label: string;
    status: string;
    error_code?: string;
    sanitized_message?: string;
  }>;
  cached_symbol_id: string | null;
  error_code: string | null;
  sanitized_message: string | null;
  identity_expected: Record<string, unknown> | null;
  identity_observed: Record<string, unknown> | null;
};

export type MemoryRunWhenReadyRequest = {
  kind: "single_profile" | "run_all";
  profile?: string;
  mode?: string;
  requested_profiles?: string[];
};

export type MemoryRunWhenReadyResponse = {
  case_id: string;
  evidence_id: string;
  pending_id: string;
  kind: string;
  profile: string | null;
  mode: string;
  requested_profiles: string[];
  status: string;
};

export type VolatilityViewStatus = {
  evidence_id: string;
  /** Volatility could not read this image, not even with MemProcFS's page-table base. */
  needed: boolean;
  /** The page-table base Volatility reads the image with, when its own scan found none. */
  layer: { page_map_offset: string; source: string } | null;
  /** A crash-dump copy an earlier version made, still taking space. */
  status: "none" | "created" | "removing";
  bytes: number | null;
  message: string | null;
  updated_at: string | null;
};

export type MemorySymbolProbeResult = {
  evidence_id: string;
  status: string;
  requirement: MemorySymbolRequirement | null;
  probable_os: string | null;
  layer: string | null;
  confidence: string;
  failure_reason: string | null;
  error_code: string | null;
  sanitized_message: string | null;
  duration_ms: number;
};

export type MemorySymbolAcquireResponse = {
  request_id: string | null;
  status: string;
  symbol_mode: string;
  source: string;
  error_code: string | null;
  message: string;
};

export type MemorySymbolBlockedAcquireResponse = {
  request_id: string | null;
  acquisition_id: string | null;
  requirement_id: string | null;
  cached_symbol_id: string | null;
  state: string;
  queue: string;
  task_id: string | null;
  task_alive: boolean;
  retryable: boolean;
  source_category: string;
  pdb_name: string | null;
  pdb_guid: string | null;
  pdb_age: number | null;
  architecture: string | null;
  symbol_key: string | null;
  message: string;
  error_code: string | null;
};

export type MemoryScanRun = {
  id: string;
  case_id: string;
  evidence_id: string;
  backend: string | null;
  profile: string;
  status: string;
  requested_plugin_count: number;
  plugin_count: number;
  plugins_completed: number;
  plugins_failed: number;
  plugins_skipped: number;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  output_dir: string | null;
  metadata_json: Record<string, unknown>;
  error_log: Record<string, unknown>;
  backend_version: string | null;
  worker_task_id: string | null;
  cancellation_requested: boolean;
  created_at: string;
};

export type MemoryPluginRun = {
  id: string;
  memory_scan_run_id: string;
  case_id: string;
  evidence_id: string;
  plugin: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  row_count: number;
  output_relative_path: string | null;
  output_sha256: string | null;
  output_size: number | null;
  error_code: string | null;
  error_message: string | null;
  warning_code: string | null;
  warning_message: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
};

export type MemoryRunDetail = MemoryScanRun & {
  plugin_runs: MemoryPluginRun[];
};

export type MemoryFileExtractionResult = {
  offset: number | null;
  cache_type: string | null;
  original_filename: string | null;
  output_filename: string;
  output_relative_path: string;
  sha256: string;
  size_bytes: number;
};

export type MemoryFileExtraction = {
  id: string;
  case_id: string;
  evidence_id: string;
  requested_path: string;
  status: "queued" | "running" | "completed" | "failed" | "not_found" | "cancelled";
  filescan_matches: Array<{ offset: number | null; name: string | null }>;
  results: MemoryFileExtractionResult[];
  error_code: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string | null;
};

export type MemorySystemInfo = {
  case_id: string;
  evidence_id: string;
  memory_run_id: string;
  memory_plugin_run_id: string;
  source_layer: "memory";
  memory_artifact_type: "memory_system_info";
  backend: string;
  plugin: string;
  host: Record<string, unknown>;
  os: Record<string, unknown>;
  memory: Record<string, unknown>;
  parsed_at: string;
  raw: Record<string, unknown>;
};

export type MemoryProcess = {
  document_id?: string | null;
  case_id: string;
  evidence_id: string;
  memory_run_id: string;
  source_layer: "memory";
  memory_artifact_type: "memory_process";
  backend: string;
  plugins: string[];
  process: Record<string, unknown>;
  memory: Record<string, unknown>;
  visibility: Record<string, unknown>;
  state: Record<string, unknown>;
  parsed_at: string;
  raw: Record<string, unknown>;
  warnings: string[];
};

export type MemoryProcessList = {
  items: MemoryProcess[];
  total: number;
  page: number;
  page_size: number;
  plugin_facets?: Array<{ value: string; count: number }> | null;
};

export type MemoryProcessTree = {
  run_id: string;
  nodes: MemoryProcess[];
  edges: Array<Record<string, unknown>>;
  orphan_count: number;
  root_count: number;
  warnings: string[];
  source_plugins: string[];
  total_process_count: number;
};

export type MemoryProcessEntity = {
  document_id?: string | null;
  document_type: "memory_process_entity";
  case_id: string;
  evidence_id: string;
  scan_run_id: string;
  host_id?: string | null;
  process_entity_id: string;
  process: {
    pid: number;
    ppid?: number | null;
    name?: string | null;
    executable_name?: string | null;
    command_line?: string | null;
    create_time?: string | null;
    exit_time?: string | null;
    session_id?: number | null;
    wow64?: boolean | null;
  };
  visibility: {
    listed?: boolean;
    scan_only?: boolean;
    terminated?: boolean;
    unknown?: boolean;
    hidden_candidate?: boolean;
  };
  sources: string[];
  source_plugins: string[];
  observation_count: number;
  observation_summary: {
    has_pslist?: boolean;
    has_psscan?: boolean;
    has_pstree?: boolean;
    has_cmdline?: boolean;
  };
  confidence: "low" | "medium" | "high";
  first_seen_run_id?: string | null;
  latest_run_id?: string | null;
  findings: string[];
  findings_summary: string[];
  normalization_version: string;
  materialized_from_run_id?: string | null;
  parent_entity_id?: string | null;
  child_count: number;
  tree: {
    is_root?: boolean;
    is_orphan?: boolean;
    is_unknown_parent?: boolean;
    is_cycle?: boolean;
    is_self_parent?: boolean;
    is_pid_zero?: boolean;
  };
  indexed_at?: string | null;
};

export type MemoryProcessEntityList = {
  items: MemoryProcessEntity[];
  total: number;
  page: number;
  page_size: number;
  selected_run?: string | null;
  normalization_version: string;
  total_observations: number;
  facets: Record<string, unknown>;
};

export type MemoryProcessObservation = {
  document_id?: string | null;
  document_type: "memory_process_observation";
  case_id: string;
  evidence_id: string;
  scan_run_id: string;
  process_entity_id: string;
  plugin_run_id?: string | null;
  plugin_name: string;
  source_record_id?: string | null;
  observed: {
    pid: number;
    ppid?: number | null;
    name?: string | null;
    command_line?: string | null;
    create_time?: string | null;
    exit_time?: string | null;
  };
  raw_status: string;
  source_fields: Record<string, unknown>;
  confidence: "low" | "medium" | "high";
  indexed_at?: string | null;
};

export type MemoryProcessEntityDetail = {
  entity: MemoryProcessEntity;
  observations: MemoryProcessObservation[];
  parent: MemoryProcessEntity | null;
  children: MemoryProcessEntity[];
  tree_path: string[];
  alternate_command_lines: string[];
  findings: string[];
  source_record_refs: string[];
};

export type MemoryProcessTreeEntity = {
  run_id: string;
  roots: Array<{
    process_entity_id: string;
    pid: number;
    name?: string | null;
    command_line?: string | null;
    sources: string[];
    visibility: Record<string, boolean>;
    findings: string[];
    confidence?: string;
    create_time?: string | null;
    exit_time?: string | null;
    tree?: Record<string, boolean>;
  }>;
  orphans: Array<{
    process_entity_id: string;
    pid: number;
    name?: string | null;
    command_line?: string | null;
    sources: string[];
    visibility: Record<string, boolean>;
    findings: string[];
    confidence?: string;
    create_time?: string | null;
    exit_time?: string | null;
    tree?: Record<string, boolean>;
  }>;
  top_level_nodes: Array<Record<string, unknown>>;
  nodes: Array<{
    process_entity_id: string;
    pid: number;
    ppid?: number | null;
    name?: string | null;
    command_line?: string | null;
    sources: string[];
    visibility: Record<string, boolean>;
    findings: string[];
    child_count: number;
    confidence?: string;
    create_time?: string | null;
    exit_time?: string | null;
    tree?: Record<string, boolean>;
    truncated?: boolean;
    omitted_children?: number;
    children: Array<Record<string, unknown>>;
  }>;
  edges: Array<Record<string, unknown>>;
  metrics: {
    total_nodes: number;
    roots: number;
    orphans: number;
    unknown_parent: number;
    cycles: number;
    self_parent: number;
    hidden_candidates: number;
    scan_only: number;
    terminated: number;
    pid_zero_count: number;
    pid_4_count: number;
    case_roots?: number;
    current_view_roots?: number;
    visible_processes?: number;
    context_ancestors?: number;
    collapsed_branches?: number;
    processes_not_loaded?: number;
    visible_nodes?: number;
    search_results?: string[];
  };
  total_entities: number;
  omitted_count: number;
  truncation_reason: string | null;
  search_results?: string[];
  exact_match_ids?: string[];
  selected_entity_id?: string | null;
  topology_source?: string | null;
  truncation?: Record<string, unknown>;
};

export type MemoryRenormalizeSummary = {
  case_id: string;
  evidence_id: string;
  run_id: string;
  source_documents: number;
  candidate_entities: number;
  observation_count: number;
  duplicate_groups_collapsed: number;
  invalid_records: number;
  ambiguous_pid_groups: number;
  expected_edges: number;
  tree_metrics: {
    total_nodes: number;
    roots: number;
    orphans: number;
    unknown_parent: number;
    cycles: number;
    self_parent: number;
    hidden_candidates: number;
    scan_only: number;
    terminated: number;
    pid_zero_count: number;
    pid_4_count: number;
  };
  normalization_version: string;
  materialization_status: "pending" | "applied" | "dry_run";
};

export type MemoryRunOption = {
  run_id: string;
  profile: string;
  status: string;
  created_at: string;
  completed_at: string | null;
  plugin_count: number;
  plugins_completed: number;
  plugins_failed: number;
  selected: boolean;
};

export type MemoryRunSelector = {
  runs: MemoryRunOption[];
  default_run_id: string | null;
  combined_historical_available: boolean;
};

export type MemoryOverview = {
  case_id: string;
  memory_analysis_enabled: boolean;
  memory_process_profile_enabled: boolean;
  has_memory_evidence: boolean;
  has_memory_results: boolean;
  has_disk_events: boolean;
  mode: "empty" | "disk_only" | "memory_only" | "hybrid";
  evidences: MemoryEvidence[];
  runs: MemoryScanRun[];
  message: string;
};

export type MemoryStartScanResponse = {
  accepted: boolean;
  evidence_id: string;
  run_id: string | null;
  status: string;
  message: string;
  run: MemoryScanRun | null;
};

export type MemoryBackendStatus = {
  backend: string;
  display_name: string;
  configured: boolean;
  executable_found: boolean;
  execution_allowed: boolean;
  available: boolean;
  ready: boolean;
  execution_mode?: string | null;
  dedicated_worker_required?: boolean;
  dedicated_worker_online?: boolean;
  queue?: string | null;
  queue_reachable?: boolean;
  backend_available?: boolean | null;
  backend_version?: string | null;
  supported_profiles?: string[];
  supported_plugins?: string[];
  symbol_network_enabled?: boolean | null;
  version: string | null;
  command_display: string | null;
  status: "disabled" | "not_configured" | "blocked" | "not_found" | "available" | "check_failed";
  message: string;
  checked_at: string;
  error_code: string | null;
};

export type MemoryBackendOverview = {
  memory_analysis_enabled: boolean;
  external_execution_allowed: boolean;
  backends: MemoryBackendStatus[];
  preferred_backend: string | null;
  ready_backend_count: number;
  message: string;
};

export type MemoryUploadReadiness = {
  case_id: string;
  upload_enabled: boolean;
  max_upload_bytes: number;
  max_upload_display: string;
  recommended_chunk_size_bytes: number;
  direct_threshold_bytes: number;
  selected_upload_mode: "direct" | "resumable" | null;
  default_concurrency: number;
  resumable: boolean;
  max_parallel_chunks: number;
  case_quota_bytes: number;
  case_quota_remaining_bytes: number;
  allowed_extensions: string[];
  staging_available_bytes: number;
  canonical_storage_available_bytes: number;
  memory_output_available_bytes: number;
  recommended_max_upload_bytes: number;
  required_capacity_bytes: number;
  can_accept_selected_size: boolean;
  finalization_strategy: "atomic_move" | "staged_copy" | null;
  analysis_enabled: boolean;
  dedicated_worker_online: boolean;
  backend_ready: boolean;
  message: string;
};

export type MemoryUploadStatus = {
  upload_id: string;
  case_id?: string;
  evidence_id: string | null;
  status: "created" | "validating" | "uploading" | "verifying" | "finalizing" | "completed" | "failed" | "cancelled" | "expired" | "stale" | "inconsistent";
  stage?: string | null;
  registration_state?: string | null;
  registration_attempts?: number;
  canonical_preserved?: boolean;
  bytes_received: number;
  expected_bytes: number;
  expected_sha256?: string | null;
  chunk_size_bytes?: number;
  total_chunks?: number;
  received_chunk_count?: number;
  received_chunks?: number[];
  missing_chunks?: number[];
  progress_percent?: number;
  upload_mode?: "direct" | "resumable";
  default_concurrency?: number;
  max_concurrency?: number;
  active_chunks?: number[];
  fallback_to_sequential?: boolean;
  filename?: string;
  extension?: string;
  created_at?: string;
  updated_at: string;
  last_heartbeat?: string;
  expires_at?: string | null;
  finalized_at?: string | null;
  stale_after_seconds?: number;
  stale?: boolean;
  integrity_status?: string | null;
  resumable?: boolean;
  repairable?: boolean;
  cancellable?: boolean;
  is_active?: boolean;
  failure_code: string | null;
  failure_message?: string | null;
  duplicate?: { existing_evidence_id?: string; existing_filename?: string | null };
  last_registration_error_code?: string | null;
  last_registration_error_class?: string | null;
  message: string;
  retryable: boolean;
};

export type MemoryUploadSessionCreateRequest = {
  filename: string;
  expected_size_bytes: number;
  provided_host: string;
  authorization_acknowledged: boolean;
  expected_sha256?: string;
  upload_mode?: "direct" | "resumable";
  file_fingerprint?: string;
};

export type ProblematicArtifact = {
  artifact_id: string | null;
  name: string;
  source_path: string;
  artifact_type: string;
  parser: string;
  status: string;
  original_status?: string;
  effective_status?: string;
  effective_resolution?: string | null;
  records_read: number;
  records_indexed: number;
  effective_records_read?: number;
  effective_records_indexed?: number;
  bulk_batches: number;
  error_type?: string | null;
  error_message?: string | null;
  timeout_seconds?: number;
  partial_data_indexed: boolean;
  data_loss_expected: boolean;
  historical_data_loss_expected?: boolean;
  current_data_loss_expected?: boolean;
  retryable: boolean;
  suggested_retry_mode?: string | null;
  suggested_primary_action?: string | null;
  importance: string;
  importance_reasons: string[];
  retry_history?: Array<Record<string, unknown>>;
  latest_retry?: Record<string, unknown> | null;
  health_summary?: string;
  loss_summary?: string;
  deep_retry_history?: Array<Record<string, unknown>>;
  health_check?: Record<string, unknown> | null;
  latest_health_check?: Record<string, unknown> | null;
  recovered?: boolean;
  recovered_records?: number;
  accepted_warning?: boolean;
  accepted_at?: string | null;
  accepted_reason?: string | null;
};

export type EvtxHealthCheckResult = {
  artifact_id: string | null;
  artifact_key?: string | null;
  filename: string;
  exists: boolean;
  resolved_path?: string | null;
  size_bytes?: number | null;
  evtx_header_valid?: boolean;
  records_seen?: number;
  first_record_ok?: boolean;
  last_record_ok?: boolean;
  parse_errors?: number;
  timed_out?: boolean;
  corrupt_header?: boolean;
  truncated_file?: boolean;
  diagnosis: string;
  likely_corrupt: boolean;
  retry_recommended: boolean;
  suggested_retry_mode?: string | null;
  health_check_at?: string | null;
};

export type ProblematicArtifactsResponse = {
  evidence_id: string;
  summary: {
    problematic_count: number;
    parsed_with_warning: number;
    partially_parsed: number;
    failed: number;
    skipped_empty?: number;
    retryable: number;
    indexed_with_warning: number;
    recovered_count: number;
    unresolved_count: number;
    data_loss_expected_count: number;
    source_missing_but_indexed: number;
  };
  items: ProblematicArtifact[];
};

export type ProblematicRetryCandidatesResponse = {
  evidence_id: string;
  summary: ProblematicArtifactsResponse["summary"];
  retry_candidates: ProblematicArtifact[];
  retry_candidate_count: number;
  artifact_ids: string[];
  affected_families: Record<string, number>;
  excluded: {
    skipped_empty: number;
    warnings_fully_indexed: number;
    other_non_retryable: number;
  };
};

export type LongTailArtifact = {
  artifact_id: string | null;
  name?: string | null;
  artifact?: string | null;
  source_path?: string | null;
  artifact_type?: string | null;
  parser?: string | null;
  status: string;
  long_tail_state: string;
  importance: string;
  importance_reasons: string[];
  records_read: number;
  records_indexed: number;
  elapsed_seconds: number;
  no_progress_seconds: number;
  partial_coverage_warning: boolean;
  data_loss_expected: boolean;
  retryable: boolean;
  suggested_retry_mode?: string | null;
  defer_recommended?: boolean;
  hard_timeout_recommended?: boolean;
  defer_requested?: boolean;
  defer_request?: Record<string, unknown> | null;
};

export type LongTailArtifactsResponse = {
  evidence_id: string;
  run_id?: string | null;
  summary: {
    tail_artifacts_total: number;
    running_count: number;
    queued_count: number;
    deferred_count: number;
    stalled_count: number;
    high_value_count: number;
    partial_indexed_count: number;
    queued_artifacts: number;
  };
  items: LongTailArtifact[];
};

export type EvidenceRun = {
  run_id: string;
  run_type: string;
  mode?: string | null;
  status: string;
  phase?: string | null;
  progress?: number | null;
  current_artifact?: string | null;
  current_artifact_source?: string | null;
  artifact_progress?: string | null;
  artifacts_total?: number | null;
  artifacts_done?: number | null;
  artifacts_failed?: number | null;
  records_read?: number | null;
  records_indexed?: number | null;
  events_indexed?: number | null;
  records_per_sec?: number | null;
  tail_artifacts_total?: number | null;
  tail_artifacts_running?: number | null;
  tail_artifacts_queued?: number | null;
  tail_artifacts_completed?: number | null;
  tail_artifacts_failed?: number | null;
  tail_records_read?: number | null;
  tail_records_indexed?: number | null;
  tail_last_progress_at?: string | null;
  tail_records_per_sec?: number | null;
  tail_current_artifacts?: Array<Record<string, unknown>>;
  tail_slowest_artifacts?: Array<Record<string, unknown>>;
  tail_elapsed_seconds?: number | null;
  heartbeat_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  elapsed_seconds?: number | null;
  last_error?: string | null;
  warnings?: unknown[];
  selected_by_artifact_type?: Record<string, number>;
  selected_by_parser?: Record<string, number>;
  parsed_by_artifact_type?: Record<string, number>;
  failed_artifacts_count?: number | null;
  retry_candidates_count?: number | null;
  retry_of_artifact_ids?: string[];
  artifact_ids?: string[];
  recovered_count?: number | null;
  still_failed_count?: number | null;
  skipped_count?: number | null;
  final_message?: string | null;
  retry_profile?: Record<string, unknown>;
  items?: Array<Record<string, unknown>>;
};

export type EvidenceRunQueuedResponse = {
  accepted: boolean;
  evidence_id: string;
  run_id: string;
  status: string;
  mode: string;
};

export type EvidenceIndexingStep = {
  id: string;
  name: string;
  category: string;
  status: string;
  reason: string;
  heavy?: boolean;
  endpoint?: string | null;
  run_id?: string | null;
};

export type EvidenceIndexingPlan = {
  profile: "recommended" | "fast" | "advanced_custom";
  label: string;
  primary_cta: string;
  subcopy: string;
  steps: EvidenceIndexingStep[];
  excluded: Array<{ name: string; reason: string }>;
  runnable_steps: EvidenceIndexingStep[];
  active: boolean;
  active_job?: { step?: string; run_id?: string; status?: string } | null;
  state?: "planned_not_started" | "active" | "ready" | string;
  status_reason?: string;
  requires_user_action?: boolean;
  supported_candidate_count?: number;
  can_run: boolean;
};

export type EvidenceIndexingPlanRunResponse = {
  accepted: boolean;
  evidence_id: string;
  profile: string;
  run_id: string;
  status: string;
  queued_jobs: Array<{ step_id: string; run_id: string; status: string }>;
  plan: {
    run_id: string;
    profile: string;
    status: string;
    steps: EvidenceIndexingStep[];
    excluded: Array<{ name: string; reason: string }>;
    queued_jobs: Array<{ step_id: string; run_id: string; status: string }>;
  };
};

export type EvidenceBenchmark = {
  benchmark_id: string;
  evidence_id: string;
  case_id: string;
  run_id?: string | null;
  label?: string | null;
  notes?: string | null;
  mode: string;
  profile: string;
  status: string;
  requested_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  phase?: string | null;
  current_action?: string | null;
  current_selected_path?: string | null;
  last_progress_at?: string | null;
  last_progress_seconds_ago?: number | null;
  current_phase_stalled?: boolean | null;
  stalled_phase_warning?: string | null;
  effective_parallelism?: number | null;
  effective_cpu_count?: number | null;
  memory_limit_source?: string | null;
  source_evidence_name?: string | null;
  total_duration_seconds?: number | null;
  time_to_first_artifact_ready?: number | null;
  time_to_first_parse_start?: number | null;
  time_to_first_event_indexed?: number | null;
  records_read?: number | null;
  records_indexed?: number | null;
  events_indexed?: number | null;
  artifacts_total?: number | null;
  selected_total?: number | null;
  artifacts_completed?: number | null;
  artifacts_failed?: number | null;
  artifacts_created_for_run?: number | null;
  artifacts_processed_for_run?: number | null;
  artifacts_failed_for_run?: number | null;
  problematic_count?: number | null;
  records_per_sec?: number | null;
  events_per_sec?: number | null;
  artifacts_per_sec?: number | null;
  metadata_opensearch_delta?: number | null;
  phase_timings?: Array<Record<string, unknown>>;
  resource_samples?: Array<Record<string, unknown>>;
  by_parser?: Record<string, Record<string, unknown>>;
  bottleneck_report?: {
    bottleneck?: string;
    confidence?: string;
    reasons?: string[];
    recommendations?: string[];
  };
  benchmark_options?: Record<string, unknown>;
  autopilot_enabled?: boolean | null;
  attempts?: Array<Record<string, unknown>>;
  current_attempt?: number | null;
  watchdog_status?: string | null;
  last_watchdog_check_at?: string | null;
  watchdog_actions?: Array<Record<string, unknown>>;
  final_recommendation?: string | null;
};

export type EvidenceBenchmarkQueuedResponse = {
  accepted: boolean;
  benchmark_id: string;
  evidence_id: string;
  run_id: string;
  status: string;
  mode: string;
  profile: string;
};

export type OnDemandModule = {
  id: string;
  label: string;
  group: string;
  module_category?: "on_demand_stable" | "advanced" | "disabled" | "legacy" | string;
  status: "available" | "beta" | "advanced" | "disabled";
  badge?: string | null;
  disabled_reason?: string | null;
  requires: string[];
  risk_level?: "low" | "medium" | "high" | string;
  auto_runs?: boolean;
  visible_in_core?: boolean;
  visible_in_advanced?: boolean;
  route?: string | null;
  case_route?: string | null;
  evidence_route?: string | null;
  description?: string | null;
  warning?: string | null;
};

export type OnDemandModulesResponse = {
  evidence_id: string;
  case_id: string;
  core_flow: {
    recommended_ingest_mode: IngestMode;
    steps: string[];
  };
  modules: Record<string, OnDemandModule>;
};

export type CaseContextHostSummary = {
  id: string;
  canonical_name: string;
  display_name: string;
  confidence: string;
  source: string;
  event_count: number;
  evidence_count: number;
  findings_count: number;
  high_risk_count: number;
  aliases: string[];
  alias_rows: Array<{
    id: string;
    alias: string;
    normalized_alias: string;
    is_primary: boolean;
    event_count: number;
    first_seen?: string | null;
    last_seen?: string | null;
  }>;
  all_names: string[];
  alias_count: number;
  first_seen?: string | null;
  last_seen?: string | null;
};

export type CaseContextEvidenceSummary = {
  id: string;
  name: string;
  status: string;
  storage_mode: Evidence["storage_mode"];
  is_external: boolean;
  events_indexed: number;
  parser_errors: number;
  host_id?: string | null;
  detected_host: string | null;
};

export type CaseNextAction = {
  id: string;
  label: string;
  href: string;
  priority: "primary" | "secondary" | string;
  enabled: boolean;
  reason?: string;
};

export type CaseContextResponse = {
  case: DfirCase;
  hosts: CaseContextHostSummary[];
  host_candidates?: Array<Record<string, unknown>>;
  rejected_host_candidates?: Array<Record<string, unknown>>;
  evidences: CaseContextEvidenceSummary[];
  summary: {
    events_indexed: number;
    findings_total: number;
    findings_high: number;
    parser_errors: number;
    warnings: string[];
    investigation_state?: {
      state: "empty_case" | "evidence_uploaded_not_indexed" | "indexing_in_progress" | "investigation_ready" | "investigation_in_progress" | "report_ready" | string;
      evidence_count: number;
      investigation_ready_evidence_count: number;
      indexed_docs: number;
      active_jobs: Array<Record<string, unknown>>;
      active_job_count: number;
      findings_count: number;
      official_timeline_count: number;
      candidate_timeline_count: number;
      marked_events_count: number;
      parser_errors: number;
      warnings: string[];
      reports_count?: number;
      timeline_needs_review_count?: number;
      timeline_dismissed_count?: number;
      defender_docs?: number;
      startup_persistence_docs?: number;
    };
    next_actions?: {
      primary: CaseNextAction[];
      secondary: CaseNextAction[];
      unavailable: CaseNextAction[];
    };
  };
};

export type CaseHostAuditEntry = {
  id: string;
  case_id: string;
  case_host_id?: string | null;
  action: string;
  old_value: Record<string, unknown>;
  new_value: Record<string, unknown>;
  reason?: string | null;
  analyst?: string | null;
  created_at?: string | null;
};

export type MftExtensionAnomaliesResponse = {
  case_id: string;
  host?: string | null;
  min_files: number;
  candidates: Array<{ extension: string; file_count: number; renamed_file_count: number; double_extension_ratio: number; known_ransomware: boolean }>;
  warnings: string[];
};

export type CaseHostCoverageResponse = {
  case_id: string;
  expected_families: string[];
  hosts: Array<{
    host_id: string;
    host: string;
    event_count?: number | null;
    families: Record<string, number>;
    missing_families: string[];
    missing_critical_families: string[];
    /** Earliest record of each telemetry capability (process creation, logons...). */
    telemetry_first_seen?: Record<string, string>;
    log_clears?: Array<{ timestamp: string; user?: string | null; log?: string | null }>;
  }>;
  warnings: string[];
};

/** Hosts that are probably the same machine, for the analyst to merge or keep apart. */
export type CaseHostCandidate = {
  key?: string;
  candidate_type: "evidence_hostname_mismatch" | "evidence_names_other_host" | "short_hostname_match" | string;
  reason?: string;
  reported_name?: string;
  evidence?: { id: string; name: string };
  shared_short_names?: string[];
  hosts: Array<{ id: string; display_name: string; aliases?: string[]; names?: string[] }>;
  confidence?: string;
};

export type CaseHostsResponse = {
  case_id: string;
  hosts: CaseContextHostSummary[];
  host_candidates: CaseHostCandidate[];
};

export type CaseHostDeletionPreview = {
  case_id: string;
  host: CaseContextHostSummary;
  evidence_count: number;
  evidences: Array<{ id: string; name: string | null; evidence_type: string | null }>;
  findings_count: number;
  requires_reassignment: boolean;
  eligible_target_hosts: Array<{ id: string; display_name: string }>;
  can_delete: boolean;
};

export type HostFactObservation = {
  id: string;
  source_kind: string;
  parser: string;
  source_path: string | null;
  raw_value: string | null;
  normalized_value: string | null;
  confidence: string;
  status: string;
  observed_at: string | null;
  event_id: string | null;
  evidence_id: string;
  artifact_id: string | null;
  host_id: string | null;
  provenance: Record<string, unknown>;
  created_at: string | null;
};

export type ResolvedHostFact = {
  fact_type: string;
  status: "confirmed" | "observed" | "conflicting" | "invalid" | "missing";
  preferred_value: string | null;
  supporting: HostFactObservation[];
  conflicting: HostFactObservation[];
  invalid: HostFactObservation[];
  observations: HostFactObservation[];
};

export type CaseHostFactsResponse = {
  case_id: string;
  scope: "host" | "evidence";
  host_id?: string;
  evidence_id?: string;
  facts: ResolvedHostFact[];
};

export type HostUserObservation = {
  id: string;
  source_kind: string;
  parser: string;
  source_path: string | null;
  observed_at: string | null;
  event_id: string | null;
  evidence_id: string;
  artifact_id: string | null;
  host_id: string | null;
  created_at: string | null;
};

export type HostUserFieldResolution = {
  field: string;
  status: "confirmed" | "observed" | "conflicting" | "missing";
  preferred_value: string | null;
  supporting: HostUserObservation[];
  conflicting: HostUserObservation[];
  observations: HostUserObservation[];
};

export type HostUserSecondaryGroup = {
  group_name: string;
  gid: string | null;
  observations: HostUserObservation[];
};

export type HostUserLastLogin = {
  timestamp: string | null;
  source_ip: string | null;
  terminal: string | null;
  observations: HostUserObservation[];
};

export type HostUserEntry = {
  username: string;
  is_synthetic_username: boolean;
  // "system": in its store's system UID range with a shell that cannot start a session (folded
  // away by default); "person"; "unknown" (no UID store, e.g. Windows). Optional for older payloads.
  account_class?: "system" | "person" | "unknown";
  account_class_reason?: string | null;
  // Leads for review, never detections (macOS dslocal conventions).
  review_leads?: string[];
  identity: {
    uid: HostUserFieldResolution;
    // "uid" (Linux) | "rid" (Windows) | null -- which local-identifier
    // concept actually produced identity.uid, so the UI can label it
    // correctly without knowing which platform produced this entry.
    id_kind: HostUserFieldResolution;
    primary_gid: HostUserFieldResolution;
    gecos: HostUserFieldResolution;
    home: HostUserFieldResolution;
    shell: HostUserFieldResolution;
  };
  // Producer-specific extras with no cross-platform column (Windows RID/
  // SID/account flags/logon counters, ...). Keys present are exactly
  // whatever the producer(s) that observed this account contributed --
  // empty for a purely Linux entry.
  attributes: Record<string, HostUserFieldResolution>;
  primary_group_name: string | null;
  secondary_groups: HostUserSecondaryGroup[];
  password_status: HostUserFieldResolution;
  // A resolution object like every other field -- carries its own
  // source/provenance/confidence, not a bare string.
  account_status: HostUserFieldResolution;
  last_login: HostUserLastLogin | null;
  shell_classification: "login" | "non_login" | "unknown";
  effective_sudo: {
    has_sudo: boolean;
    via: "direct" | "group" | null;
    granting_groups: string[];
    observations: HostUserObservation[];
  };
};

export type CaseHostUsersResponse = {
  case_id: string;
  scope: "host" | "evidence";
  host_id?: string;
  evidence_id?: string;
  users: HostUserEntry[];
};

// A ProfileList SID with no matching local SAM account -- most often a
// domain account's cached profile from an interactive logon. Deliberately
// not a HostUserEntry: it's never a verified local account, so it's kept
// out of the "Users" contract entirely (see resolve_unverified_host_profiles
// in the backend for the audited rationale).
export type UnverifiedHostProfile = {
  sid: string;
  label: string;
  home: HostUserFieldResolution;
  observations: HostUserObservation[];
};

export type CaseHostUnverifiedProfilesResponse = {
  case_id: string;
  scope: "host" | "evidence";
  host_id?: string;
  evidence_id?: string;
  profiles: UnverifiedHostProfile[];
};

export type HostNetworkObservationSource = {
  source_kind: string;
  source_label: string;
  observation_count: number;
  first_seen: string | null;
  last_seen: string | null;
  evidence_id: string | null;
  artifact_id: string | null;
};

export type HostNetworkAddress = {
  ip: string;
  ip_version: 4 | 6;
  classification: "private" | "public" | "loopback" | "link-local" | "multicast" | "unspecified";
  is_private: boolean;
  is_public: boolean;
  is_loopback: boolean;
  is_link_local: boolean;
  is_multicast: boolean;
  is_unspecified: boolean;
  first_seen: string | null;
  last_seen: string | null;
  observation_count: number;
  sources: HostNetworkObservationSource[];
};

export type CaseHostNetworkResponse = {
  case_id: string;
  host_id: string;
  addresses: HostNetworkAddress[];
};

export type CaseHostAuditResponse = {
  case_id: string;
  items: CaseHostAuditEntry[];
};

export type StorageCapabilities = {
  allow_host_path_import: boolean;
  allowed_roots: string[];
  max_upload_size: number;
  memory_upload_enabled?: boolean;
  memory_upload_max_bytes?: number;
  memory_upload_allowed_extensions?: string[];
  supports_mounted_path: boolean;
  can_edit_deployment_settings?: boolean;
  restart_enabled?: boolean;
  deployment_setting_scope?: string;
  restart_commands?: string[];
  enable_instructions?: {
    env: Record<string, string>;
    commands: string[];
  };
  allowed_root_details?: Array<{
    path: string;
    label: string;
    example_path: string;
  }>;
};

export type PathValidationResult = {
  valid: boolean;
  exists: boolean;
  readable: boolean;
  is_directory: boolean;
  is_file: boolean;
  within_allowed_root: boolean;
  allowed_roots?: string[];
  looks_like_client_path?: boolean;
  path_style?: "windows" | "windows_unc" | "macos" | "linux_home" | "server_absolute" | "relative" | "unknown";
  suggested_action?: "upload_file" | "mount_folder" | "use_allowed_root" | "enable_host_path_import" | null;
  message?: string | null;
  resolved_path: string | null;
  size_bytes: number | null;
  file_count: number | null;
  warnings: string[];
  error?: string | null;
};

export type Artifact = {
  id: string;
  case_id: string;
  evidence_id: string;
  name: string;
  artifact_type: string;
  source_path: string;
  disk_image_id?: string | null;
  disk_volume_id?: string | null;
  os_installation_id?: string | null;
  original_source_path?: string | null;
  logical_source_path?: string | null;
  acquisition_method?: string | null;
  parser: string;
  record_count: number;
  status: string;
  created_at: string;
};

export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical";
export type FindingConfidence = "low" | "medium" | "high" | "exact";
export type FindingStatus = "draft" | "review" | "new" | "reviewed" | "triaged" | "investigating" | "confirmed" | "false_positive" | "archived" | "accepted_risk" | "resolved" | "suppressed" | "dismissed" | "open" | "closed";

export type FindingTimelineItem = {
  timestamp?: string | null;
  event_id?: string | null;
  artifact_type?: string | null;
  event_type?: string | null;
  summary?: string | null;
};

export type Finding = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  finding_type?: string | null;
  rule_id?: string | null;
  rule_version?: string | null;
  title: string;
  summary?: string | null;
  description?: string | null;
  body?: string | null;
  severity: FindingSeverity;
  confidence?: FindingConfidence | null;
  status: FindingStatus;
  risk_score?: number | null;
  query?: string | null;
  event_ids?: string[];
  detection_ids?: string[];
  linked_evidence_id?: string | null;
  linked_host_id?: string | null;
  linked_artifact_id?: string | null;
  linked_artifact_family?: string | null;
  linked_artifact_type?: string | null;
  linked_event_id?: string | null;
  source_view?: string | null;
  source_route?: string | null;
  source_timestamp?: string | null;
  source_label?: string | null;
  source_summary?: string | null;
  source_snapshot_json?: Record<string, unknown> | null;
  created_by?: string | null;
  time_start?: string | null;
  time_end?: string | null;
  timeline?: FindingTimelineItem[];
  related_event_ids?: string[];
  related_artifact_ids?: string[];
  related_evidence_ids?: string[];
  related_process_node_ids?: string[];
  related_files?: string[];
  related_domains?: string[];
  related_ips?: string[];
  related_users?: string[];
  related_hosts?: string[];
  reasons?: string[];
  tags?: string[];
  mitre?: string[];
  recommended_triage?: string[];
  source?: string | null;
  source_categories?: string[];
  source_category?: string | null;
  source_plugin_or_parser?: string | null;
  artifact_types?: string[];
  process_entity_id?: string | null;
  pid?: number | null;
  ppid?: number | null;
  first_seen?: string | null;
  last_seen?: string | null;
  event_count?: number;
  grouped_artifact_count?: number;
  navigation_targets?: Array<Record<string, unknown>>;
  evidence_references?: Array<Record<string, unknown>>;
  matched_fields?: Record<string, string[]>;
  matched_values?: Record<string, string[]>;
  contradictory_fields?: Record<string, string[]>;
  missing_prerequisites?: string[];
  suppression_state?: string;
  analyst_notes?: string | null;
  assigned_to?: string | null;
  correlation_version?: string | null;
  data_quality?: string[];
  fingerprint?: string | null;
  archived_at?: string | null;
  created_at: string;
  updated_at: string;
};

export type FindingListResponse = {
  items: Finding[];
  results?: Finding[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
};

export type FindingDetail = {
  finding: Finding;
  rule?: Record<string, unknown>;
  evidence_references: Array<Record<string, unknown>>;
  matched_artifacts: Array<Record<string, unknown>>;
  matched_fields: Record<string, string[]>;
  matched_values?: Record<string, string[]>;
  reasons: string[];
  contradictions: Record<string, string[]>;
  missing_prerequisites: string[];
  process_summary?: Record<string, unknown> | null;
  timeline_context: Array<Record<string, unknown>>;
  correlation_summaries: Array<Record<string, unknown>>;
  navigation_targets: Array<Record<string, unknown>>;
  status_history: Array<Record<string, unknown>>;
  suppression_history: Array<Record<string, unknown>>;
  raw_references: Array<Record<string, unknown>>;
};

export type CorrelationRunResult = {
  case_id?: string;
  evidence_id?: string | null;
  findings_generated: number;
  findings_deduplicated: number;
  process_graph_available?: boolean;
  by_type?: Record<string, number>;
  by_severity?: Record<string, number>;
  by_status?: Record<string, number>;
  scope?: {
    case_id?: string;
    host?: string | null;
    canonical_host?: string | null;
    evidence_id?: string | null;
    all_hosts?: boolean;
    hosts?: string[];
    evidence_ids?: string[];
    time_range?: { from?: string | null; to?: string | null };
    query_terms?: string[];
    sources?: string[];
    scope_type?: string;
    scope_reason?: string;
  };
  effective_scope?: {
    case_id?: string;
    host?: string | null;
    canonical_host?: string | null;
    evidence_id?: string | null;
    all_hosts?: boolean;
  };
  request_scope?: { host?: string | null; evidence_id?: string | null };
  scope_reason?: string;
  correlation_run_id?: string;
  cache_key?: string;
  reused_previous_run?: boolean;
  counts?: {
    candidates_scanned?: number;
    matched?: number;
    returned?: number;
    deduplicated?: number;
    hidden_by_limit?: number;
    has_more?: boolean;
    event_limit_reached?: boolean;
  };
  limits?: {
    page?: number;
    page_size?: number;
    max_results?: number;
    max_candidates?: number;
    reason?: string;
  };
  source_breakdown?: Record<string, number>;
  host_breakdown?: Record<string, number>;
  result_source_breakdown?: Record<string, number>;
  result_host_breakdown?: Record<string, number>;
  pagination?: { page?: number; page_size?: number; has_more?: boolean; next_page?: number | null };
};

export type SearchV2FacetMap = Record<string, Record<string, number>>;

export type SearchV2Result = {
  kind: "event" | "finding";
  id: string;
  timestamp?: string | null;
  title: string;
  summary?: string | null;
  artifact_type?: string | null;
  parser?: string | null;
  source_category?: string | null;
  source_plugin_or_parser?: string | null;
  event_type?: string | null;
  severity?: string | null;
  risk_score?: number | null;
  host?: string | null;
  user?: string | null;
  source_file?: string | null;
  matched_fields?: string[];
  highlights?: Record<string, string[]>;
  marking?: EventMarking | null;
  raw?: Record<string, unknown>;
};

export type EventMarkingStatus = "unreviewed" | "reviewed" | "suspicious" | "important" | "false_positive" | "not_relevant";

export type EventMarking = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  event_id: string;
  search_doc_id?: string | null;
  stable_event_id?: string | null;
  artifact_type?: string | null;
  timestamp?: string | null;
  host?: string | null;
  status: EventMarkingStatus;
  labels: string[];
  note?: string | null;
  finding_id?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  created_by?: string | null;
};

export type SearchV2Response = {
  query: Record<string, unknown>;
  query_syntax?: {
    mode: "plain" | "advanced" | "mixed";
    parsed: boolean;
    errors: string[];
    warnings: string[];
    normalized_query: string;
    applied_filters: Array<{ field: string; operator: string; value: string }>;
  };
  total: number;
  page?: number;
  page_size: number;
  items_count?: number;
  has_next?: boolean;
  /** More results match than the first 10,000 that can be paged through. */
  beyond_result_window?: boolean;
  has_previous?: boolean;
  pagination_mode?: "offset" | "cursor";
  debug_pagination?: Record<string, unknown>;
  next_cursor?: string | null;
  results: SearchV2Result[];
  facets: SearchV2FacetMap;
  warnings: string[];
};

export type EventContextResponse = {
  event_id: string;
  case_id: string;
  evidence_id?: string | null;
  available_context: Record<string, string | number | boolean | null | undefined>;
  counts: {
    related_detections: number;
    related_findings: number;
  };
  related_detections: Array<{
    id: string;
    rule_name: string;
    rule_title?: string | null;
    severity?: string | null;
    status?: string | null;
    engine?: string | null;
    event_id?: string | null;
  }>;
  related_findings: Array<{
    id: string;
    title: string;
    severity?: string | null;
    status?: string | null;
    finding_type?: string | null;
    risk_score?: number | null;
  }>;
};

export type EvidenceSearchSummary = {
  evidence_id: string;
  case_id: string;
  ingest_status: string;
  display_status?: string | null;
  latest_ingest_run_id: string;
  total_indexed_docs: number;
  investigation_ready?: boolean;
  searchable_documents_count?: number;
  status_reason?: string | null;
  warning_count?: number;
  error_count?: number;
  last_successful_ingest_run_id?: string | null;
  artifact_type_counts: Record<string, number>;
  parser_counts: Record<string, number>;
  source_file_counts: Record<string, number>;
  host_counts: Record<string, number>;
  user_counts: Record<string, number>;
  mft_diagnostic?: MftDiagnostic;
  registry_diagnostic?: RegistryDiagnostic;
};

export type RegistryDiagnostic = {
  evidence_id: string;
  case_id: string;
  available: boolean;
  status: "not_present" | "available_on_demand" | "indexed" | "indexing" | "failed" | "tooling_missing" | string;
  hives_present: boolean;
  hive_count: number;
  hive_names: string[];
  hives_indexed: boolean;
  registry_docs: number;
  registry_persistence_docs: number;
  persistence_summary_status: string;
  registry_events_present: boolean;
  registry_events_indexed: boolean;
  registry_event_docs: number;
  sysmon_registry_events: number;
  sysmon_event_12_count?: number;
  sysmon_event_13_count?: number;
  sysmon_event_14_count?: number;
  security_4657_events: number;
  registry_command_evidence_count?: number;
  registry_modification_coverage?: {
    sysmon_registry_events_present: boolean;
    sysmon_event_12_count: number;
    sysmon_event_13_count: number;
    sysmon_event_14_count: number;
    security_4657_present: boolean;
    security_4657_count: number;
    registry_command_evidence_count: number;
    registry_event_docs_indexed: number;
    status: "not_present" | "indexed" | "available_from_event_logs" | "not_collected" | string;
  };
  derived_persistence_indexed: boolean;
  service_registry_docs: number;
  user_activity_docs: number;
  user_activity_status: string;
  tool_available: boolean;
  recommended_mode: string;
  actions: string[];
  registry_status?: {
    hives_present: boolean;
    hives: Array<{ hive?: string; name?: string; path?: string; source_path?: string; size_bytes?: number | null; size?: number | null; user_hint?: string | null; available?: boolean }>;
    persistence_summary_status: string;
    persistence_summary_docs: number;
    full_hive_status: string;
  };
  coverage_gaps: string[];
  detected_hives: Array<{ name: string; hive?: string; source_path: string; artifact_type: string; parser: string; status: string; reason: string; size?: number | null; size_bytes?: number | null; user_hint?: string | null }>;
};

export type MftDiagnostic = {
  evidence_id: string;
  case_id: string;
  mft_status?: {
    available: boolean;
    status: "not_present" | "available_on_demand" | "indexed" | "indexing" | "failed" | "tooling_missing" | string;
    raw_mft_found: boolean;
    raw_mft_size_bytes: number;
    usn_found: boolean;
    usn_size_bytes: number;
    mftecmd_output_found: boolean;
    indexed_docs: number;
    tool_available: boolean;
    recommended_mode: "summary" | "full" | "none" | string;
    actions: string[];
  };
  mft_present_in_evidence: boolean;
  mft_detected_by_inventory: boolean;
  mft_selected_for_indexing: boolean;
  mft_indexed_docs: number;
  mft_skipped_reason: string;
  mft_backend_available: boolean;
  mft_parser_backend?: string | null;
  mft_parser_backend_version?: string | null;
  mft_index_mode?: string | null;
  mft_coverage_status?: string | null;
  mft_records_total?: number;
  mft_records_indexed?: number;
  mft_records_skipped?: number;
  mft_elapsed_seconds?: number;
  mft_summary_status?: string | null;
  mft_summary_records_indexed?: number;
  mft_full_status?: string | null;
  mft_full_records_total?: number;
  mft_full_records_indexed?: number;
  mft_full_started_at?: string | null;
  mft_full_finished_at?: string | null;
  mft_full_elapsed_seconds?: number;
  mft_full_coverage_status?: string | null;
  mft_full_backend?: string | null;
  mft_full_limits?: Record<string, unknown>;
  recommended_action: string;
  detected_candidates: Array<{
    name: string;
    source_path: string;
    artifact_type: string;
    parser: string;
    status: string;
    reason: string;
    size?: number | null;
  }>;
};

export type SearchQuickFilter = {
  id: string;
  label: string;
  params: Record<string, unknown>;
};

export type SearchPreset = SearchQuickFilter & {
  group: string;
  os: string[];
  source: "disk" | "memory";
  description: string;
  available: boolean;
  reason: string | null;
};

export type SearchPresetsResponse = {
  case_id: string;
  platforms: string[];
  sources: Array<"disk" | "memory">;
  memory_families: Record<string, number>;
  items: SearchPreset[];
};

export type SearchQuickFiltersResponse = {
  case_id: string;
  items: SearchQuickFilter[];
};

/** How free text is matched; the same on every screen (see search_service.TEXT_MATCH_MODES). */
export type TextMatchMode = "smart" | "contains" | "exact";

export type TimelineMode = "full" | "investigation";

export type TimelineBookmark = {
  id: string;
  case_id: string;
  event_id: string;
  finding_id?: string | null;
  timestamp?: string | null;
  title: string;
  summary?: string | null;
  note?: string | null;
  category: "execution" | "download" | "detection" | "persistence" | "network" | "cleanup" | "other";
  importance: "low" | "medium" | "high" | "critical";
  created_at?: string | null;
  updated_at?: string | null;
  created_by?: string | null;
  order_index: number;
  include_in_report: boolean;
};

export type TimelineItem = {
  id: string;
  kind: "event" | "finding" | "bookmark";
  timestamp?: string | null;
  time_bucket?: string | null;
  title: string;
  summary?: string | null;
  artifact_type?: string | null;
  parser?: string | null;
  event_type?: string | null;
  event_category?: string | null;
  risk_score?: number | null;
  severity?: string | null;
  host?: string | null;
  user?: string | null;
  evidence_id?: string | null;
  source_file?: string | null;
  key_entity?: string | null;
  related_finding_ids?: string[];
  related_process_node_ids?: string[];
  is_key_event?: boolean;
  bookmark?: TimelineBookmark | null;
  data_quality?: string[];
  raw?: Record<string, unknown>;
};

export type TimelineGroup = {
  key: string;
  label: string;
  count: number;
  high_risk_count: number;
};

export type TimelineResponse = {
  case_id: string;
  query: Record<string, unknown>;
  mode: TimelineMode;
  total: number;
  page_size: number;
  next_cursor?: string | null;
  items: TimelineItem[];
  groups: TimelineGroup[];
  facets: Record<string, Record<string, number>>;
  warnings: string[];
  finding?: SearchV2Result;
  related_events?: SearchV2Response;
};

export type IncidentTimelineItem = {
  id: string;
  timestamp?: string | null;
  host?: string | null;
  phase: string;
  phase_confidence?: string | null;
  confidence?: string | null;
  title: string;
  summary?: string | null;
  source: string;
  source_type?: string | null;
  source_category?: string | null;
  source_plugin_or_parser?: string | null;
  status?: "candidate" | "accepted" | "dismissed" | "needs_review" | string;
  provenance_badge?: string | null;
  artifact_type?: string | null;
  severity?: string | null;
  risk_score?: number | null;
  event_id?: string | null;
  evidence_id?: string | null;
  finding_id?: string | null;
  command_id?: string | null;
  query?: string | null;
  notes?: string | null;
  included?: boolean;
  host_alias?: string | null;
  search_url?: string | null;
  execution_story_url?: string | null;
  story_target_type?: string | null;
  story_target_confidence?: string | null;
  story_target_reason?: string | null;
  story_primary_action?: string | null;
  raw?: Record<string, unknown>;
};

export type IncidentTimelineStoryBundle = {
  case_id: string;
  item: IncidentTimelineItem;
  target: {
    type: string;
    confidence?: string | null;
    reason?: string | null;
    primary_action?: string | null;
  };
  pivots: Record<string, string | null | undefined>;
  movement?: Record<string, unknown> | null;
  file_story?: Record<string, unknown> | null;
  indicator_resolution?: IndicatorResolutionResponse | null;
  linked_evidence: Record<string, unknown>;
};

export type ExtractedIndicator = {
  indicator: string;
  type: string;
  subtype?: string;
  source_field?: string;
  confidence?: string;
  normalized?: string;
  display?: string;
};

export type IndicatorResolutionResult = {
  indicator: string;
  type: string;
  status: string;
  sources_found: string[];
  counts_by_source: Record<string, number>;
  hosts: string[];
  first_seen?: string | null;
  last_seen?: string | null;
  evidence_ids: string[];
  confidence: string;
  explanation: string;
  suggested_pivots: Array<{ label: string; url: string; type: string }>;
};

export type IndicatorResolutionResponse = {
  case_id: string;
  indicators: ExtractedIndicator[];
  results: IndicatorResolutionResult[];
};

export type StartupPersistenceItem = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  host?: string | null;
  type: string;
  name: string;
  command_or_target?: string | null;
  path?: string | null;
  user?: string | null;
  enabled?: boolean | null;
  start_type?: string | null;
  trigger?: string | null;
  source_artifact?: string | null;
  source_event_id?: string | null;
  first_seen?: string | null;
  last_modified?: string | null;
  risk_score: number;
  risk_reasons: string[];
  indicator_resolution?: ExtractedIndicator[];
  related_events?: string[];
  confidence?: string | null;
  search_url?: string | null;
  timeline_url?: string | null;
  /** PyrsistenceSniper's view of the entry, when one of its checks reported it. */
  persistence_check?: PersistenceCheckDetail | null;
  /** Other engines that reported the same entry (same host and command). */
  corroborated_by?: string[];
  raw?: Record<string, unknown>;
};

export type EvidenceUsnJournalStatus = {
  evidence_id: string;
  source_present: boolean;
  tool_available: boolean;
  status: string;
  records_indexed: number;
  sources_total: number;
  sources_with_mft: number;
  finished_at?: string | null;
  warnings: string[];
  error?: string | null;
};

export type EvidencePersistenceChecksStatus = {
  evidence_id: string;
  source_present: boolean;
  tool_available: boolean;
  tool_version: string;
  status: string;
  records_indexed: number;
  finished_at?: string | null;
  roots: Array<{ root?: string; os?: string; status?: string; findings?: number; error?: string | null }>;
  not_read: Array<{ root?: string; source?: string; outcome?: string; check_id?: string }>;
  error?: string | null;
};

export type PersistenceCheckDetail = {
  check_id?: string;
  technique?: string;
  mitre_id?: string;
  severity?: string;
  access_gained?: string;
  signer?: string;
  sha256?: string;
  exists?: boolean;
  lolbin?: boolean;
  launcher?: string;
  builtin?: boolean;
  os_directory?: boolean;
  last_change?: string;
  change_source?: string;
  change_evidence?: string;
  triage_notes?: string;
  description?: string;
  references?: string[];
  collection_root?: string;
  tool_version?: string;
};

export type StartupPersistenceResponse = {
  case_id: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: StartupPersistenceItem[];
  summary: {
    total: number;
    suspicious: number;
    high_risk: number;
    by_host: Record<string, number>;
    by_type: Record<string, number>;
    by_source: Record<string, number>;
  };
  warnings: string[];
  wmi_status?: "parsed" | "tooling_missing" | "not_present" | string;
};

export type MotwItem = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  host?: string | null;
  user?: string | null;
  artifact_type: "motw" | string;
  file_path: string;
  file_name: string;
  file_extension?: string | null;
  zone_identifier_path: string;
  zone_id?: number | null;
  zone_name: string;
  host_url?: string | null;
  referrer_url?: string | null;
  source_url?: string | null;
  browser_download_id?: string | null;
  timestamp?: string | null;
  source_artifact: string;
  source_event_id?: string | null;
  hashes: Record<string, string>;
  raw_content?: string | null;
  risk_score: number;
  risk_reasons: string[];
  linked?: Record<string, string>;
  indicator_resolution?: ExtractedIndicator[];
  search_url?: string | null;
  timeline_url?: string | null;
  raw?: Record<string, unknown>;
};

export type MotwResponse = {
  case_id: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: MotwItem[];
  summary: {
    total: number;
    suspicious: number;
    high_risk: number;
    by_host: Record<string, number>;
    by_zone: Record<string, number>;
    by_source: Record<string, number>;
    by_extension: Record<string, number>;
  };
  warnings: string[];
};

export type LinuxAuthEvent = {
  id: string;
  evidence_id?: string | null;
  host_id?: string | null;
  host?: string;
  time?: string | null;
  carrier: string;
  source_file?: string;
  process?: string;
  service?: string;
  pid?: string;
  kind: string;
  result: string;
  username?: string;
  target?: string;
  by?: string;
  source_ip?: string;
  source_port?: number | null;
  terminal?: string;
  method?: string;
  command?: string;
  cwd?: string;
  message?: string;
};

export type LinuxAuthFinding = {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | string;
  kind: string;
  title: string;
  detail: string;
  time?: string | null;
  account: string;
  source_ip: string;
  event_ids: string[];
};

export type LinuxAuthCoverage = { carrier: string; label: string; events: number; files: number; first?: string | null; last?: string | null };

export type LinuxAuthAccount = {
  username: string;
  uid?: number | null;
  shell: string;
  kind: "root" | "system" | "human" | "unknown" | string;
  known_account: boolean;
  logins: number;
  failed_attempts: number;
  methods: string[];
  sources: { source_ip: string; logins: number }[];
  first_login?: string | null;
  last_login?: string | null;
  last_failure?: string | null;
  sudo_commands: number;
  sudo_denied: number;
  su_to: { target: string; count: number }[];
  changes: number;
  lastlog?: { time?: string | null; source_ip?: string; terminal?: string } | null;
};

export type LinuxAuthSource = {
  source_ip: string;
  first_seen?: string | null;
  last_seen?: string | null;
  failed_attempts: number;
  accounts_tried: { username: string; attempts: number }[];
  accounts_tried_count: number;
  logins: number;
  login_accounts: string[];
  pattern: string;
  campaigns: number;
  first_login?: string | null;
};

export type LinuxAuthCampaign = {
  id: string;
  source_ip: string;
  pattern: string;
  first_seen?: string | null;
  last_seen?: string | null;
  attempts: number;
  accounts: { username: string; attempts: number }[];
  account_count: number;
  services: string[];
  followed_by_success: boolean;
  success_account?: string | null;
  success_time?: string | null;
  seconds_to_success?: number | null;
  success_during_campaign: boolean;
  event_ids: string[];
};

export type LinuxAuthSession = {
  id: string;
  kind: string;
  username: string;
  source_ip?: string | null;
  source_port?: number | null;
  service?: string | null;
  method?: string;
  terminal?: string;
  host?: string;
  start?: string | null;
  end?: string | null;
  duration_seconds?: number | null;
  status: string;
  carriers: string[];
  event_ids: string[];
};

export type LinuxAuthFailureGroup = {
  source_ip: string;
  username: string;
  service: string;
  attempts: number;
  connections: number;
  first_seen?: string | null;
  last_seen?: string | null;
  event_ids: string[];
};

export type LinuxAuthPrivilege = {
  id: string;
  time?: string | null;
  tool: string;
  user: string;
  target: string;
  command: string;
  cwd: string;
  terminal: string;
  result: string;
  reason: string;
  carrier: string;
};

export type LinuxAuthAccountChange = {
  id: string;
  time?: string | null;
  action: string;
  account: string;
  group: string;
  by: string;
  details: Record<string, string>;
  privileged: boolean;
  tool: string;
  carrier: string;
  message: string;
  account_kind: string;
};

export type LinuxAuthenticationInvestigation = {
  case_id: string;
  truncated: boolean;
  overview: {
    successful_logins: number;
    failed_attempts: number;
    accounts_with_logins: number;
    accounts_targeted: number;
    source_ips: number;
    attack_campaigns: number;
    sessions: number;
    privileged_actions: number;
    account_changes: number;
    findings: Partial<Record<string, number>>;
    first_event?: string | null;
    last_event?: string | null;
  };
  coverage: LinuxAuthCoverage[];
  findings: LinuxAuthFinding[];
  accounts: LinuxAuthAccount[];
  sources: LinuxAuthSource[];
  campaigns: LinuxAuthCampaign[];
  sessions: LinuxAuthSession[];
  failures: LinuxAuthFailureGroup[];
  privilege: LinuxAuthPrivilege[];
  account_changes: LinuxAuthAccountChange[];
  events: { total: number; offset: number; limit: number; items: LinuxAuthEvent[] };
};

export type EmailArtifactItem = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  host?: string | null;
  artifact_type: "email" | string;
  email_artifact_type: "store" | "message_file" | "profile" | "attachment_cache" | "webmail_activity" | "related_email_download" | "app_presence" | "technical_trace" | string;
  client: "outlook" | "thunderbird" | "windows_mail" | "browser_webmail" | "unknown" | string;
  account_hint?: string | null;
  file_path?: string | null;
  file_name?: string | null;
  url?: string | null;
  extension?: string | null;
  size?: number;
  created?: string | null;
  modified?: string | null;
  accessed?: string | null;
  timestamp?: string | null;
  source_artifact?: string | null;
  source_event_id?: string | null;
  confidence?: string | null;
  relation_reason?: string | null;
  content_parsed: boolean;
  risk_score: number;
  risk_reasons: string[];
  related_indicators?: ExtractedIndicator[];
  related_downloads?: Array<Record<string, unknown>>;
  related_motw?: Array<Record<string, unknown>>;
  related_user_activity?: Array<Record<string, unknown>>;
  search_url?: string | null;
  timeline_url?: string | null;
  raw?: Record<string, unknown>;
};

export type EmailArtifactsResponse = {
  case_id: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: EmailArtifactItem[];
  summary: {
    total: number;
    stores: number;
    message_files: number;
    attachment_cache: number;
    webmail_activity: number;
    related_email_downloads?: number;
    app_presence?: number;
    technical_traces?: number;
    advanced_technical_traces?: number;
    interesting: number;
    by_host: Record<string, number>;
    by_type: Record<string, number>;
    by_client: Record<string, number>;
    by_source: Record<string, number>;
  };
  warnings: string[];
  limitations: string[];
  attachment_cache_status: string;
};

export type IncidentTimelineDraftResponse = {
  case_id: string;
  timeline_id?: string;
  query: Record<string, unknown>;
  total: number;
  items: IncidentTimelineItem[];
  hosts: string[];
  phases: string[];
  groups: Record<string, { key: string; count: number }[]>;
  curation?: {
    official_count?: number;
    candidate_count?: number;
    needs_review_count?: number;
    dismissed_count?: number;
    by_status?: Record<string, number>;
    by_source_type?: Record<string, number>;
    by_confidence?: Record<string, number>;
  };
  warnings: string[];
  no_mft_flood_default: boolean;
  available_sources: string[];
  phase_options: string[];
  cache?: {
    hit?: boolean;
    memory?: boolean;
    persistent?: boolean;
    ttl_seconds?: number;
    status?: "fresh" | "stale" | "building" | "failed";
    stale?: boolean;
    reason?: string | null;
    draft_id?: string;
    timeline_id?: string;
    created_at?: string;
    updated_at?: string;
    generated_at?: string;
    generation_seconds?: number | null;
    builder_version?: string;
  };
};

export type ReportTemplate = {
  id: string;
  name: string;
  description: string;
  sections: string[];
};

export type CaseReport = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  title: string;
  status: "queued" | "running" | "completed" | "completed_with_warnings" | "completed_with_errors" | "failed" | "cancelled" | "draft" | "generated" | "archived";
  template: string;
  report_type?: string;
  format?: string;
  mode?: string | null;
  created_at: string | null;
  updated_at: string | null;
  generated_at: string | null;
  author?: string | null;
  source_ingest_run_id?: string | null;
  size_bytes?: number | null;
  time_range: Record<string, unknown>;
  filters: Record<string, unknown>;
  sections_enabled: Record<string, boolean>;
  analyst_notes: Record<string, string>;
  selected_finding_ids: string[];
  selected_key_event_ids: string[];
  selected_process_chain_ids: string[];
  include_raw_appendix: boolean;
  include_debug_metadata: boolean;
  metadata_json?: Record<string, unknown>;
  /** Language of the text Kairon writes in the report ("en" or "es"). */
  language?: "en" | "es";
  /** Sent when the analyst accepts an AI draft (null removes it); read back from metadata_json.ai_provenance. */
  ai_provenance?: AiReportProvenance | null;
};

export type AiReportProvenance = {
  provider: string;
  model: string;
  hosting: string;
  generated_at: string;
  prompt_version: string;
};

export type AiReportDraftField = "executive_summary" | "attack_narrative" | "recommendations" | "limitations";

export type AiReportDraftIssue = {
  field: AiReportDraftField;
  kind: "unknown_citation" | "unsupported_fact" | "uncited_sentence";
  value: string;
};

export type AiReportDraft = {
  draft: Record<AiReportDraftField, string>;
  validation: { ok: boolean; issues: AiReportDraftIssue[] };
  provenance: AiReportProvenance;
};

export type AiFindingSuggestionLead = {
  ref: string;
  kind: "detection" | "command" | "antivirus" | "memory_process" | "lateral";
  time_utc: string | null;
  host: string | null;
  label: string;
};

export type AiFindingSuggestion = {
  title: string;
  severity: string;
  confidence: string | null;
  description: string;
  mitre: string[];
  phase: string | null;
  leads: AiFindingSuggestionLead[];
  issues: { kind: "unknown_citation" | "unsupported_fact"; value: string }[];
  /** Ready to send to createFinding; links come from the leads. */
  finding: Partial<Finding>;
  /** Set when this suggestion was already turned into a finding. */
  created_finding_id?: string | null;
};

/** A background AI job (report draft or finding suggestions) and, once done, its result. */
export type AiJob<T> = {
  id: string;
  kind: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  result: T | null;
};

export type AiFindingSuggestions = {
  suggestions: AiFindingSuggestion[];
  dropped: number;
  lead_counts: Record<string, number>;
  unavailable_sources: string[];
  provenance: AiReportProvenance;
};

export type CaseReportPreviewSection = {
  id: string;
  title: string;
  markdown: string;
  warnings: string[];
  /** No matching data: shown in the preview, left out of the Markdown/PDF export. */
  empty?: boolean;
};

export type CaseReportPreview = {
  title: string;
  sections: CaseReportPreviewSection[];
  warnings: string[];
  stats: Record<string, number>;
  counts?: Record<string, number>;
  filters_applied?: Record<string, unknown>;
};


export type Rule = {
  id: string;
  case_id: string | null;
  rule_set_id: string | null;
  name: string;
  title: string | null;
  engine: "sigma" | "heuristic";
  namespace: string | null;
  source: string | null;
  description: string | null;
  author: string | null;
  rule_version: string | null;
  level: string | null;
  content: string;
  content_hash: string | null;
  enabled: boolean;
  severity: string | null;
  status: string;
  references: string[];
  false_positives: string[];
  tags: string[];
  mitre: string[];
  validation_errors: string[];
  metadata_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type HuntingRule = {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  version: string;
  status: "experimental" | "stable" | "deprecated" | "disabled";
  category: string;
  artifact_families: string[];
  supported_source_categories: string[];
  severity: string;
  confidence: string;
  prerequisites: string[];
  tags: string[];
  attack: string[];
  logic_summary: string;
  threshold: Record<string, unknown>;
  grouping: Record<string, unknown>;
  suppression: Record<string, unknown>;
  guidance: string;
  navigation: string[];
  author: string;
  checksum: string;
  enabled: boolean;
  last_evaluated?: string | null;
  findings_count?: number;
};

export type HuntingRuleListResponse = { items: HuntingRule[]; total: number };
export type HuntingEvaluationResult = {
  run_id: string;
  status: string;
  apply: boolean;
  scope: Record<string, unknown>;
  rules_evaluated: number;
  artifacts_scanned: number;
  candidate_groups: number;
  findings_created: number;
  findings_updated: number;
  findings_suppressed: number;
  rules: Array<{ rule_id: string; version: string; status: string; findings: number; missing_prerequisites: string[] }>;
  missing_prerequisites: Record<string, string[]>;
  duration_seconds: number;
  findings: Array<Record<string, unknown>>;
};
export type HuntingEvaluationEnqueueResponse = {
  run_id: string;
  job_id: string;
  status: "queued";
  mode: "dry_run" | "apply";
  deduplicated: boolean;
};

export type HuntingDetectionRun = {
  id: string;
  run_id: string;
  case_id: string;
  evidence_id?: string | null;
  engine: string;
  status: string;
  scope: Record<string, unknown>;
  rules: string[];
  counts: Record<string, number>;
  duration_seconds?: number | null;
  errors: unknown[];
  missing_prerequisites: Record<string, string[]>;
  created_at?: string | null;
  updated_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
};

export type RuleSet = {
  id: string;
  case_id: string | null;
  name: string;
  engine: "sigma" | "heuristic";
  namespace: string | null;
  description: string | null;
  source_filename: string | null;
  content_path: string | null;
  content?: string;
  rules_count: number;
  enabled: boolean;
  severity: string | null;
  tags: string[];
  metadata_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type RuleRun = {
  id: string;
  rule_id: string | null;
  rule_set_id: string | null;
  case_id: string;
  evidence_id: string | null;
  engine: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled" | "stale" | "skipped";
  scope: string;
  matched: number;
  total_rules: number;
  processed_rules: number;
  total_events: number;
  scanned_events: number;
  total_files: number;
  created_detections: number;
  duplicates: number;
  scanned_files: number;
  skipped_files: number;
  current_phase: string | null;
  heartbeat_at: string | null;
  last_error: string | null;
  cancel_requested?: boolean;
  retried_from_run_id?: string | null;
  stale_reason?: string | null;
  elapsed_seconds: number | null;
  percent_complete: number | null;
  stale: boolean;
  can_cancel?: boolean;
  can_retry?: boolean;
  warnings: string[];
  errors: unknown[];
  metadata_json: Record<string, unknown>;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  updated_at: string;
};

export type RuleEngineStatus = Record<
  string,
  {
    available: boolean;
    runs_on: string;
    supported?: string | null;
    supports_rule_packs?: boolean | null;
    scan_extracted?: boolean | null;
    scan_originals?: boolean | null;
    max_file_size_mb?: number | null;
    error?: string | null;
  }
>;

export type Detection = {
  id: string;
  case_id: string;
  evidence_id: string | null;
  artifact_id: string | null;
  rule_id: string | null;
  rule_set_id: string | null;
  engine: string;
  source_engine: string | null;
  rule_name: string;
  rule_title: string | null;
  rule_version: string | null;
  rule_author: string | null;
  rule_level: string | null;
  severity: string | null;
  confidence: number | null;
  event_id: string | null;
  event_index: string | null;
  opensearch_id: string | null;
  target_type: string;
  target_path: string | null;
  matched_at: string | null;
  matched_file_hash: string | null;
  matched_process_node_id: string | null;
  host_name: string | null;
  message: string | null;
  status: string;
  analyst_note: string | null;
  matched_fields: Record<string, unknown>;
  matched_strings: Array<Record<string, unknown>>;
  condition_summary: string | null;
  description: string | null;
  false_positives: string[];
  references: string[];
  tags: string[];
  mitre: string[];
  related_event_ids: string[];
  related_finding_ids: string[];
  related_iocs: Record<string, unknown>;
  risk_score: number | null;
  dedup_fingerprint: string | null;
  engine_version: string | null;
  data_quality: string[];
  raw: Record<string, unknown>;
  rule_run_id?: string | null;
  rule_import_run_id?: string | null;
  rule_source_pack?: string | null;
  orphaned_rule?: boolean;
  created_at: string;
  deleted_at: string | null;
  archived_at: string | null;
};

export type ActivityEvent = {
  id: string;
  case_id: string | null;
  evidence_id: string | null;
  actor: string | null;
  activity_type: string;
  severity: "info" | "warning" | "error";
  title: string;
  message: string;
  metadata: Record<string, unknown>;
  created_at: string;
};

export type RuleImportResponse = {
  import_run_id: string | null;
  status: string;
  engine: string;
  summary: Record<string, unknown>;
  source_name: string | null;
  source_type: string | null;
  pack_name: string | null;
  total_files: number;
  processed_files: number;
  total_rules_found: number;
  imported_count: number;
  updated_count: number;
  duplicate_count: number;
  imported_rules: number;
  imported_rule_sets: number;
  compiled_count: number;
  unsupported_condition_count: number;
  compile_error_count: number;
  invalid_count: number;
  unsupported_count: number;
  warning_count: number;
  error_count: number;
  sigma_rules_by_product: Record<string, number>;
  sigma_rules_by_category: Record<string, number>;
  skipped_count: number;
  warnings: string[];
  errors: string[];
  invalid_items: Array<Record<string, unknown>>;
  unsupported_items: Array<Record<string, unknown>>;
  detected_engine_counts: Record<string, number>;
  sample_imported: string[];
  rules: Rule[];
  rule_sets: RuleSet[];
};

export type RuleImportRun = {
  id: string;
  case_id: string | null;
  engine: string;
  source_name: string | null;
  source_type: string;
  uploaded_filename: string | null;
  pack_name: string | null;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  cancelled_at: string | null;
  elapsed_seconds: number | null;
  total_files: number;
  processed_files: number;
  total_rules_found: number;
  processed_rules: number;
  imported_count: number;
  updated_count: number;
  duplicate_count: number;
  skipped_count: number;
  invalid_count: number;
  compiled_count: number;
  unsupported_count: number;
  warning_count: number;
  error_count: number;
  current_phase: string | null;
  current_file: string | null;
  last_error: string | null;
  cancel_requested: boolean;
  warnings_summary: string[];
  errors_summary: string[];
  created_rule_ids: string[];
  updated_rule_ids: string[];
  duplicate_rule_ids: string[];
  invalid_items: Array<Record<string, unknown>>;
  unsupported_items: Array<Record<string, unknown>>;
  import_options: Record<string, unknown>;
  details_json: Record<string, unknown>;
  progress_pct?: number | null;
  is_terminal?: boolean;
  files_per_sec?: number | null;
  rules_per_sec?: number | null;
  created_at: string;
  updated_at: string;
};

export type RuleImportRunListResponse = {
  total: number;
  items: RuleImportRun[];
};

export type DocEntry = {
  slug: string;
  title: string;
  summary: string;
};

export type DocPage = DocEntry & {
  content: string;
};

export type VelociraptorCandidate = {
  id: string;
  category: string;
  artifact_type: string;
  parser_status: string;
  parser?: string | null;
  display_name: string;
  original_path: string;
  local_path: string;
  normalized_windows_path: string | null;
  user: string | null;
  browser: string | null;
  profile: string | null;
  task_name?: string | null;
  task_path?: string | null;
  sid?: string | null;
  original_i_path?: string | null;
  original_r_path?: string | null;
  local_i_path?: string | null;
  local_r_path?: string | null;
  normalized_windows_i_path?: string | null;
  normalized_windows_r_path?: string | null;
  has_metadata_file?: boolean | null;
  has_content_file?: boolean | null;
  pair_id?: string | null;
  size: number | null;
  mtime: string | null;
  confidence: string;
  supported: boolean;
  reason: string | null;
  warnings: string[];
  companion_files: string[];
  container_type?: string | null;
  container_path?: string | null;
  local_staging_path?: string | null;
  extraction_status?: string | null;
};

export type VelociraptorDiscoveryResult = {
  collection_id: string;
  collection_root: string;
  hostname: string | null;
  candidates: VelociraptorCandidate[];
  summary: Record<string, number>;
  total_files_scanned: number;
  warnings: string[];
};

export type VelociraptorDiscoverResponse = {
  evidence: Evidence;
  discovery: VelociraptorDiscoveryResult;
  fallback_supported?: boolean;
  fallback_mode?: "generic_archive" | null;
  message?: string | null;
};

export type VelociraptorParseResponse = {
  evidence: Evidence;
  selected_candidate_ids: string[];
  selected_count: number;
  job: string;
};

export type UploadOptions = {
  onProgress?: (progress: UploadProgress) => void;
  ingestMode?: IngestMode;
  providedHost?: string;
  providedPlatform?: EvidencePlatform;
  evtxProfile?: EvtxProfile;
};

export type PreflightWarning = {
  message: string;
  severity: "information" | "recommendation";
};

export type PreflightEvidenceOption = {
  id: string;
  label: string;
  path: string;
  category: string;
  format_key: string | null;
  size_bytes: number | null;
};

export type PreflightVolumeDiagnostic = {
  volume_id: number;
  size_bytes: number | null;
  filesystem: string | null;
  ok: boolean;
  status: "readable" | "unreadable" | "encrypted" | "container";
  explanation: string;
  detected_signature: string | null;
  kind: "partition" | "logical_volume";
  name: string | null;
  container_volume_id: number | null;
};

export type PreflightClassification = {
  category: "disk_image" | "memory_dump" | "auxiliary" | "collection" | "mixed" | "archive" | "unknown";
  format_key: string | null;
  confidence: string;
  reason: string;
  chain: string[];
  container: string | null;
  contained_object: string | null;
  platform: string;
  hostname: string | null;
  distro: string | null;
  version: string | null;
  volumes: number | null;
  partitions: number | null;
  logical_volumes: number | null;
  filesystems: string[];
  installations: number | null;
  expected_parsers: string[];
  password_protected?: boolean;
  warnings: PreflightWarning[];
  volume_diagnostics: PreflightVolumeDiagnostic[];
};

export type PreflightResourceCheck = {
  file_size_bytes: number;
  compressed_size_bytes: number | null;
  estimated_extracted_bytes: number | null;
  estimated_temp_storage_bytes: number | null;
  estimated_final_size_bytes: number | null;
  estimated_processing_seconds: number | null;
  estimated_duration_bucket: "fast" | "medium" | "long" | "very_long" | null;
  estimated_artifact_count: number | null;
  detected_archive_depth: number | null;
  detected_backing_chain_depth: number | null;
  available_disk_space_bytes: number;
  configured_upload_limit_bytes: number;
  configured_extraction_limit_bytes: number;
  configured_archive_depth_limit: number;
  configured_backing_chain_limit: number;
  temp_directory: string;
};

export type PreflightStatusCheck = {
  label: string;
  ok: boolean;
  detail: string;
};

export type PreflightDiagnostic = {
  problem: string;
  reason: string;
  current_configuration: Record<string, string>;
  required_configuration: Record<string, string>;
  configuration_key: string | null;
  configuration_file: string | null;
  how_to_fix: string[];
  severity: "blocking" | "recommendation";
};

export type PreflightReport = {
  token: string;
  original_filename: string;
  classification: PreflightClassification;
  pipeline_preview: string[];
  resource_check: PreflightResourceCheck;
  status: "ready" | "warning" | "blocked";
  status_checks: PreflightStatusCheck[];
  diagnostics: PreflightDiagnostic[];
  evidence_options: PreflightEvidenceOption[];
};

export type IngestionReadinessCheck = {
  label: string;
  ok: boolean;
  detail: string;
};

export type IngestionReadiness = {
  checks: IngestionReadinessCheck[];
  available_disk_space_bytes: number;
  configured_upload_limit_bytes: number;
  configured_extraction_limit_bytes: number;
  ready: boolean;
  critical_ready: boolean;
  unified_upload_evidence_memory_dump: boolean;
  unified_upload_evidence_disk_image: boolean;
  unified_upload_evidence_archive: boolean;
  wizard_advanced_options_enabled: boolean;
};

export type EvidenceUploadSessionRead = {
  id: string;
  case_id: string;
  status: string;
  original_filename: string;
  is_folder: boolean;
  is_server_path: boolean;
  size_bytes: number;
  expected_size_bytes: number | null;
  bytes_received: number;
  sha256: string | null;
  client_sha256: string | null;
  client_sha256_mismatch: boolean;
  declared_platform: string | null;
  expires_at: string;
  created_at: string;
  updated_at: string;
  last_activity_at: string | null;
  failure_message: string | null;
  promoted_evidence_id: string | null;
  category: string | null;
  backend: string;
  current_stage: string | null;
};

export type UnifiedResumeDetails = {
  memory_upload_id: string;
  chunk_size_bytes: number;
  total_chunks: number;
  received_chunks: number[];
  missing_chunks: number[];
  default_concurrency: number;
  max_concurrency: number;
  expected_sha256: string | null;
  verification_chunk_index: number | null;
  verification_chunk_size: number | null;
  verification_chunk_sha256: string | null;
};

export type ResumableUploadSessionRead = {
  id: string;
  case_id: string;
  backend: string;
  category: string | null;
  // Packed from a folder in the browser (lib/folderZip.ts); the resume step
  // offers a folder picker instead of a single-file one for this session.
  packaged_from_folder: boolean;
  original_filename: string;
  expected_size_bytes: number | null;
  bytes_received: number;
  progress_percent: number | null;
  status: string;
  current_stage: string | null;
  created_at: string;
  updated_at: string;
  expires_at: string;
  resumable: boolean;
  cancellable: boolean;
  promoted_evidence_id: string | null;
  failure_message: string | null;
  unified: UnifiedResumeDetails | null;
};

export type ResumableUploadSessionsResponse = {
  case_id: string;
  sessions: ResumableUploadSessionRead[];
};

export type EvidenceUploadSessionCreateResponse = {
  session: EvidenceUploadSessionRead;
  preflight: PreflightReport;
  health: IngestionReadiness | null;
};

export type UnifiedUploadInfo = {
  memory_upload_id: string;
  chunk_size_bytes: number;
  total_chunks: number;
  default_concurrency: number;
  max_concurrency: number;
};

export type ActivityOperation = {
  id: string;
  case_id: string;
  kind: string;
  category: string;
  status: string;
  stage: string;
  label: string;
  progress: number | null;
  bytes_received: number | null;
  expected_size_bytes: number | null;
  current_owner: string;
  created_at: string | null;
  updated_at: string | null;
  last_activity_at: string | null;
  elapsed_seconds: number | null;
  details: Record<string, unknown>;
};

export type ActivityCenterResponse = {
  case_id: string;
  summary: Record<string, number>;
  operations: ActivityOperation[];
};

export type RuleRunResult = {
  rule_id: string | null;
  rule_set_id?: string | null;
  engine: string;
  case_id: string;
  matched: number;
  created_detections: number;
  duplicates: number;
  skipped: boolean;
  error: string | null;
  status: string;
  run_id?: string | null;
};

export type SigmaSmokeRequest = {
  case_id: string;
  evidence_id?: string | null;
  host?: string | null;
  mode: "single_rule" | "subset" | "recommended";
  rule_id?: string | null;
  rule_ids?: string[];
  severity?: string | null;
  logsource?: string | null;
  tag?: string | null;
  keyword?: string | null;
  max_rules?: number;
  max_detections_per_rule?: number;
  max_events_per_rule?: number;
};

export type SigmaSmokeRuleResult = {
  rule_id: string;
  rule_name: string;
  title: string | null;
  severity: string | null;
  status: string;
  reason: string | null;
  matched: number;
  created_detections: number;
  duplicates: number;
  scanned_events: number;
  expected_logsource: Record<string, unknown>;
  field_mappings: Record<string, unknown>;
  required_fields: string[];
  missing_fields: string[];
  sample_detection_ids: string[];
  sample_event_ids: string[];
  warnings: string[];
  errors: string[];
};

export type SigmaSmokeResponse = {
  run_id: string | null;
  run_type: "smoke";
  case_id: string;
  evidence_id: string | null;
  host: string | null;
  mode: string;
  preflight_only: boolean;
  max_rules: number;
  max_detections_per_rule: number;
  rules_selected: number;
  matched: number;
  no_match: number;
  skipped: number;
  unsupported: number;
  errors: number;
  created_detections: number;
  field_mapping_explanation: boolean;
  rules: SigmaSmokeRuleResult[];
  warnings: string[];
};

export type RuleBulkDeleteResult = {
  matched: number;
  deleted: number;
  disabled: number;
  skipped: number;
  skipped_reasons: Record<string, number>;
  affected_packs: string[];
  errors: string[];
  warnings?: string[];
};

export type RuleBulkUpdateResult = {
  matched: number;
  updated: number;
  enabled: boolean;
  skipped: number;
  skipped_reasons: Record<string, number>;
  errors: string[];
  warnings?: string[];
};

export type RuleBulkPreviewResult = {
  matched: number;
  protected: number;
  affected_packs: string[];
  by_engine: Record<string, number>;
  by_source_pack: Record<string, number>;
};

export type SigmaCoverageReport = {
  scope: string;
  case_id: string | null;
  total: number;
  fully_supported: number;
  partially_supported?: number;
  partial: number;
  unsupported: number;
  by_support_status: Record<string, number>;
  by_product: Record<string, number>;
  by_category: Record<string, number>;
  by_service: Record<string, number>;
  by_compile_status: Record<string, number>;
  false_positive_risk_count: number;
  by_false_positive_risk_reason: Record<string, number>;
  missing_field_mappings?: Record<string, number>;
  top_missing_fields?: Array<Record<string, unknown>>;
  recommended_parser_followups?: Array<Record<string, unknown>>;
  false_positive_risk_examples: Array<Record<string, unknown>>;
  unsupported_examples: Array<Record<string, unknown>>;
  field_mapping: Record<string, unknown>;
  rules_scope: {
    global_sigma_rules: number;
    case_sigma_rules: number;
    available_for_case: number;
  };
  generated_at: string;
};

export type SigmaRuleLibrarySnapshot = {
  created: boolean;
  path: string;
  checksum: string;
  count: number;
  scope: string;
  case_id: string | null;
  created_at: string;
};

export type SigmaPromotionResult = {
  case_id: string;
  matched: number;
  promoted: number;
  skipped_duplicates: number;
  duplicate_rule_ids: string[];
  global_total_before: number;
  global_total_after: number;
  case_total_after: number;
  confirmation_required: string;
  mode?: string;
  before_snapshot: SigmaRuleLibrarySnapshot | null;
  after_snapshot: SigmaRuleLibrarySnapshot;
};

export type RuleRunActionResult = {
  ok: boolean;
  run: RuleRun;
  message: string;
};

export type RuleRunBulkActionResult = {
  matched: number;
  updated: number;
  deleted: number;
  skipped: number;
  skipped_reasons: Record<string, number>;
  created_run_ids: string[];
  errors: string[];
  warnings?: string[];
};

export type SearchResponse = {
  total: number;
  total_relation: string;
  has_more: boolean;
  page: number;
  page_size: number;
  total_pages: number;
  total_pages_visible: number;
  deep_pagination_supported: boolean;
  result_window_limit: number;
  has_more_beyond_window: boolean;
  result_profile: {
    is_homogeneous: boolean;
    artifact_types: string[];
    event_categories: string[];
    recommended_view: string;
  };
  items: Record<string, unknown>[];
};

export type ProcessTreeNode = {
  id: string;
  pid: number | null;
  name: string | null;
  path: string | null;
  command_line: string | null;
  user: string | null;
  sid: string | null;
  host: string | null;
  first_seen: string | null;
  last_seen: string | null;
  source_type?: string | null;
  source_event_id?: string | null;
  source_events: string[];
  risk_score: number;
  risk_reasons: string[];
  badges: string[];
  data_quality: string[];
  confidence: string;
  parent_entity_id?: string | null;
  parent_pid?: number | null;
  parent_name?: string | null;
  parent_link_status?: string | null;
  parent_link_reason?: string | null;
  parent_link_confidence?: string | null;
  parent_fields?: {
    parent_entity_id?: string | null;
    parent_pid?: number | null;
    parent_name?: string | null;
    host?: string | null;
    first_seen?: string | null;
  } | null;
};

export type ProcessTreeEdge = {
  id?: string;
  source: string;
  target: string;
  type: string;
  confidence: string;
  source_event_id?: string | null;
  timestamp?: string | null;
  reason: string;
  summary?: string | null;
  weight?: number | null;
  risk?: number | null;
};

export type ProcessTreeGraph = {
  case_id: string;
  evidence_id: string | null;
  scope: string;
  nodes: ProcessTreeNode[];
  edges: ProcessTreeEdge[];
  groups?: Array<Record<string, unknown>>;
  omitted_counts?: Record<string, number>;
  truncated?: boolean;
  summary: Record<string, unknown>;
};

export type ProcessTreeBundle = {
  graph: ProcessTreeGraph;
  report: Record<string, unknown>;
  sample_chains: Array<Record<string, unknown>>;
};

export type ProcessTreeExpansion = {
  base_node?: ProcessTreeNode | null;
  added_nodes: ProcessTreeNode[];
  added_edges: ProcessTreeEdge[];
  activity_groups?: Array<Record<string, unknown>>;
  omitted_counts?: Record<string, number>;
  warnings?: string[];
  summary?: Record<string, unknown>;
  command_history?: Record<string, unknown>;
};

export type ProcessTreeFocused = {
  focus_node?: ProcessTreeNode | null;
  parents: ProcessTreeNode[];
  children: ProcessTreeNode[];
  siblings: ProcessTreeNode[];
  activity_groups?: Array<Record<string, unknown>>;
  nodes: ProcessTreeNode[];
  edges: ProcessTreeEdge[];
  omitted_counts?: Record<string, number>;
  warnings?: string[];
  identity_resolution?: {
    method?: string | null;
    confidence?: string | null;
    ambiguous_candidates?: ProcessTreeNode[];
    parent_explanation?: string | null;
    target_identity_matches?: boolean | null;
    requested_source_event_id?: string | null;
    requested_process_guid?: string | null;
  };
};

export type ExecutionStory = {
  target?: ProcessTreeNode | null;
  target_node_id?: string | null;
  default_selected_node_id?: string | null;
  requested_target?: Record<string, unknown>;
  resolved_target?: Record<string, unknown> | null;
  auto_focus_reason?: "explicit_command_history_row" | "risk_based_fallback" | "candidate_child" | "manual" | string;
  story: {
    summary: string;
    parent_sentence: string;
    children_sentence: string;
    activity_sentence: string;
    risk_sentence: string;
  };
  parents: ProcessTreeNode[];
  children: ProcessTreeNode[];
  siblings: ProcessTreeNode[];
  activity_groups: {
    items: Array<Record<string, unknown>>;
    omitted_counts?: Record<string, number>;
  };
  commands: Array<Record<string, unknown>>;
  source_events: string[];
  visual_tree: {
    nodes: ProcessTreeNode[];
    edges: ProcessTreeEdge[];
  };
  event_summary?: Record<string, unknown>;
  candidate_processes?: ProcessTreeNode[];
  nearby?: Record<string, unknown>;
  recommended_action?: string;
  quality: {
    confidence: string;
    missing_parent: boolean;
    ambiguous_pid: boolean;
    warnings: string[];
    identity_resolution?: ProcessTreeFocused["identity_resolution"];
    exact_story?: boolean;
    origin?: "search_event" | "command_history" | "direct_search" | "advanced_graph" | string;
    filter_scope?: "exact_chain" | "extra_context" | "candidate_search" | "advanced_graph" | string;
    visual_tree_contains_target?: boolean;
    target_quality?: "exact" | "related" | "generic" | string;
    identity_method?: string | null;
    recommended_action?: string | null;
    recommendations?: string[];
    activity_lazy?: boolean;
    response_mode?: "full" | "lightweight" | string;
    cache?: { hit?: boolean; ttl_seconds?: number };
  };
};

export type CommandHistorySupportingEvent = {
  event_id?: string | null;
  stable_event_id?: string | null;
  source_type: string;
  windows_event_id?: number | string | null;
  timestamp?: string | null;
  source_file?: string | null;
  artifact_type?: string | null;
  parser?: string | null;
};

export type CommandHistoryItem = {
  id: string;
  case_id: string;
  evidence_id?: string | null;
  host?: string | null;
  timestamp?: string | null;
  timestamp_status: "forensic" | "derived" | "missing" | "suspicious" | "undated" | "process_creation_time";
  command: string;
  command_normalized?: string;
  shell: string;
  launcher?: string | null;
  launcher_path?: string | null;
  shell_family?: string | null;
  classification_confidence?: "high" | "medium" | "low" | string | null;
  parent_shell?: string | null;
  parent_context?: string | null;
  source_type: string;
  source_category?: string | null;
  source_plugin_or_parser?: string | null;
  evidence_name?: string | null;
  run_id?: string | null;
  process_entity_id?: string | null;
  navigation_target?: Record<string, unknown> | null;
  raw_reference?: Record<string, unknown> | null;
  artifact_type?: string | null;
  artifact_id?: string | null;
  source_event_id?: string | null;
  parser?: string | null;
  windows_event_id?: string | number | null;
  source_file?: string | null;
  line_number?: number | null;
  user?: string | null;
  process: {
    name?: string | null;
    executable?: string | null;
    pid?: string | number | null;
    guid?: string | null;
    command_line?: string | null;
  };
  parent_process: {
    name?: string | null;
    executable?: string | null;
    pid?: string | number | null;
    guid?: string | null;
    command_line?: string | null;
  };
  working_directory?: string | null;
  risk_score: number;
  risk_reasons: string[];
  confidence: "high" | "medium" | "low";
  dedupe_key?: string;
  raw_payload?: string | null;
  registry_command?: {
    command_line?: string | null;
    registry_path?: string | null;
    operation?: string | null;
    confidence?: "command_evidence" | string | null;
    confirmed_by_registry_event?: boolean;
    linked_registry_event_ids?: string[];
    key_entity?: string | null;
    snippet?: string | null;
  } | null;
  supporting_events: CommandHistorySupportingEvent[];
  linked_search_url: string;
};

export type CommandHistoryResponse = {
  total: number;
  page: number;
  page_size: number;
  sort?: "timestamp_asc" | "timestamp_desc" | string;
  sort_by?: "timestamp" | string;
  sort_order?: "asc" | "desc" | string;
  items: CommandHistoryItem[];
  warnings?: string[];
  facets: {
    shell: Record<string, number>;
    family?: Record<string, number>;
    launcher?: Record<string, number>;
    confidence?: Record<string, number>;
    source_type: Record<string, number>;
    user: Record<string, number>;
    host: Record<string, number>;
    risk: Record<string, number>;
  };
  summary: {
    commands_total: number;
    suspicious_total: number;
    high_confidence: number;
    with_command_line: number;
    with_supporting_events: number;
  };
};

export type PaginatedDetections = {
  items: Detection[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
};

export type DetectionSummaryRuleGroup = {
  rule_id: string | null;
  rule_name: string;
  severity: string | null;
  count: number;
  new_count: number;
  reviewed_count: number;
  dismissed_count: number;
  confirmed_count: number;
  unique_hosts: number;
  unique_users: number;
  unique_artifact_types: number;
  unique_source_files: number;
  first_seen: string | null;
  last_seen: string | null;
  sample_entities: string[];
  sample_source_files: string[];
  sample_event_ids: string[];
  percentage?: number;
};

export type DetectionSummaryBucket = {
  key: string;
  count: number;
};

export type DetectionSummary = {
  total: number;
  state?: {
    active: number;
    soft_deleted: number;
    dismissed: number;
    reviewed: number;
    confirmed: number;
  };
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  by_rule: DetectionSummaryRuleGroup[];
  by_host: DetectionSummaryBucket[];
  by_user: DetectionSummaryBucket[];
  by_evidence: DetectionSummaryBucket[];
  by_artifact_type: DetectionSummaryBucket[];
  by_source_file: DetectionSummaryBucket[];
  by_rule_run: DetectionSummaryBucket[];
  top_noisy_rules: DetectionSummaryRuleGroup[];
  new_vs_reviewed: Record<string, number>;
};

export type SearchFacets = Record<string, Record<string, number>>;

export type FileHistoryEvent = {
  timestamp: string | null;
  source: "mft" | "usn";
  label: string;
  host: string | null;
  evidence_id: string | null;
  mft_entry_number?: string | null;
  in_use?: boolean | null;
  extension?: string | null;
  usn_reason?: string | null;
  usn_file_reference?: string | null;
};

export type FileHistoryResponse = {
  path: string;
  events: FileHistoryEvent[];
  mft_records: number;
  usn_records: number;
};

export type DetectionFacets = {
  engines: Array<{ value: string; count: number }>;
  sources: Array<{ value: string; count: number }>;
  severities: Array<{ value: string; count: number }>;
  statuses: Array<{ value: string; count: number }>;
  rule_names: Array<{ value: string; count: number }>;
  hosts: Array<{ value: string; count: number }>;
  matched_object_types: Array<{ value: string; count: number }>;
  evidences: Array<{ id: string; name: string; count: number }>;
  artifacts: Array<{ value: string; count: number }>;
  has_linked_event: Array<{ value: boolean; count: number }>;
  has_file_target: Array<{ value: boolean; count: number }>;
};

export type DetectionBulkFilterSet = {
  case_id?: string;
  source?: string;
  engine?: string;
  rule_id?: string;
  rule_run_id?: string;
  import_run_id?: string;
  source_pack?: string;
  severity?: string;
  status?: string;
  rule_name?: string;
  evidence_id?: string;
  host?: string;
  user?: string;
  artifact_type?: string;
  source_file?: string;
  matched_object_type?: string;
  q?: string;
  has_linked_event?: boolean;
  has_file_target?: boolean;
  created_from?: string;
  created_to?: string;
  orphaned_only?: boolean;
  run_type?: string;
};

export type DetectionBulkPreviewResult = {
  matched: number;
  by_source: Record<string, number>;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  by_rule: Array<{ rule_id: string | null; title: string; count: number }>;
  by_run: Array<{ rule_run_id: string; count: number }>;
  orphaned_rule_count: number;
  protected_count: number;
  warnings: string[];
};

export type DetectionBulkActionResult = {
  matched: number;
  updated: number;
  deleted: number;
  skipped: number;
  errors: string[];
  warnings: string[];
  activity_id?: string | null;
};

export type SiemFieldInfo = {
  name: string;
  type: string;
  searchable: boolean;
  aggregatable: boolean;
  count?: number;
  sample_values?: string[];
};

export type SiemFieldsResponse = {
  indexed_fields: SiemFieldInfo[];
  normalized_fields: SiemFieldInfo[];
  raw_fields_sample: Array<{ name: string; count: number; sample_values: string[]; searchable: boolean; aggregatable: boolean }>;
  unmapped_raw_fields: Array<{ name: string; count: number; sample_values: string[]; searchable: boolean; aggregatable: boolean }>;
  missing_common_fields: Array<{ field: string; missing_count: number }>;
  message?: string;
};

export type SiemFieldFilter = {
  field: string;
  operator: "eq" | "neq" | "contains" | "exists" | "not_exists" | "gte" | "lte";
  value?: string | number | boolean | null;
};

export type SiemExternalLinks = {
  case_filter: string;
  kql_or_lucene_query: string;
  copyable_filters: Record<string, string>;
};

export type EvidenceManifest = {
  evidence_id: string;
  case_id: string;
  original_filename: string;
  sha256: string | null;
  size_bytes?: number | null;
  evidence_type: string;
  mime_type?: string | null;
  detected_type?: string | null;
  uploaded_by?: string | null;
  uploaded_by_user_id?: string | null;
  uploaded_at?: string | null;
  host?: { id: string; name: string } | null;
  integrity_status?: string;
  integrity_checked_at?: string | null;
  processing_status?: string;
  last_processed_at?: string | null;
  events?: EvidenceCustodyEvent[];
  source_tool?: string | null;
  created_at?: string | null;
  processed_at?: string | null;
  files?: Array<{ path: string; size: number; sha256: string | null; extension: string; ignored: boolean; reason: string | null }>;
  artifacts?: Array<{
    name: string;
    source_path: string;
    artifact_type: string;
    parser: string;
    profile: string | null;
    record_count: number;
    status: string;
    reason?: string | null;
    planned_parser?: string | null;
  }>;
  stats?: Record<string, number>;
  errors?: Array<Record<string, unknown>>;
};

export type IngestPlanCandidate = {
  candidate_id: string;
  source_path: string;
  relative_path: string;
  artifact_type: string;
  parser: string;
  enabled: boolean;
  reason: string;
  fingerprint: string;
  size: number | null;
  mtime: string | null;
  status: string;
  supported?: boolean;
  warnings?: string[];
  display_name?: string | null;
  category?: string | null;
  profile?: string | null;
  can_run_later?: boolean;
  suggested_action?: string | null;
  evtx_channel?: string | null;
};

export type EvidenceReprocessPreview = {
  evidence_id: string;
  previous_plan_available: boolean;
  mode: "previous_selection" | "choose_again" | "full_rediscovery" | "manual_selection";
  summary: {
    previous_selected: number;
    available_again: number;
    missing: number;
    changed: number;
    new_candidates: number;
    unsupported: number;
    selected_by_artifact_type?: Record<string, number>;
    selected_by_parser?: Record<string, number>;
  };
  selected_candidates: IngestPlanCandidate[];
  missing_candidates: IngestPlanCandidate[];
  new_candidates: IngestPlanCandidate[];
  changed_candidates: IngestPlanCandidate[];
  warnings: string[];
  previous_plan?: Record<string, unknown> | null;
};

export type RuleListResponse = {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: Rule[];
};

export type RuleSetListResponse = {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: RuleSet[];
};

export type SystemStatus = {
  cpu: { percent: number; count: number };
  memory: { total: number; used: number; percent: number };
  disk: {
    data_dir_total: number;
    data_dir_used: number;
    data_dir_free?: number;
    data_dir_percent: number;
    status?: "healthy" | "degraded" | "critical" | string;
    warning_threshold_percent?: number;
    critical_threshold_percent?: number;
  };
  queues: Record<string, { queued: number; started: number; failed: number; finished: number }>;
  opensearch: {
    available: boolean;
    cluster_status: string;
    heap_used_percent: number | null;
    indices: number;
    docs_count: number;
    write_blocked?: boolean | null;
    ingest_writable?: boolean | null;
    watermark_risk?: "low" | "medium" | "high" | "unknown" | string;
    blocking_reasons?: string[];
  };
  workers: { active: number; known: string[] };
  disk_image_adapters?: {
    formats: Array<{ key: string; ready: boolean; supported: boolean; reason?: string | null }>;
    tools: Record<string, string | null>;
  };
  evtx_parser_backends?: {
    evtxecmd?: { available?: boolean; version?: string; path?: string; supports_csv?: boolean; supports_json?: boolean };
    evtx_raw_python?: { available?: boolean; role?: string };
  };
  settings: Record<string, unknown>;
  deployment: Record<string, unknown>;
};

// Activation state of optional capabilities (GET /api/system/capabilities).
export type SystemCapabilities = {
  memory: { enabled: boolean };
};

export type UpdateCommitSummary = { sha: string; title: string; date?: string | null; is_merge?: boolean };

export type UpdateStatus = {
  enabled: boolean;
  repository: string;
  branch: string;
  running_commit: string | null;
  interval_hours: number;
  state: "disabled" | "not_configured" | "unknown_commit" | "unreachable" | "not_comparable" | "update_available" | "up_to_date";
  checked_at?: string;
  last_good_check_at?: string;
  last_error?: string;
  error?: string;
  commits_behind?: number;
  commits_ahead?: number;
  latest_commit?: UpdateCommitSummary | null;
  commits?: UpdateCommitSummary[];
  compare_url?: string;
};

export type InstanceSettingValue = boolean | number | string;

export type InstanceSettingEntry = {
  key: string;
  group: "general" | "ingest" | "disk" | "memory" | string;
  label: string;
  description: string;
  value_type: "bool" | "int" | "choice";
  unit: "bytes" | "seconds" | "minutes" | null;
  min: number | null;
  max: number | null;
  choices: string[];
  env_value: InstanceSettingValue;
  override: InstanceSettingValue | null;
  running_value: InstanceSettingValue;
  applies: "live" | "restart";
  services: string[];
  pending_restart: boolean;
};

export type InstanceSettingsResponse = {
  settings: InstanceSettingEntry[];
  read_only: Array<{ key: string; value: InstanceSettingValue | null; reason: string }>;
  restart_services: string[];
  restart_command: string | null;
};

export type HostAgentRequest = {
  id: string;
  action: "restart" | "upgrade" | "memory" | null;
  services: string[];
  /** Memory requests only: "on" or "off". */
  memory?: "on" | "off" | null;
  requested_by?: string | null;
  requested_at?: string | null;
  state: "queued" | "running" | "done" | "failed" | "refused" | string;
  step?: string | null;
  message?: string | null;
  exit_code?: number | null;
  started_at?: string | null;
  finished_at?: string | null;
  log_tail?: string;
};

export type HostAgentState = {
  available: boolean;
  seen_seconds_ago?: number | null;
  busy?: string | null;
  active_jobs: { total: number; queues: Record<string, number> } | null;
  requests: HostAgentRequest[];
};

export type MemoryModuleState = {
  enabled: boolean;
  /** Whether a memory worker listens on the memory queue; null when the queue could not be read. */
  worker_online: boolean | null;
  queue: string;
};

export type SystemVersionInfo = {
  app_version: string;
  vendor_id: string;
  build_channel: string;
  build_fingerprint: string;
  notice: string;
};

export type PerformanceSettingEntry = {
  name: string;
  key: string;
  category: string;
  group?: string;
  scope?: "runtime" | "deployment" | "read_only";
  description: string;
  value_type?: string;
  min?: number;
  max?: number;
  current_value: unknown;
  pending_value: unknown;
  effective_value: unknown;
  requires_restart: string;
  requires_restart_services?: string[];
  editable?: boolean;
  applies_immediately: boolean;
};

export type PerformanceState = {
  profile: "safe" | "balanced" | "performance" | "max" | "custom";
  effective_settings: Record<string, unknown>;
  pending_settings: Record<string, unknown>;
  requires_restart: string[];
  restart_supported?: boolean;
  restart_method?: "manual" | string;
  services_to_restart?: string[];
  restart_instructions?: {
    title: string;
    description: string;
    commands: Array<{ label: string; command: string }>;
    notes: string[];
  };
  system: {
    cpu_count: number;
    cpu_count_host?: number | null;
    cpu_count_container?: number | null;
    cpu_percent: number;
    memory_total_bytes: number;
    memory_available_bytes: number;
    memory_container_limit_bytes?: number | null;
    memory_used_percent: number;
    disk_total_bytes: number;
    disk_free_bytes: number;
    disk_used_percent: number;
    disk_status?: "healthy" | "degraded" | "critical" | string;
    disk_warning_threshold_percent?: number;
    disk_critical_threshold_percent?: number;
    storage_used_bytes: number;
    warnings: string[];
    allowed_roots: string[];
    allow_host_path_import: boolean;
  };
  evidence_storage?: StorageCapabilities;
  deployment?: {
    restart_enabled: boolean;
    can_edit_deployment_settings: boolean;
    restart_commands: string[];
    restart_supported?: boolean;
    restart_method?: "manual" | string;
    services_to_restart?: string[];
    restart_instructions?: {
      title: string;
      description: string;
      commands: Array<{ label: string; command: string }>;
      notes: string[];
    };
    pending_changes: Array<{
      name: string;
      key: string;
      old_value: unknown;
      new_value: unknown;
      scope: string;
      status: string;
      requires_restart_services: string[];
      diagnostic?: {
        setting_key: string;
        setting_name: string;
        current_value: unknown;
        expected_value: unknown;
        affected_services: string[];
        change_location?: {
          type: string;
          path: string;
          variable?: string | null;
          compose_reference?: string | null;
        };
        reason?: string;
        steps?: string[];
        commands?: string[];
      };
    }>;
  };
  services: {
    backend: Record<string, unknown>;
    worker: Record<string, unknown>;
    frontend: Record<string, unknown>;
    opensearch: Record<string, unknown>;
    queues: Record<string, { queued: number; started: number; failed: number; finished: number }>;
  };
  resources?: {
    cpu_count_host: number | null;
    cpu_count_container: number | null;
    effective_cpu_count?: number | null;
    memory_total: number | null;
    memory_host_total?: number | null;
    memory_visible_total?: number | null;
    memory_available: number | null;
    memory_container_limit: number | null;
    memory_limit_source?: string | null;
    memory_explanation?: string | null;
    disk_free: number | null;
    disk_status?: "healthy" | "degraded" | "critical" | string;
    disk_used_percent?: number | null;
    opensearch_health: string | null;
    opensearch_heap_percent: number | null;
    opensearch_disk_watermark: Record<string, unknown> | null;
    opensearch_write_blocked?: boolean | null;
    opensearch_ingest_writable?: boolean | null;
    opensearch_watermark_risk?: "low" | "medium" | "high" | "unknown" | string;
    redis_queue_status: Record<string, { queued: number; started: number; failed: number; finished: number }>;
    active_workers: number | null;
    worker_queues: Record<string, string[]>;
    current_concurrency: Record<string, unknown> & {
      desired_ingest_parallelism?: number | null;
      effective_ingest_parallelism?: number | null;
      ingest_parallelism_reason?: string | null;
      ingest_parallelism?: number | null;
    };
    current_profile: string;
    warnings: string[];
  };
  queue_architecture?: {
    current_worker_queues: Record<string, string[]>;
    recommended_workers: string[];
    recommended_queues: string[];
    mode: string;
  };
  settings: PerformanceSettingEntry[];
  profiles: Record<string, Record<string, unknown>>;
  recommendation: {
    recommended_profile: "safe" | "balanced" | "performance" | "max";
    reasons: string[];
    warnings: string[];
    estimated_changes?: Record<string, unknown>;
  };
};

export type PerformancePatchResponse = {
  saved: boolean;
  profile: "safe" | "balanced" | "performance" | "max" | "custom";
  updated: string[];
  runtime_applied: string[];
  requires_restart: string[];
  applied_now?: string[];
  pending_restart?: string[];
  services_to_restart?: string[];
  restart_supported?: boolean;
  restart_method?: "manual" | string;
  restart_instructions?: {
    title: string;
    description: string;
    commands: Array<{ label: string; command: string }>;
    notes: string[];
  };
  warnings: string[];
  effective_after_restart: PerformanceState;
};

export type PerformanceRestartResponse = {
  accepted: boolean;
  services: string[];
  restart_enabled: boolean;
  message: string;
  restart_supported?: boolean;
  restart_method?: "manual" | string;
  services_to_restart?: string[];
  restart_instructions?: {
    title: string;
    description: string;
    commands: Array<{ label: string; command: string }>;
    notes: string[];
  };
};

export type SystemSettingsResponse = {
  runtime: Record<string, unknown>;
  deployment: Record<string, unknown>;
  meta: Record<string, { category: string; description: string; requires_restart: boolean }>;
};

export type SystemSettingsPatchResponse = {
  updated: string[];
  requires_restart: string[];
  runtime_applied: string[];
  warnings: string[];
  settings: Record<string, unknown>;
};

export type InvestigationSummary = {
  total_events: number;
  event_count_info?: {
    count: number;
    relation: string;
    source: string;
  };
  counts: {
    detections: number;
    findings: number;
  };
  events_by_category: Record<string, number>;
  events_by_severity: Record<string, number>;
  top_hosts: Array<{ key: string; count: number }>;
  top_users: Array<{ key: string; count: number }>;
  top_processes: Array<{ key: string; count: number }>;
  top_executables: Array<{ key: string; count: number }>;
  top_powershell_commands: number;
  top_domains: Array<{ key: string; count: number }>;
  top_source_ips: Array<{ key: string; count: number }>;
  top_destination_ips: Array<{ key: string; count: number }>;
  service_install_events: number;
  scheduled_task_events: number;
  failed_logons: number;
  successful_logons: number;
  rdp_events: number;
  deleted_files: number;
  suspicious_events: number;
  detections_count: number;
  findings_count: number;
  recent_high_severity_events: Record<string, unknown>[];
  suspicious_process_events: Record<string, unknown>[];
  persistence_events: Record<string, unknown>[];
  deleted_file_events: Record<string, unknown>[];
  powershell_events: Record<string, unknown>[];
};

export type SemiAutoActivity = {
  id: string;
  activity_type: string;
  title: string;
  timestamp: string | null;
  host: string | null;
  user: string | null;
  summary: string;
  severity: string;
  confidence: number;
  tags: string[];
  key_fields: Record<string, unknown>;
  evidence_refs: string[];
  related_events: string[];
  suspicious_reasons: string[];
};

export type SemiAutoAnalysis = {
  case_id: string;
  generated_at: string;
  time_range?: {
    from: string | null;
    to: string | null;
  };
  summary: {
    [key: string]: number | undefined;
    total_events: number;
    total_activities: number;
    program_executions: number;
    powershell_executions: number;
    downloads: number;
    deleted_files: number;
    services_created: number;
    scheduled_tasks_created: number;
    logons: number;
    rdp_sessions: number;
    defender_detections: number;
    detected_downloads?: number;
    detected_executions?: number;
    quarantined_items?: number;
    remediation_failures?: number;
    suspicious_findings: number;
    account_changes?: number;
    anti_forensics?: number;
    usb_devices?: number;
    user_activity?: number;
  };
  sections: Record<string, SemiAutoActivity[]>;
};

export type SemiAutoAnalysisStatus = {
  id?: string;
  status: "idle" | "queued" | "running" | "completed" | "failed" | "cancelled";
  progress_pct: number;
  current_phase: string | null;
  phases: string[];
  parameters: {
    time_from?: string | null;
    time_to?: string | null;
  };
  metrics: Record<string, unknown>;
  result: SemiAutoAnalysis | null;
  error_message: string | null;
  cancel_requested: boolean;
  job_id: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string | null;
  updated_at: string | null;
};

export type MemoryArtifactList = {
  document_type: string;
  selected_run: string | null;
  total: number;
  page: number;
  page_size: number;
  items: Array<Record<string, unknown> & { document_id: string }>;
  facets: Record<string, unknown>;
  normalization_version: string;
};

export type MemorySearchResult = {
  result_id: string;
  artifact_type: string;
  artifact_family: string;
  case_id: string;
  evidence_id: string;
  evidence_name?: string | null;
  memory_run_id?: string | null;
  plugin_run_id?: string | null;
  profile_id?: string | null;
  source_plugin?: string | null;
  process_entity_id?: string | null;
  pid?: number | null;
  ppid?: number | null;
  process_name?: string | null;
  timestamp?: string | null;
  timestamp_source?: string | null;
  title: string;
  summary?: string | null;
  matched_fields: string[];
  matched_terms: string[];
  provenance: Record<string, unknown>;
  raw_reference: Record<string, unknown>;
  navigation_target: {
    tab: string;
    target_tab: string;
    artifact_family?: string | null;
    artifact_type?: string | null;
    artifact_id?: string | null;
    run_id?: string | null;
    evidence_id?: string | null;
    process_entity_id?: string | null;
    pid?: number | null;
  };
  normalization_warning?: string | null;
  raw?: Record<string, unknown>;
};

export type MemorySearchResponse = {
  case_id: string;
  evidence_id: string;
  evidence_name?: string | null;
  query: string;
  query_interpretation: string;
  selected_run_context: Record<string, unknown>;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  sort: string;
  results: MemorySearchResult[];
  facets: Record<string, Record<string, number>>;
  coverage: {
    artifact_families_available: string[];
    families_not_run: string[];
    completed_empty: string[];
    raw_only_fallback: boolean;
    normalization_warnings: string[];
    raw_only_families: string[];
    rejected_row_counts: Record<string, number>;
  };
  warnings: string[];
};

export type MemorySearchParams = {
  evidence_id: string;
  query?: string;
  artifact_types?: string[];
  run_id?: string;
  page?: number;
  page_size?: number;
  sort?: string;
  pid?: number;
  ppid?: number;
  process_name?: string;
  source_plugin?: string;
  protocol?: string;
  state?: string;
  local_address?: string;
  local_port?: number;
  remote_address?: string;
  remote_port?: number;
  has_process?: boolean;
  warnings_only?: boolean;
  mixed_run?: boolean;
};

export type MemoryTimelineCorrelation = {
  correlation_id: string;
  left_artifact_id: string;
  right_artifact_id: string;
  left_artifact_type: string;
  right_artifact_type: string;
  process_entity_id?: string | null;
  correlation_type: string;
  confidence: "exact" | "high" | "medium" | "low" | string;
  confidence_score?: number;
  reasons: string[];
  matched_fields: string[];
  time_delta_seconds?: number | null;
  contradictory_fields: string[];
  source_provenance: Record<string, unknown>;
  created_by_rule_version: string;
  navigation_targets: Record<string, unknown>;
};

export type MemoryTimelineEvent = {
  event_id: string;
  case_id: string;
  evidence_id?: string | null;
  memory_context_id?: string | null;
  memory_run_id?: string | null;
  artifact_type: string;
  artifact_family: string;
  event_kind: string;
  occurred_at?: string | null;
  occurred_at_end?: string | null;
  timestamp_source?: string | null;
  timestamp_semantics: string;
  timestamp_precision: string;
  timestamp_confidence: string;
  timestamp_timezone?: string | null;
  is_undated: boolean;
  process_entity_id?: string | null;
  pid?: number | null;
  ppid?: number | null;
  process_name?: string | null;
  executable_path?: string | null;
  command_line_summary?: string | null;
  local_endpoint?: { address?: string | null; port?: number | null } | null;
  remote_endpoint?: { address?: string | null; port?: number | null } | null;
  source_plugin?: string | null;
  source_parser?: string | null;
  title: string;
  summary?: string | null;
  provenance: Record<string, unknown>;
  raw_reference: Record<string, unknown>;
  navigation_target: Record<string, unknown>;
  normalization_warnings: string[];
  correlations: MemoryTimelineCorrelation[];
};

export type MemoryTimelineResponse = {
  items: MemoryTimelineEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  time_range: Record<string, unknown>;
  selected_evidence: Record<string, unknown> | null;
  selected_memory_context: Record<string, unknown>;
  event_kind_counts: Record<string, number>;
  artifact_family_counts: Record<string, number>;
  timestamp_quality_summary: Record<string, number>;
  correlated_event_count: number;
  undated_count: number;
  warnings: string[];
  coverage: Record<string, unknown>;
};

export type MemoryTimelineParams = {
  evidence_id: string;
  memory_run_id?: string;
  time_from?: string;
  time_to?: string;
  artifact_families?: string[];
  event_kinds?: string[];
  process_entity_id?: string;
  pid?: number;
  process_name?: string;
  source_plugin?: string;
  source_parser?: string;
  has_correlations?: boolean;
  correlation_confidence?: string;
  include_undated?: boolean;
  page?: number;
  page_size?: number;
  sort_order?: string;
};

export type CommandLineHistoryItem = {
  process_entity_id: string;
  pid: number | null;
  ppid: number | null;
  process_name: string | null;
  command_line: string;
  create_time: string | null;
  exit_time: string | null;
  timestamp_source: string | null;
  visibility: { listed?: boolean; scan_only?: boolean; terminated?: boolean };
  source_plugins: string[];
  source_observations: string[];
  parent_entity_id: string | null;
  findings: string[];
  record_refs: string[];
  // Only when grouped (group_identical): the processes that ran this command line.
  count?: number;
  variants?: number;
  pids?: number[];
  process_names?: string[];
  first_start?: string | null;
  last_start?: string | null;
};

export type CommandLineHistoryResponse = {
  items: CommandLineHistoryItem[];
  total: number;
  page: number;
  page_size: number;
  grouped?: boolean;
  sort_order: string;
  selected_run: { id: string; profile: string; status: string } | null;
  contributing_runs: { id: string; profile: string }[];
  coverage: {
    entities_with_command_lines: number;
    total_entities: number;
    unknown_timestamps: number;
  };
};

export type MemoryArtifactOverview = {
  case_id: string;
  selected_run: string | null;
  run_status: string | null;
  profile: string | null;
  evidence_id: string | null;
  network_connections: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  process_modules: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  module_discrepancies: number;
  kernel_modules: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  drivers: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  handles: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  suspicious_regions: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  vads: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  shell_history: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  files: {
    count: number;
    active_run: MemoryActiveRun | null;
    analysis_state: MemoryFamilyState;
  };
  facets: Record<string, unknown>;
  normalization_version: string;
};

export type MemoryArtifactDetail = {
  document_type: string;
  document_id: string;
  fields: Record<string, unknown>;
  provenance: Record<string, unknown>;
};

// ---------------------------------------------------------------------------
// Experimental Mismatched-Symbol Analysis v1 — types
// ---------------------------------------------------------------------------

export type ExperimentalIdentity = {
  pdb_name: string;
  pdb_guid: string;
  pdb_age: number;
  architecture: string;
};

export type ExperimentalTrustState = {
  enabled: boolean;
  has_active_candidate: boolean;
  has_active_run: boolean;
  run_id: string | null;
  run_status: string | null;
  canary_status: string | null;
  last_completed_at: string | null;
};

export type ExperimentalWarning = {
  warning_version: string;
  warning_text: string;
  checkbox_text: string;
  required_fields: string[];
};

export type ExperimentalCandidate = {
  id: string;
  case_id: string;
  evidence_id: string;
  requirement_id: string;
  cached_symbol_id: string;
  required_identity: ExperimentalIdentity;
  observed_identity: ExperimentalIdentity;
  symbol_match_type: string;
  symbol_warning: string;
  provenance_source_type: string;
  provenance_source_name: string;
  provenance_actor: string;
  pdb_sha256: string;
  isf_sha256: string;
  isf_validation_status: string;
  created_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  revocation_reason: string | null;
};

export type ExperimentalRun = {
  id: string;
  case_id: string;
  evidence_id: string;
  candidate_id: string;
  requirement_id: string;
  cached_symbol_id: string;
  status: string;
  acknowledgement: {
    actor: string | null;
    actor_trust?: string | null;
    acknowledged_at: string | null;
    warning_version: string | null;
    required_identity: ExperimentalIdentity | null;
    observed_identity: ExperimentalIdentity | null;
  };
  canary: {
    status: string;
    score: number | null;
    checks: Array<{ name: string; status: string; detail: string; value?: unknown }>;
    summary: Record<string, unknown>;
    started_at: string | null;
    completed_at: string | null;
    override_required: boolean;
    override_at: string | null;
    override_actor: string | null;
    override_reason: string | null;
  };
  requested_profiles: string[];
  canary_profiles: string[];
  allowed_profiles: string[];
  canary_profile: string;
  canary_plugins: string[];
  profiles_queued: number;
  profiles_completed: number;
  profiles_failed: number;
  profiles_cancelled: number;
  started_at: string | null;
  completed_at: string | null;
  cancelled_at: string | null;
  cancelled_by: string | null;
  cancellation_reason: string | null;
  deleted_at: string | null;
  deleted_by: string | null;
  deletion_reason: string | null;
  created_at: string | null;
  updated_at: string | null;
};

export type ExperimentalRunArtifacts = {
  items: Array<Record<string, unknown>>;
  total: number;
  page: number;
  page_size: number;
  run_status?: string;
  trust_level?: string;
  error?: string;
};

export type ExperimentalExportPayload = {
  warning: string;
  warning_full_text: string;
  trust_level: string;
  run_id: string;
  case_id: string;
  evidence_id: string;
  required_identity: ExperimentalIdentity | null;
  observed_identity: ExperimentalIdentity | null;
  canary: ExperimentalRun["canary"];
  status: string;
  items: Array<Record<string, unknown>>;
  total: number;
};

function buildArtifactQuery(path: string, params: Record<string, unknown> | undefined): string {
  const query = new URLSearchParams();
  if (!params) return path;
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    query.set(key, String(value));
  }
  return query.size ? `${path}?${query.toString()}` : path;
}

export type SourceTableStatus = "pending" | "building" | "ready" | "failed" | "unavailable";

export type SourceTableColumn = {
  index: number;
  name: string;
  numeric: boolean;
  /** No row of the file has a value in this column. */
  empty?: boolean;
};

export type SourceTable = {
  id: string;
  case_id: string;
  evidence_id: string;
  /** "*" is a pending request for every CSV/TSV of the evidence. */
  source_path: string;
  name: string;
  artifact_type: string | null;
  status: SourceTableStatus;
  columns: SourceTableColumn[];
  row_count: number;
  error: string | null;
  created_at: string | null;
  updated_at: string | null;
};

export type SourceTableFilterOp = "contains" | "not_contains" | "equals" | "not_equals" | "empty" | "not_empty";

export type SourceTableFilter = { column: number; op: SourceTableFilterOp; value?: string };

export type SourceTableQuery = {
  q?: string;
  filters?: SourceTableFilter[];
  sort_column?: number | null;
  sort_order?: "asc" | "desc";
};

export type SourceTableRowsResponse = {
  total: number;
  rows: Array<{ row: number; values: string[] }>;
  next_cursor: string | null;
};

export const api = {
  listSourceTables: (caseId: string, evidenceId?: string) =>
    request<{ items: SourceTable[] }>(`/cases/${caseId}/source-tables${evidenceId ? `?evidence_id=${encodeURIComponent(evidenceId)}` : ""}`),
  getSourceTable: (caseId: string, tableId: string) => request<SourceTable>(`/cases/${caseId}/source-tables/${tableId}`),
  requestSourceTables: (caseId: string, evidenceId: string, sourcePaths: string[] | null) =>
    request<{ items: SourceTable[]; queued: boolean }>(`/cases/${caseId}/evidence/${evidenceId}/source-tables`, {
      method: "POST",
      body: JSON.stringify({ source_paths: sourcePaths }),
    }),
  deleteSourceTable: (caseId: string, tableId: string) =>
    request<{ deleted: boolean }>(`/cases/${caseId}/source-tables/${tableId}`, { method: "DELETE" }),
  querySourceTableRows: (caseId: string, tableId: string, payload: SourceTableQuery & { cursor?: string | null; size?: number }) =>
    request<SourceTableRowsResponse>(`/cases/${caseId}/source-tables/${tableId}/rows`, { method: "POST", body: JSON.stringify(payload) }),
  sourceTableColumnValues: (caseId: string, tableId: string, payload: SourceTableQuery & { column: number; size?: number }) =>
    request<{ items: Array<{ value: string; count: number }> }>(`/cases/${caseId}/source-tables/${tableId}/values`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  exportSourceTable: async (caseId: string, tableId: string, payload: SourceTableQuery & { columns?: number[] }) => {
    const response = await apiFetch(`/cases/${caseId}/source-tables/${tableId}/export`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || `HTTP ${response.status}`);
    }
    return { blob: await response.blob(), filename: extractDownloadFilename(response.headers.get("content-disposition"), "table.csv") };
  },
  listAiConversations: (caseId: string) =>
    request<{ conversations: AiConversationSummary[] }>(`/cases/${caseId}/ai/conversations`),
  getAiConversation: (caseId: string, conversationId: string) =>
    request<AiConversationDetail>(`/cases/${caseId}/ai/conversations/${conversationId}`),
  deleteAiConversation: (caseId: string, conversationId: string) =>
    request<{ deleted: boolean }>(`/cases/${caseId}/ai/conversations/${conversationId}`, {
      method: "DELETE",
    }),
  getAiConfig: () => request<AiConfigResponse>("/ai/config"),
  updateAiConfig: (payload: { enabled?: boolean; active_provider?: string; max_tokens?: number }) =>
    request<AiConfigResponse>("/ai/config", { method: "PUT", body: JSON.stringify(payload) }),
  updateAiProvider: (provider: string, payload: AiProviderProbe) =>
    request<AiConfigResponse>(`/ai/providers/${provider}`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteAiProvider: (provider: string) =>
    request<AiConfigResponse>(`/ai/providers/${provider}`, { method: "DELETE" }),
  testAiProvider: (provider: string, payload: AiProviderProbe) =>
    request<AiProviderTestResponse>(`/ai/providers/${provider}/test`, { method: "POST", body: JSON.stringify(payload) }),
  listAiProviderModels: (provider: string, payload: AiProviderProbe) =>
    request<AiProviderModelsResponse>(`/ai/providers/${provider}/models`, { method: "POST", body: JSON.stringify(payload) }),
  getAiStatus: () => request<AiStatusResponse>("/ai/status"),
  getS3Config: () => request<S3ConfigResponse>("/s3/config"),
  updateS3Config: (payload: S3ConfigUpdate) =>
    request<S3ConfigResponse>("/s3/config", { method: "PUT", body: JSON.stringify(payload) }),
  testS3Config: (payload: S3ConfigUpdate & { bucket?: string }) =>
    request<{ ok: boolean; message?: string; error?: string }>("/s3/test", { method: "POST", body: JSON.stringify(payload) }),
  getS3Status: (caseId: string) => request<S3StatusResponse>(`/cases/${caseId}/s3/status`),
  listS3Buckets: (caseId: string) => request<CloudContainerListResponse>(`/cases/${caseId}/s3/buckets`),
  listS3Objects: (caseId: string, params: { bucket?: string; prefix?: string; token?: string }) => {
    const query = new URLSearchParams();
    if (params.bucket) query.set("bucket", params.bucket);
    if (params.prefix) query.set("prefix", params.prefix);
    if (params.token) query.set("token", params.token);
    return request<S3ObjectListResponse>(`/cases/${caseId}/s3/objects?${query.toString()}`);
  },
  startS3Import: (caseId: string, payload: { bucket?: string; key: string; declared_platform?: string }) =>
    request<{ session: EvidenceUploadSessionRead }>(`/cases/${caseId}/s3/import`, { method: "POST", body: JSON.stringify(payload) }),
  registerBundledMemory: (caseId: string, evidenceId: string, payload: { path: string; host_id?: string; provided_host?: string }) =>
    request<{ status: string; upload_session_id: string }>(`/cases/${caseId}/evidences/${evidenceId}/bundled-memory`, { method: "POST", body: JSON.stringify(payload) }),
  listServiceTokens: () => request<ServiceToken[]>("/admin/service-tokens"),
  createServiceToken: (payload: { name: string; expires_in_days?: number | null }) =>
    request<CreatedServiceToken>("/admin/service-tokens", { method: "POST", body: JSON.stringify(payload) }),
  revokeServiceToken: (tokenId: string) => request<ServiceToken>(`/admin/service-tokens/${encodeURIComponent(tokenId)}`, { method: "DELETE" }),
  getAzureBlobConfig: () => request<AzureBlobConfigResponse>("/azure-blob/config"),
  updateAzureBlobConfig: (payload: AzureBlobConfigUpdate) =>
    request<AzureBlobConfigResponse>("/azure-blob/config", { method: "PUT", body: JSON.stringify(payload) }),
  testAzureBlobConfig: (payload: AzureBlobConfigUpdate & { container?: string }) =>
    request<{ ok: boolean; message?: string; error?: string }>("/azure-blob/test", { method: "POST", body: JSON.stringify(payload) }),
  getAzureBlobStatus: (caseId: string) => request<AzureBlobStatusResponse>(`/cases/${caseId}/azure-blob/status`),
  listAzureBlobContainers: (caseId: string) => request<CloudContainerListResponse>(`/cases/${caseId}/azure-blob/containers`),
  listAzureBlobs: (caseId: string, params: { container?: string; prefix?: string; token?: string }) => {
    const query = new URLSearchParams();
    if (params.container) query.set("container", params.container);
    if (params.prefix) query.set("prefix", params.prefix);
    if (params.token) query.set("token", params.token);
    return request<AzureBlobListResponse>(`/cases/${caseId}/azure-blob/objects?${query.toString()}`);
  },
  startAzureBlobImport: (caseId: string, payload: { container?: string; blob: string; declared_platform?: string }) =>
    request<{ session: EvidenceUploadSessionRead }>(`/cases/${caseId}/azure-blob/import`, { method: "POST", body: JSON.stringify(payload) }),
  translateNaturalLanguageSearch: (caseId: string, question: string, provider?: string | null) =>
    request<{ query: string }>(`/cases/${caseId}/ai/nl-search`, { method: "POST", body: JSON.stringify({ question, provider: provider ?? null }) }),
  listCases: (params?: CaseListParams | { queryKey?: unknown }) => request<DfirCase[]>(buildArtifactQuery("/cases", params && "queryKey" in params ? undefined : params)),
  createCase: (payload: Partial<DfirCase>) => request<DfirCase>("/cases", { method: "POST", body: JSON.stringify(payload) }),
  getCase: (caseId: string) => request<DfirCase>(`/cases/${caseId}`),
  getCaseContext: (caseId: string) => request<CaseContextResponse>(`/cases/${caseId}/context`),
  getCaseCapabilities: (caseId: string) => request<CaseCapabilitiesResponse>(`/cases/${caseId}/capabilities`),
  getCaseHosts: (caseId: string) => request<CaseHostsResponse>(`/cases/${caseId}/hosts`),
  getCaseHostCoverage: (caseId: string) => request<CaseHostCoverageResponse>(`/cases/${caseId}/hosts/coverage`),
  getLateralMovement: (caseId: string) => request<LateralMovementResponse>(`/cases/${caseId}/lateral-movement`),
  getMftExtensionAnomalies: (caseId: string, params?: { host?: string; min_files?: number }) => {
    const query = new URLSearchParams();
    if (params?.host) query.set("host", params.host);
    if (params?.min_files) query.set("min_files", String(params.min_files));
    return request<MftExtensionAnomaliesResponse>(`/cases/${caseId}/mft/extension-anomalies${query.size ? `?${query.toString()}` : ""}`);
  },
  getCaseHostFacts: (caseId: string, params: { host_id?: string; evidence_id?: string; fact_type?: string }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value) query.set(key, value);
    }
    return request<CaseHostFactsResponse>(`/cases/${caseId}/host-facts${query.size ? `?${query.toString()}` : ""}`);
  },
  rebuildCaseHostInformation: (caseId: string) =>
    request<{
      case_id: string;
      scanned_events: number;
      host_facts_created: number;
      host_user_facts_created: number;
      hosts: Array<{
        host_id: string;
        host: string;
        identity_sources: Record<string, number>;
        has_identity_source: boolean;
      }>;
      warnings: string[];
    }>(`/cases/${caseId}/host-information/rebuild`, { method: "POST" }),
  getBodyfileSummary: (caseId: string, evidenceId: string) => request<{ evidence_id: string; available: boolean; size_bytes: number | null }>(`/cases/${caseId}/evidences/${evidenceId}/uac/bodyfile/summary`),
  searchBodyfile: (caseId: string, evidenceId: string, params: { path_contains: string; sort?: string; limit?: number }) => {
    const query = new URLSearchParams({ path_contains: params.path_contains, sort: params.sort || "mtime" });
    if (params.limit) query.set("limit", String(params.limit));
    return request<BodyfileSearchResponse>(`/cases/${caseId}/evidences/${evidenceId}/uac/bodyfile?${query.toString()}`);
  },
  getFseventsSummary: (caseId: string, evidenceId: string) => request<FseventsSummary>(`/cases/${caseId}/evidences/${evidenceId}/macos/fsevents/summary`),
  searchFsevents: (caseId: string, evidenceId: string, params: { path_contains: string; changes?: string[]; item_type?: string; limit?: number }) => {
    const query = new URLSearchParams({ path_contains: params.path_contains });
    for (const change of params.changes ?? []) query.append("changes", change);
    if (params.item_type) query.set("item_type", params.item_type);
    if (params.limit) query.set("limit", String(params.limit));
    return request<FseventsSearchResponse>(`/cases/${caseId}/evidences/${evidenceId}/macos/fsevents?${query.toString()}`);
  },
  getCaseHostUsers: (caseId: string, params: { host_id?: string; evidence_id?: string }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value) query.set(key, value);
    }
    return request<CaseHostUsersResponse>(`/cases/${caseId}/host-users${query.size ? `?${query.toString()}` : ""}`);
  },
  getCaseHostUnverifiedProfiles: (caseId: string, params: { host_id?: string; evidence_id?: string }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value) query.set(key, value);
    }
    return request<CaseHostUnverifiedProfilesResponse>(`/cases/${caseId}/host-users/unverified-profiles${query.size ? `?${query.toString()}` : ""}`);
  },
  getCaseHostNetwork: (caseId: string, params: { host_id: string }) =>
    request<CaseHostNetworkResponse>(`/cases/${caseId}/host-network?${new URLSearchParams(params).toString()}`),
  createCaseHost: (caseId: string, payload: { host_name: string; reason?: string | null; analyst?: string | null }) =>
    request<{ case_id: string; host: CaseContextHostSummary; created: boolean }>(`/cases/${caseId}/hosts`, { method: "POST", body: JSON.stringify(payload) }),
  mergeCaseHosts: (caseId: string, payload: { canonical_host_id: string; aliases: string[]; reason?: string | null; analyst?: string | null }) =>
    request<{ case_id: string; host: CaseContextHostSummary }>(`/cases/${caseId}/hosts/merge`, { method: "POST", body: JSON.stringify(payload) }),
  addCaseHostAliases: (caseId: string, hostId: string, payload: { aliases: string[]; reason?: string | null }) =>
    request<{ case_id: string; host: CaseContextHostSummary }>(`/cases/${caseId}/hosts/${hostId}/aliases`, { method: "POST", body: JSON.stringify(payload) }),
  dismissCaseHostCandidate: (caseId: string, payload: { key: string; reason?: string | null }) =>
    request<{ case_id: string; dismissed: string }>(`/cases/${caseId}/hosts/candidates/dismiss`, { method: "POST", body: JSON.stringify(payload) }),
  renameCaseHost: (caseId: string, hostId: string, payload: { display_name?: string | null; canonical_name?: string | null; reason?: string | null; analyst?: string | null }) =>
    request<{ case_id: string; host: CaseContextHostSummary }>(`/cases/${caseId}/hosts/${hostId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  splitCaseHostAlias: (caseId: string, hostId: string, aliasId: string, params?: { reason?: string; analyst?: string }) => {
    const search = new URLSearchParams();
    if (params?.reason) search.set("reason", params.reason);
    if (params?.analyst) search.set("analyst", params.analyst);
    const suffix = search.toString() ? `?${search.toString()}` : "";
    return request<{ case_id: string; detached_host: CaseContextHostSummary; source_host_id: string }>(`/cases/${caseId}/hosts/${hostId}/aliases/${aliasId}${suffix}`, { method: "DELETE" });
  },
  getCaseHostAudit: (caseId: string) => request<CaseHostAuditResponse>(`/cases/${caseId}/hosts/audit`),
  getCaseHostDeletionPreview: (caseId: string, hostId: string) =>
    request<CaseHostDeletionPreview>(`/cases/${caseId}/hosts/${hostId}/deletion-preview`),
  deleteCaseHost: (caseId: string, hostId: string, payload: { target_host_id?: string | null; reason?: string | null; analyst?: string | null }) =>
    request<{ case_id: string; deleted_host_id: string; moved_evidence_count: number; target_host_id: string | null; unlinked_findings_count: number }>(
      `/cases/${caseId}/hosts/${hostId}`,
      { method: "DELETE", body: JSON.stringify(payload) },
    ),
  assignEvidenceHost: (evidenceId: string, payload: { host_id: string; reason?: string | null; analyst?: string | null }) =>
    request<{ evidence_id: string; host_id: string; status: string }>(`/evidences/${evidenceId}/assign-host`, { method: "POST", body: JSON.stringify(payload) }),
  unassignEvidenceHost: (evidenceId: string) =>
    request<{ evidence_id: string; status: string }>(`/evidences/${evidenceId}/unassign-host`, { method: "POST", body: JSON.stringify({}) }),
  updateEvidenceHost: (caseId: string, evidenceId: string, payload: { host_id?: string | null; host_name?: string | null; reason?: string | null; analyst?: string | null }) =>
    request<Evidence>(`/cases/${caseId}/evidence/${evidenceId}/host`, { method: "PATCH", body: JSON.stringify(payload) }),
  updateCase: (caseId: string, payload: Partial<DfirCase>) => request<DfirCase>(`/cases/${caseId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  archiveCase: (caseId: string) => request<DfirCase>(`/cases/${caseId}/archive`, { method: "POST" }),
  unarchiveCase: (caseId: string) => request<DfirCase>(`/cases/${caseId}/unarchive`, { method: "POST" }),
  closeCase: (caseId: string) => request<DfirCase>(`/cases/${caseId}/close`, { method: "POST" }),
  reopenCase: (caseId: string) => request<DfirCase>(`/cases/${caseId}/reopen`, { method: "POST" }),
  deleteCase: (caseId: string) => request<void>(`/cases/${caseId}`, { method: "DELETE" }),
  getInvestigationSummary: (caseId: string) => request<InvestigationSummary>(`/cases/${caseId}/investigation-summary`),
  getSemiAutoAnalysis: (caseId: string, options?: { time_from?: string; time_to?: string }) => {
    const query = new URLSearchParams();
    if (options?.time_from) query.append("time_from", options.time_from);
    if (options?.time_to) query.append("time_to", options.time_to);
    return request<SemiAutoAnalysis>(`/cases/${caseId}/analysis/semi-auto${query.size ? `?${query.toString()}` : ""}`);
  },
  getSemiAutoAnalysisStatus: (caseId: string, options?: { time_from?: string; time_to?: string }) => {
    const query = new URLSearchParams();
    if (options?.time_from) query.append("time_from", options.time_from);
    if (options?.time_to) query.append("time_to", options.time_to);
    return request<SemiAutoAnalysisStatus>(`/cases/${caseId}/analysis/semi-auto/status${query.size ? `?${query.toString()}` : ""}`);
  },
  startSemiAutoAnalysis: (caseId: string, options?: { time_from?: string; time_to?: string }) => {
    const query = new URLSearchParams();
    if (options?.time_from) query.append("time_from", options.time_from);
    if (options?.time_to) query.append("time_to", options.time_to);
    return request<SemiAutoAnalysisStatus>(`/cases/${caseId}/analysis/semi-auto/start${query.size ? `?${query.toString()}` : ""}`, { method: "POST" });
  },
  stopSemiAutoAnalysis: (caseId: string, options?: { time_from?: string; time_to?: string }) => {
    const query = new URLSearchParams();
    if (options?.time_from) query.append("time_from", options.time_from);
    if (options?.time_to) query.append("time_to", options.time_to);
    return request<SemiAutoAnalysisStatus>(`/cases/${caseId}/analysis/semi-auto/stop${query.size ? `?${query.toString()}` : ""}`, { method: "POST" });
  },
  exportSemiAutoAnalysisMarkdown: async (caseId: string, options?: { time_from?: string; time_to?: string }) => {
    const query = new URLSearchParams();
    if (options?.time_from) query.append("time_from", options.time_from);
    if (options?.time_to) query.append("time_to", options.time_to);
    const response = await apiFetch(`/cases/${caseId}/analysis/semi-auto/export-markdown${query.size ? `?${query.toString()}` : ""}`);
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || `HTTP ${response.status}`);
    }
    return { blob: await response.blob(), filename: response.headers.get("content-disposition") ?? "" };
  },
  exportSemiAutoAnalysisPdf: async (caseId: string, options?: { time_from?: string; time_to?: string }) => {
    const query = new URLSearchParams();
    if (options?.time_from) query.append("time_from", options.time_from);
    if (options?.time_to) query.append("time_to", options.time_to);
    const response = await apiFetch(`/cases/${caseId}/analysis/semi-auto/export-pdf${query.size ? `?${query.toString()}` : ""}`);
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || `HTTP ${response.status}`);
    }
    return { blob: await response.blob(), filename: response.headers.get("content-disposition") ?? "" };
  },
  listDocs: () => request<DocEntry[]>("/docs"),
  getDoc: (slug: string) => request<DocPage>(`/docs/${slug}`),
  listEvidences: (caseId: string, params?: { host_id?: string | null; host?: string | null }) => request<Evidence[]>(`/cases/${caseId}/evidences${hostScopeQuery(params)}`),
  getMemoryBackendOverview: () => request<MemoryBackendOverview>("/memory/backends"),
  getMemoryOverview: (caseId: string, params?: { host_id?: string | null; host?: string | null }) => request<MemoryOverview>(`/cases/${caseId}/memory${hostScopeQuery(params)}`),
  getMemoryUploadReadiness: (caseId: string, selectedSizeBytes?: number) => {
    const query = selectedSizeBytes && selectedSizeBytes > 0 ? `?selected_size_bytes=${encodeURIComponent(String(selectedSizeBytes))}` : "";
    return request<MemoryUploadReadiness>(`/cases/${caseId}/memory/upload-readiness${query}`);
  },
  getMemoryUploadStatus: (caseId: string, uploadId: string) => request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/${uploadId}`),
  createMemoryUploadSession: (caseId: string, payload: MemoryUploadSessionCreateRequest) =>
    request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads`, { method: "POST", body: JSON.stringify(payload) }),
  directMemoryUpload: (
    caseId: string,
    file: File,
    payload: MemoryUploadSessionCreateRequest,
    options?: { signal?: AbortSignal; onProgress?: (info: { loaded: number; total: number }) => void },
  ) => uploadBlob<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/direct`, file, {
    method: "POST",
    multipart: {
      fieldName: "file",
      filename: file.name,
      fields: {
        filename: payload.filename,
        expected_size_bytes: payload.expected_size_bytes,
        provided_host: payload.provided_host,
        authorization_acknowledged: payload.authorization_acknowledged,
        expected_sha256: payload.expected_sha256,
      },
    },
    signal: options?.signal,
    onProgress: options?.onProgress,
  }),
  uploadMemoryUploadChunk: async (
    caseId: string,
    uploadId: string,
    chunkIndex: number,
    blob: Blob,
    options?: { chunkSha256?: string; signal?: AbortSignal; onProgress?: (info: { loaded: number; total: number }) => void },
  ) => {
    const status = await uploadBlob<MemoryUploadStatus | undefined>(`/cases/${caseId}/memory/uploads/${uploadId}/chunks/${chunkIndex}`, blob, {
      method: "POST",
      multipart: { fieldName: "chunk", filename: `chunk-${chunkIndex}.bin` },
      headers: options?.chunkSha256 ? { "X-Kairon-Chunk-SHA256": options.chunkSha256 } : undefined,
      signal: options?.signal,
      onProgress: options?.onProgress,
    });
    return status ?? request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/${uploadId}`);
  },
  finalizeMemoryUpload: (caseId: string, uploadId: string, payload?: { expected_sha256?: string }) =>
    request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/${uploadId}/finalize`, { method: "POST", body: JSON.stringify(payload ?? {}) }),
  reconcileMemoryUpload: (caseId: string, uploadId: string) => request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/${uploadId}/reconcile`, { method: "POST" }),
  retryMemoryUploadRegistration: (caseId: string, uploadId: string) =>
    request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/${uploadId}/retry-registration`, { method: "POST" }),
  reconcileCaseMemoryUploads: (caseId: string) =>
    request<{ case_id: string; scanned: number; requeued: number; skipped_terminal: number; skipped_inconsistent: number }>(
      `/cases/${caseId}/memory/uploads/reconcile`,
      { method: "POST" },
    ),
  cancelMemoryUpload: (caseId: string, uploadId: string, reason: string) =>
    request<MemoryUploadStatus>(`/cases/${caseId}/memory/uploads/${uploadId}/cancel`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  getActiveMemoryUpload: (caseId: string) =>
    request<MemoryUploadStatus | null>(`/cases/${caseId}/memory/uploads/active`),
  listMemoryEvidences: (caseId: string, params?: { host_id?: string | null; host?: string | null }) => request<MemoryEvidence[]>(`/cases/${caseId}/memory/evidences${hostScopeQuery(params)}`),
  getMemoryEvidenceReadiness: (caseId: string, evidenceId: string) => request<MemoryEvidenceReadiness>(`/cases/${caseId}/memory/evidences/${evidenceId}/readiness`),
  getMemoryEvidenceDiagnostics: (caseId: string, evidenceId: string) =>
    request<{
      case_id: string;
      evidence_id: string;
      file_present: boolean;
      file_size: number;
      expected_size: number;
      size_match: boolean;
      hash_recorded: boolean;
      evidence_registered: boolean;
      worker_ready: boolean;
      worker_online: boolean;
      volatility_executable: boolean;
      volatility_version: string | null;
      cache_readable: boolean;
      last_run_status: string | null;
      last_error_stage: string | null;
      auto_preparation: boolean;
      auto_symbol_probe: boolean;
      auto_symbol_acquire: boolean;
      run_all_enabled: boolean;
    }>(`/cases/${caseId}/memory/evidences/${evidenceId}/diagnostics`),
  repairPreservedMemoryUploads: (caseId: string, dryRun: boolean) =>
    request<Array<Record<string, unknown>>>(`/cases/${caseId}/memory/uploads/repair`, {
      method: "POST",
      body: JSON.stringify({ dry_run: dryRun }),
    }),
  getMemorySymbolCacheStatus: () => request<MemorySymbolCacheStatus>("/memory/symbols/cache"),
  requestMemorySymbolAcquisition: (caseId: string, evidenceId: string, authorizationAcknowledged = false) =>
    request<MemorySymbolRequestCreateResponse>(`/cases/${caseId}/memory/evidences/${evidenceId}/symbols/request`, {
      method: "POST",
      body: JSON.stringify({ authorization_acknowledged: authorizationAcknowledged }),
    }),
  getMemorySymbolRequest: (requestId: string) => request<MemorySymbolRequestStatus>(`/memory/symbols/requests/${requestId}`),
  getMemorySymbolReadiness: (caseId: string, evidenceId: string) =>
    request<MemorySymbolReadiness>(`/cases/${caseId}/memory/evidences/${evidenceId}/symbol-readiness`),
  getMemorySymbolPreparation: (caseId: string, evidenceId: string) =>
    request<MemorySymbolPreparation>(`/cases/${caseId}/memory/evidences/${evidenceId}/symbol-preparation`),
  // Phase 1/2 read-only preparation snapshot -- see the MemoryEvidencePreparation type above.
  getMemoryEvidencePreparation: (caseId: string, evidenceId: string) =>
    request<MemoryEvidencePreparation>(`/cases/${caseId}/memory/evidences/${evidenceId}/preparation`),
  // Phase 3 -- evidence-scoped Linux ISF validation. Not an admin route.
  // Validation runs asynchronously on the memory-worker (the backend API
  // process cannot write /volatility-cache): this only enqueues a job.
  getLinuxSymbolRequirement: (caseId: string, evidenceId: string) =>
    request<LinuxSymbolRequirement>(`/cases/${caseId}/memory/evidences/${evidenceId}/linux-symbols/requirement`),
  validateLinuxEvidenceSymbols: (caseId: string, evidenceId: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return fetch(
      `/api/cases/${encodeURIComponent(caseId)}/memory/evidences/${encodeURIComponent(evidenceId)}/linux-symbols/validate`,
      { method: "POST", body: form },
    ).then(async (res) => {
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        const message = body?.detail?.message || body?.detail || `Upload failed (${res.status})`;
        throw new Error(typeof message === "string" ? message : "Upload failed");
      }
      return res.json() as Promise<LinuxSymbolValidationEnqueueResult>;
    });
  },
  getLinuxSymbolValidationStatus: (caseId: string, evidenceId: string, validationId: string) =>
    request<LinuxSymbolValidationResult>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/linux-symbols/validate/${validationId}`,
    ),
  // VMware companion files (Phase 1 backend, Phase 2 frontend). Note the
  // path has no /memory/ segment -- these are evidence-generic routes
  // (app.api.routes_evidence_companions), not memory-prefixed ones.
  listVmwareCompanions: (caseId: string, evidenceId: string) =>
    request<EvidenceCompanionFile[]>(`/cases/${caseId}/evidences/${evidenceId}/companions`),
  attachVmwareCompanion: (caseId: string, evidenceId: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return fetch(
      `/api/cases/${encodeURIComponent(caseId)}/evidences/${encodeURIComponent(evidenceId)}/companions/vmware`,
      { method: "POST", body: form },
    ).then(async (res) => {
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        const message = body?.detail?.message || body?.detail || `Upload failed (${res.status})`;
        throw new Error(typeof message === "string" ? message : "Upload failed");
      }
      return res.json() as Promise<EvidenceCompanionFile>;
    });
  },
  deleteVmwareCompanion: (caseId: string, evidenceId: string, companionId: string) =>
    request<void>(`/cases/${caseId}/evidences/${evidenceId}/companions/${companionId}`, { method: "DELETE" }),
  startNativeProbe: (caseId: string, evidenceId: string) =>
    request<{ probe_id: string; status: string; plugin: string; requirement_id: string }>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/native-probe`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  getNativeProbeStatus: (caseId: string, evidenceId: string) =>
    request<Record<string, unknown>>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/native-probe`,
    ),
  retryMemorySymbolPreparation: (caseId: string, evidenceId: string) =>
    request<MemorySymbolPreparation>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/symbol-preparation/retry`,
      { method: "POST" },
    ),
  // Sprint 6: OS-agnostic preparation.
  getMemoryPreparationDiagnostics: (caseId: string, evidenceId: string) =>
    request<Record<string, unknown>>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/preparation/diagnostics`,
    ),
  retryMemoryPreparation: (caseId: string, evidenceId: string) =>
    request<Record<string, unknown>>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/preparation/retry`,
      { method: "POST" },
    ),
  directMemoryProbe: (caseId: string, evidenceId: string) =>
    request<{ accepted: boolean; scan_run_id: string; task_id: string }>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/direct-probe`,
      { method: "POST" },
    ),
  reconcileMemorySymbols: (caseId: string) =>
    request<{ stats: Record<string, number> }>(`/cases/${caseId}/memory/symbol-reconcile`, {
      method: "POST",
    }),
  runMemoryAnalysisWhenReady: (caseId: string, evidenceId: string, payload: MemoryRunWhenReadyRequest) =>
    request<MemoryRunWhenReadyResponse>(`/cases/${caseId}/memory/evidences/${evidenceId}/run-when-ready`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cancelMemoryRunWhenReady: (caseId: string, evidenceId: string) =>
    request<{ cancelled: number }>(`/cases/${caseId}/memory/evidences/${evidenceId}/run-when-ready/cancel`, {
      method: "POST",
    }),
  getVolatilityView: (caseId: string, evidenceId: string) =>
    request<VolatilityViewStatus>(`/cases/${caseId}/memory/evidences/${evidenceId}/volatility-view`),
  removeVolatilityView: (caseId: string, evidenceId: string) =>
    request<VolatilityViewStatus>(`/cases/${caseId}/memory/evidences/${evidenceId}/volatility-view`, { method: "DELETE" }),
  probeMemorySymbolRequirement: (caseId: string, evidenceId: string) =>
    request<MemorySymbolProbeResult>(`/cases/${caseId}/memory/evidences/${evidenceId}/symbol-probe`, {
      method: "POST",
    }),
  acquireMemorySymbols: (caseId: string, evidenceId: string) =>
    request<MemorySymbolAcquireResponse>(`/cases/${caseId}/memory/evidences/${evidenceId}/symbols/acquire`, {
      method: "POST",
      body: JSON.stringify({ authorization_acknowledged: true }),
    }),
  acquireExactMemorySymbols: (caseId: string, evidenceId: string) =>
    request<MemorySymbolBlockedAcquireResponse>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/symbols/acquire-managed`,
      { method: "POST", body: JSON.stringify({ authorization_acknowledged: true }) },
    ),
  getMemorySymbolAcquisition: (caseId: string, evidenceId: string) =>
    request<MemorySymbolBlockedAcquireResponse>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/symbols/acquisition`,
    ),
  // Experimental Mismatched-Symbol Analysis v1
  getExperimentalTrust: (caseId: string, evidenceId: string) =>
    request<ExperimentalTrustState>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-trust`,
    ),
  getExperimentalWarning: (caseId: string, evidenceId: string) =>
    request<ExperimentalWarning>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-warning`,
    ),
  getExperimentalProfileCatalogue: (caseId: string, evidenceId: string) =>
    request<{
      canary_profile: string;
      canary_plugins: string[];
      profiles: Array<{
        profile: string;
        family: string;
        title: string;
        description: string;
        cost_label: string;
        est_duration_seconds: number;
        requires_canary_pass: boolean;
        plugins: string[];
        supported_os_families: string[];
      }>;
    }>(`/cases/${caseId}/memory/evidences/${evidenceId}/experimental-profile-catalogue`),
  listExperimentalCandidates: (caseId: string, evidenceId: string) =>
    request<{ items: ExperimentalCandidate[] }>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-symbol-candidates`,
    ),
  registerExperimentalCandidate: (
    caseId: string,
    evidenceId: string,
      payload: {
        cached_symbol_id: string;
        source_host_path?: string;
        actor: string;
      },
  ) =>
    request<ExperimentalCandidate>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-symbol-candidates`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  revokeExperimentalCandidate: (
    caseId: string,
    evidenceId: string,
    candidateId: string,
    payload: { client_actor_label?: string; reason: string },
  ) =>
    request<ExperimentalCandidate>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-symbol-candidates/${candidateId}/revoke`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  listExperimentalRuns: (
    caseId: string,
    evidenceId: string,
    includeDeleted = false,
  ) =>
    request<{ items: ExperimentalRun[] }>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs${
        includeDeleted ? "?include_deleted=true" : ""
      }`,
    ),
  createExperimentalRun: (
    caseId: string,
    evidenceId: string,
    payload: { requested_profiles?: string[] },
  ) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  getExperimentalRun: (caseId: string, evidenceId: string, runId: string) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}`,
    ),
  acknowledgeExperimentalRun: (
    caseId: string,
    evidenceId: string,
    runId: string,
    payload: Record<string, unknown>,
  ) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/acknowledge`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  startExperimentalCanary: (caseId: string, evidenceId: string, runId: string) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/start-canary`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  overrideExperimentalCanary: (
    caseId: string,
    evidenceId: string,
    runId: string,
    payload: { client_actor_label?: string; reason: string },
  ) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/canary-override`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  continueExperimentalRun: (caseId: string, evidenceId: string, runId: string) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/continue`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  cancelExperimentalRun: (
    caseId: string,
    evidenceId: string,
    runId: string,
    payload: { client_actor_label?: string; reason: string },
  ) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/cancel`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  finalizeExperimentalRun: (
    caseId: string,
    evidenceId: string,
    runId: string,
    outcome: string,
  ) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/finalize`,
      {
        method: "POST",
        body: JSON.stringify({ outcome }),
      },
    ),
  deleteExperimentalRun: (
    caseId: string,
    evidenceId: string,
    runId: string,
    payload: { client_actor_label?: string; reason: string },
  ) =>
    request<ExperimentalRun>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}`,
      { method: "DELETE", body: JSON.stringify(payload) },
    ),
  getExperimentalRunArtifacts: (
    caseId: string,
    evidenceId: string,
    runId: string,
    params: { document_type?: string; page?: number; page_size?: number } = {},
  ) => {
    const search = new URLSearchParams();
    if (params.document_type) search.set("document_type", params.document_type);
    if (params.page) search.set("page", String(params.page));
    if (params.page_size) search.set("page_size", String(params.page_size));
    const qs = search.toString();
    return request<ExperimentalRunArtifacts>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/artifacts${
        qs ? `?${qs}` : ""
      }`,
    );
  },
  exportExperimentalRun: (
    caseId: string,
    evidenceId: string,
    runId: string,
  ) =>
    request<ExperimentalExportPayload>(
      `/cases/${caseId}/memory/evidences/${evidenceId}/experimental-runs/${runId}/export`,
    ),
  // Exact Symbol Recovery Sources v1
  listRecoverySources: () =>
    request<MemoryRecoverySourceRead[]>(
      "/admin/memory/symbols/recovery-sources",
    ),
  createRecoverySource: (payload: MemoryRecoverySourceCreate) =>
    request<MemoryRecoverySourceRead>(
      "/admin/memory/symbols/recovery-sources",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  updateRecoverySource: (
    id: string,
    payload: MemoryRecoverySourceUpdate,
  ) =>
    request<MemoryRecoverySourceRead>(
      `/admin/memory/symbols/recovery-sources/${id}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteRecoverySource: (id: string) =>
    request<{ status: string }>(
      `/admin/memory/symbols/recovery-sources/${id}`,
      { method: "DELETE" },
    ),
  importPdb: (requirementId: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return fetch(
      `/api/admin/memory/symbols/import-pdb?requirement_id=${encodeURIComponent(requirementId)}`,
      {
        method: "POST",
        body: form,
      },
    ).then((res) => res.json() as Promise<MemoryRecoveryResult>);
  },
  importIsf: (requirementId: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return fetch(
      `/api/admin/memory/symbols/import-isf?requirement_id=${encodeURIComponent(requirementId)}`,
      {
        method: "POST",
        body: form,
      },
    ).then((res) => res.json() as Promise<MemoryRecoveryResult>);
  },
  importPackage: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return fetch(
      "/api/admin/memory/symbols/import-package",
      { method: "POST", body: form },
    ).then((res) => res.json() as Promise<MemoryRecoveryResult>);
  },
  recoverSymbol: (requirementId: string) =>
    request<MemoryRecoveryResult>(
      `/admin/memory/symbols/recover/${requirementId}`,
      { method: "POST" },
    ),
  listRecoveryAttempts: (requirementId: string) =>
    request<MemoryRecoveryAttempt[]>(
      `/admin/memory/symbols/attempts/${requirementId}`,
    ),
  listMemoryRuns: (caseId: string, evidenceId?: string) => {
    const query = evidenceId ? `?evidence_id=${encodeURIComponent(evidenceId)}` : "";
    return request<MemoryScanRun[]>(`/cases/${caseId}/memory/runs${query}`);
  },
  getMemoryEvidenceLanding: (caseId: string, params?: { host_id?: string | null; host?: string | null }) => request<MemoryEvidenceLanding>(`/cases/${caseId}/memory/landing${hostScopeQuery(params)}`),
  getMemoryActiveResult: (
    caseId: string,
    evidenceId: string,
    family: string,
    runId?: string,
    filters?: {
      protocol?: string;
      local_address?: string;
      local_port?: number;
      remote_address?: string;
      remote_port?: number;
      state?: string;
      pid?: number;
      process_name?: string;
      command?: string;
      source?: string;
      // Shell history: the user a command belongs to, with or without a recovered time,
      // and one row per (command, time) recovered from several processes or sources.
      user?: string;
      dated?: "dated" | "undated";
      group_duplicates?: boolean;
      // Fields to return the active run's values for (with counts), for filter pickers.
      facet_fields?: string[];
      module_name?: string;
      path?: string;
      load_state?: string;
      object_type?: string;
      object_name?: string;
      name?: string;
      indicator_type?: string;
      review_priority?: string;
      page?: number;
      page_size?: number;
    },
  ) => {
    const query = new URLSearchParams();
    query.set("family", family);
    if (runId) query.set("run_id", runId);
    if (filters) {
      for (const [key, value] of Object.entries(filters)) {
        if (Array.isArray(value)) {
          for (const item of value) query.append(key, String(item));
        } else if (value !== undefined && value !== null && value !== "") {
          query.set(key, String(value));
        }
      }
    }
    return request<MemoryActiveResult>(`/cases/${caseId}/memory/evidences/${evidenceId}/active-result?${query.toString()}`);
  },
  getMemoryEvidenceTimeline: (
    caseId: string,
    evidenceId: string,
    params: { kinds?: string[]; q?: string; order?: "asc" | "desc"; cursor?: string | null; page_size?: number; time_from?: string; time_to?: string } = {},
  ) => {
    const query = new URLSearchParams();
    if (params.kinds) query.set("kinds", params.kinds.join(","));
    if (params.time_from) query.set("time_from", params.time_from);
    if (params.time_to) query.set("time_to", params.time_to);
    if (params.q) query.set("q", params.q);
    if (params.order) query.set("order", params.order);
    if (params.cursor) query.set("cursor", params.cursor);
    if (params.page_size) query.set("page_size", String(params.page_size));
    return request<MemoryEvidenceTimeline>(`/cases/${caseId}/memory/evidences/${evidenceId}/timeline?${query.toString()}`);
  },
  getMemoryStack: (
    caseId: string,
    evidenceId: string,
    params: { family: "modules" | "handles"; q?: string; group?: string; order?: "rare" | "common"; page?: number; page_size?: number },
  ) => request<MemoryStack>(buildArtifactQuery(`/cases/${caseId}/memory/evidences/${evidenceId}/stack`, params)),
  getMemoryFindEvilProcesses: (caseId: string, evidenceId: string) =>
    request<MemoryFindEvilProcesses>(`/cases/${caseId}/memory/evidences/${evidenceId}/findevil/processes`),
  getMemoryPowerShellLog: (caseId: string, evidenceId: string, params: { q?: string; page?: number; page_size?: number; time_from?: string; time_to?: string } = {}) => {
    const query = new URLSearchParams();
    if (params.q) query.set("q", params.q);
    if (params.time_from) query.set("time_from", params.time_from);
    if (params.time_to) query.set("time_to", params.time_to);
    if (params.page) query.set("page", String(params.page));
    if (params.page_size) query.set("page_size", String(params.page_size));
    return request<MemoryPowerShellLog>(`/cases/${caseId}/memory/evidences/${evidenceId}/powershell-log?${query.toString()}`);
  },
  getMemoryMemProcFSTable: (caseId: string, evidenceId: string, params: { table: string; q?: string; page?: number; page_size?: number }) => {
    const query = new URLSearchParams({ table: params.table });
    if (params.q) query.set("q", params.q);
    if (params.page) query.set("page", String(params.page));
    if (params.page_size) query.set("page_size", String(params.page_size));
    return request<MemoryMemProcFSTable>(`/cases/${caseId}/memory/evidences/${evidenceId}/memprocfs-tables?${query.toString()}`);
  },
  getMemoryAnalysisCatalogue: (caseId: string, evidenceId: string) =>
    request<MemoryAnalysisCatalogue>(`/cases/${caseId}/memory/evidences/${evidenceId}/catalogue`),
  previewMemoryRunAll: (caseId: string, evidenceId: string, mode: MemoryRunAllMode) =>
    request<MemoryRunAllPlan>(`/cases/${caseId}/memory/evidences/${evidenceId}/run-all/preview?mode=${mode}`),
  startMemoryRunAll: (caseId: string, evidenceId: string, payload: { mode: MemoryRunAllMode; authorization_acknowledged: boolean; continue_on_failure?: boolean; memprocfs_rescan?: boolean }) =>
    request<MemoryAnalysisBatch>(`/cases/${caseId}/memory/evidences/${evidenceId}/run-all`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getMemoryAnalysisBatch: (caseId: string, evidenceId: string, batchId: string) =>
    request<MemoryAnalysisBatch>(`/cases/${caseId}/memory/evidences/${evidenceId}/analysis-batches/${batchId}`),
  getActiveMemoryAnalysisBatch: (caseId: string, evidenceId: string) =>
    request<MemoryAnalysisBatch>(`/cases/${caseId}/memory/evidences/${evidenceId}/analysis-batches/active`),
  cancelMemoryAnalysisBatch: (caseId: string, evidenceId: string, batchId: string) =>
    request<MemoryAnalysisBatch>(`/cases/${caseId}/memory/evidences/${evidenceId}/analysis-batches/${batchId}/cancel`, {
      method: "POST",
    }),
  startMemoryScan: (caseId: string, evidenceId: string, profile: "metadata_only" | "processes_basic" | "processes_extended" = "metadata_only", engine?: "memprocfs" | "volatility", rescan = false) =>
    request<MemoryStartScanResponse>(`/evidences/${evidenceId}/memory/scan?case_id=${encodeURIComponent(caseId)}`, { method: "POST", body: JSON.stringify({ profile, ...(engine ? { engine } : {}), ...(rescan ? { rescan: true } : {}) }) }),
  extractMemoryFile: (caseId: string, evidenceId: string, path: string) =>
    request<MemoryFileExtraction>(`/cases/${caseId}/memory/evidences/${evidenceId}/files/extract`, { method: "POST", body: JSON.stringify({ path }) }),
  getMemoryFileExtraction: (caseId: string, evidenceId: string, extractionId: string) =>
    request<MemoryFileExtraction>(`/cases/${caseId}/memory/evidences/${evidenceId}/files/extract/${extractionId}`),
  listMemoryFileExtractions: (caseId: string, evidenceId: string) =>
    request<{ items: MemoryFileExtraction[] }>(`/cases/${caseId}/memory/evidences/${evidenceId}/files`),
  getMemProcFSScan: (caseId: string, evidenceId: string) => request<MemProcFSScanStatus>(`/cases/${caseId}/memory/evidences/${evidenceId}/memprocfs-scan`),
  downloadMemProcFSScan: async (caseId: string, evidenceId: string, path: string | null) => {
    const suffix = path === null ? "archive" : `files/${path.split("/").map(encodeURIComponent).join("/")}`;
    const response = await apiFetch(`/cases/${caseId}/memory/evidences/${evidenceId}/memprocfs-scan/${suffix}`);
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || `HTTP ${response.status}`);
    }
    const fallback = path === null ? "memprocfs-scan.zip" : path.split("/").pop() || "file";
    return { blob: await response.blob(), filename: extractDownloadFilename(response.headers.get("content-disposition"), fallback) };
  },
  downloadMemoryFileExtractionResult: async (caseId: string, evidenceId: string, extractionId: string, resultIndex: number, fallbackFilename: string) => {
    const response = await apiFetch(`/cases/${caseId}/memory/evidences/${evidenceId}/files/extract/${extractionId}/download/${resultIndex}`);
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || `HTTP ${response.status}`);
    }
    return {
      blob: await response.blob(),
      filename: extractDownloadFilename(response.headers.get("content-disposition"), fallbackFilename),
    };
  },
  getMemoryRun: (runId: string) => request<MemoryRunDetail>(`/memory/runs/${runId}`),
  getMemoryRunSystemInfo: (runId: string) => request<MemorySystemInfo>(`/memory/runs/${runId}/system-info`),
  getCaseMemorySystemInfo: (caseId: string) => request<MemorySystemInfo[]>(`/cases/${caseId}/memory/system-info`),
  getEvidenceMemorySystemInfo: (caseId: string, evidenceId: string) => request<MemorySystemInfo[]>(`/cases/${caseId}/memory/evidences/${evidenceId}/system-info`),
  getCaseMemoryProcesses: (caseId: string, params?: { evidence_id?: string; run_id?: string; pid?: number; process_name?: string; source_plugin?: string; include_facets?: boolean; page?: number; page_size?: number }) => {
    const query = new URLSearchParams();
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params?.include_facets) query.set("include_facets", "true");
    if (params?.run_id) query.set("run_id", params.run_id);
    if (params?.pid !== undefined) query.set("pid", String(params.pid));
    if (params?.process_name) query.set("process_name", params.process_name);
    if (params?.source_plugin) query.set("source_plugin", params.source_plugin);
    if (params?.page) query.set("page", String(params.page));
    if (params?.page_size) query.set("page_size", String(params.page_size));
    return request<MemoryProcessList>(`/cases/${caseId}/memory/processes${query.size ? `?${query.toString()}` : ""}`);
  },
  getMemoryProcessTree: (runId: string) => request<MemoryProcessTree>(`/memory/runs/${runId}/process-tree`),
  getMemoryRunOptions: (caseId: string) => request<MemoryRunSelector>(`/cases/${caseId}/memory/runs/options`),
  getEvidenceMemoryRunOptions: (caseId: string, evidenceId: string) => request<MemoryRunSelector>(`/cases/${caseId}/memory/evidences/${evidenceId}/runs/options`),
  probeMemoryImage: (caseId: string, evidenceId: string) =>
    request<MemoryImageProbeResult>(
      `/cases/${caseId}/evidences/probe-memory-image?evidence_id=${encodeURIComponent(evidenceId)}`,
      { method: "POST" },
    ),
  confirmMemoryType: (caseId: string, evidenceId: string, reason: string) =>
    request<MemoryImageConfirmResult>(
      `/cases/${caseId}/evidences/${encodeURIComponent(evidenceId)}/confirm-memory-type`,
      { method: "POST", body: JSON.stringify({ reason, authorization_acknowledged: true }) },
    ),
  getCanonicalProcessEntities: (
    caseId: string,
    params?: {
      run_id?: string;
      evidence_id?: string;
      source_category?: string;
      source?: string;
      profile?: "processes_basic" | "processes_extended";
      visibility?: "listed" | "scan_only" | "terminated" | "unknown" | "hidden_candidate";
      source_plugin?: "windows.pslist" | "windows.psscan" | "windows.pstree" | "windows.cmdline";
      process_name?: string;
      pid?: number;
      ppid?: number;
      has_command_line?: boolean;
      interesting_only?: boolean;
      page?: number;
      page_size?: number;
    },
  ) => {
    const query = new URLSearchParams();
    if (params?.run_id) query.set("run_id", params.run_id);
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params?.profile) query.set("profile", params.profile);
    if (params?.visibility) query.set("visibility", params.visibility);
    if (params?.source_plugin) query.set("source_plugin", params.source_plugin);
    if (params?.process_name) query.set("process_name", params.process_name);
    if (params?.pid !== undefined) query.set("pid", String(params.pid));
    if (params?.ppid !== undefined) query.set("ppid", String(params.ppid));
    if (params?.has_command_line !== undefined) query.set("has_command_line", String(params.has_command_line));
    if (params?.interesting_only !== undefined) query.set("interesting_only", String(params.interesting_only));
    if (params?.page) query.set("page", String(params.page));
    if (params?.page_size) query.set("page_size", String(params.page_size));
    return request<MemoryProcessEntityList>(`/cases/${caseId}/memory/process-entities${query.size ? `?${query.toString()}` : ""}`);
  },
  getCanonicalProcessEntityDetail: (caseId: string, entityId: string, runId?: string) => {
    const query = new URLSearchParams();
    if (runId) query.set("run_id", runId);
    return request<MemoryProcessEntityDetail>(`/cases/${caseId}/memory/process-entities/${entityId}${query.size ? `?${query.toString()}` : ""}`);
  },
  getCanonicalProcessSummary: (caseId: string, params?: { run_id?: string; profile?: "processes_basic" | "processes_extended" }) => {
    const query = new URLSearchParams();
    if (params?.run_id) query.set("run_id", params.run_id);
    if (params?.profile) query.set("profile", params.profile);
    return request<MemoryRenormalizeSummary>(`/cases/${caseId}/memory/process-entities/summary${query.size ? `?${query.toString()}` : ""}`);
  },
  getCanonicalProcessTree: (
    caseId: string,
    params?: {
      run_id?: string;
      profile?: "processes_basic" | "processes_extended";
      root_pid?: number;
      root_entity_id?: string;
      depth?: number;
      max_nodes?: number;
      visibility?: "listed" | "scan_only" | "terminated" | "unknown" | "hidden_candidate";
      interesting_only?: boolean;
      include_ancestors?: boolean;
      orphans_only?: boolean;
      search?: string;
    },
  ) => {
    const query = new URLSearchParams();
    if (params?.run_id) query.set("run_id", params.run_id);
    if (params?.profile) query.set("profile", params.profile);
    if (params?.root_pid !== undefined) query.set("root_pid", String(params.root_pid));
    if (params?.root_entity_id) query.set("root_entity_id", params.root_entity_id);
    if (params?.depth) query.set("depth", String(params.depth));
    if (params?.max_nodes) query.set("max_nodes", String(params.max_nodes));
    if (params?.visibility) query.set("visibility", params.visibility);
    if (params?.interesting_only !== undefined) query.set("interesting_only", String(params.interesting_only));
    if (params?.include_ancestors !== undefined) query.set("include_ancestors", String(params.include_ancestors));
    if (params?.orphans_only !== undefined) query.set("orphans_only", String(params.orphans_only));
    if (params?.search) query.set("search", params.search);
    return request<MemoryProcessTreeEntity>(`/cases/${caseId}/memory/process-tree-canonical${query.size ? `?${query.toString()}` : ""}`);
  },
  getCanonicalProcessLineage: (
    caseId: string,
    params?: {
      run_id?: string;
      profile?: "processes_basic" | "processes_extended";
      evidence_id?: string;
      source_category?: string;
      source?: string;
      entity_id?: string;
      pid?: number;
      descendant_depth?: number;
      max_nodes?: number;
    },
  ) => {
    const query = new URLSearchParams();
    if (params?.run_id) query.set("run_id", params.run_id);
    if (params?.profile) query.set("profile", params.profile);
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params?.entity_id) query.set("entity_id", params.entity_id);
    if (params?.pid !== undefined) query.set("pid", String(params.pid));
    if (params?.descendant_depth !== undefined) query.set("descendant_depth", String(params.descendant_depth));
    if (params?.max_nodes !== undefined) query.set("max_nodes", String(params.max_nodes));
    return request<MemoryProcessTreeEntity>(`/cases/${caseId}/memory/process-lineage-canonical${query.size ? `?${query.toString()}` : ""}`);
  },
  renormalizeProcessEntities: (caseId: string, evidenceId: string, runId: string, dryRun = true) =>
    request<MemoryRenormalizeSummary>(`/cases/${caseId}/memory/evidences/${evidenceId}/process-entities/renormalize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ run_id: runId, dry_run: dryRun }),
    }),
  // Core memory artifact endpoints
  searchMemoryArtifacts: (caseId: string, params: MemorySearchParams) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (value === undefined || value === null || value === "") return;
      if (Array.isArray(value)) value.forEach((item) => query.append(key, String(item)));
      else query.set(key, String(value));
    });
    return request<MemorySearchResponse>(`/cases/${caseId}/memory/search?${query.toString()}`);
  },
  getMemoryTimeline: (caseId: string, params: MemoryTimelineParams) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (value === undefined || value === null || value === "") return;
      if (Array.isArray(value)) value.forEach((item) => query.append(key, String(item)));
      else query.set(key, String(value));
    });
    return request<MemoryTimelineResponse>(`/cases/${caseId}/memory/timeline?${query.toString()}`);
  },
  getMemoryArtifactOverview: (caseId: string, params?: { run_id?: string | null; evidence_id?: string }) => {
    const query = new URLSearchParams();
    if (params?.run_id) query.set("run_id", params.run_id);
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    return request<MemoryArtifactOverview>(`/cases/${caseId}/memory/artifacts/overview${query.size ? `?${query.toString()}` : ""}`);
  },
  getMemoryNetworkConnections: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      protocol?: string;
      local_address?: string;
      local_port?: number;
      remote_address?: string;
      remote_port?: number;
      state?: string;
      pid?: number;
      process_name?: string;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/network`, params)),
  getMemoryProcessModules: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      module_name?: string;
      path?: string;
      load_state?: string;
      discrepancy_only?: boolean;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/modules`, params)),
  getMemoryHandles: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      object_type?: string;
      object_name?: string;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/handles`, params)),
  getMemoryKernelModules: (
    caseId: string,
    params: { evidence_id: string; run_id?: string; page?: number; page_size?: number },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/kernel-modules`, params)),
  getMemoryDrivers: (
    caseId: string,
    params: { evidence_id: string; run_id?: string; page?: number; page_size?: number },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/drivers`, params)),
  getMemoryFileObjects: (
    caseId: string,
    params: { evidence_id: string; run_id?: string; name?: string; page?: number; page_size?: number },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/files`, params)),
  getMemorySuspiciousRegions: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      protection?: string;
      review_status?: string;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/suspicious-regions`, params)),
  getMemoryVads: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      protection?: string;
      tag?: string;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/vads`, params)),
  getMemoryEnvVariables: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      variable?: string;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/environment-variables`, params)),
  getMemorySids: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      sid?: string;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/sids`, params)),
  getMemoryPrivileges: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      process_name?: string;
      privilege?: string;
      enabled?: boolean;
      page?: number;
      page_size?: number;
    },
  ) => request<MemoryArtifactList>(buildArtifactQuery(`/cases/${caseId}/memory/privileges`, params)),
  getProcessContext: (
    caseId: string,
    evidenceId: string,
  ) => request<any>(`/cases/${caseId}/memory/process-context?evidence_id=${encodeURIComponent(evidenceId)}`),
  getCommandLineHistory: (
    caseId: string,
    params?: {
      evidence_id: string;
      run_id?: string;
      pid?: number;
      ppid?: number;
      process_name?: string;
      command_contains?: string;
      source_plugin?: string;
      visibility?: string;
      time_from?: string;
      time_to?: string;
      profile?: string;
      sort_order?: string;
      // Collapse command lines that differ only in numbers into one row.
      group_identical?: boolean;
      page?: number;
      page_size?: number;
    },
  ) => request<CommandLineHistoryResponse>(buildArtifactQuery(`/cases/${caseId}/memory/command-line-history`, params)),
  getMemoryArtifactDetail: (caseId: string, documentType: string, documentId: string) =>
    request<MemoryArtifactDetail>(`/cases/${caseId}/memory/artifacts/${documentType}/${documentId}`),
  getEvidence: (evidenceId: string) => request<Evidence>(`/evidences/${evidenceId}`),
  getEvidenceManifest: (evidenceId: string) => request<EvidenceManifest>(`/evidences/${evidenceId}/manifest`),
  getEvidenceIntegrity: (caseId: string, evidenceId: string) => request<EvidenceIntegrity>(`/cases/${caseId}/evidence/${evidenceId}/integrity`),
  verifyEvidenceIntegrity: (caseId: string, evidenceId: string) => request<EvidenceIntegrity>(`/cases/${caseId}/evidence/${evidenceId}/verify-integrity`, { method: "POST" }),
  exportEvidenceManifest: (caseId: string, evidenceId: string) => request<EvidenceManifest>(`/cases/${caseId}/evidence/${evidenceId}/manifest`),
  getEvidenceCustodyEvents: (caseId: string, evidenceId: string) => request<EvidenceCustodyEvent[]>(`/cases/${caseId}/evidence/${evidenceId}/events`),
  getCaseProcessing: (caseId: string, params?: { host_id?: string | null; host?: string | null }) => request<CaseProcessingQueue>(`/cases/${caseId}/processing${hostScopeQuery(params)}`),
  getEvidenceProcessing: (caseId: string, evidenceId: string) => request<ProcessingEvidenceItem>(`/cases/${caseId}/evidence/${evidenceId}/processing`),
  getCaseEvidenceProcessingRuns: (caseId: string, evidenceId: string) => request<ProcessingRun[]>(`/cases/${caseId}/evidence/${evidenceId}/runs`),
  getCaseEvidenceProcessingRun: (caseId: string, evidenceId: string, runId: string) => request<ProcessingRun>(`/cases/${caseId}/evidence/${evidenceId}/runs/${runId}`),
  getEvidenceOnDemandModules: (evidenceId: string) => request<OnDemandModulesResponse>(`/evidences/${evidenceId}/on-demand-modules`),
  getEvidenceSearchSummary: (evidenceId: string) => request<EvidenceSearchSummary>(`/evidences/${evidenceId}/search-summary`),
  getEvidenceMftDiagnostic: (evidenceId: string) => request<MftDiagnostic>(`/evidences/${evidenceId}/mft-diagnostic`),
  getEvidenceRegistryDiagnostic: (evidenceId: string) => request<RegistryDiagnostic>(`/evidences/${evidenceId}/registry-diagnostic`),
  getEvidenceIndexingPlan: (evidenceId: string, profile: "recommended" | "fast" | "advanced_custom" = "recommended") => request<EvidenceIndexingPlan>(`/evidences/${evidenceId}/indexing-plan?profile=${encodeURIComponent(profile)}`),
  runEvidenceIndexingPlan: (evidenceId: string, payload: { profile?: "recommended" | "fast" | "advanced_custom"; force?: boolean } = {}) => request<EvidenceIndexingPlanRunResponse>(`/evidences/${evidenceId}/indexing-plan/run`, { method: "POST", body: JSON.stringify(payload) }),
  cancelEvidenceIndexing: (evidenceId: string, payload: { reason?: string } = {}) => request<{ accepted: boolean; evidence_id: string; status: string; previous_status?: string; previous_phase?: string; lock_released?: boolean; retry_allowed?: boolean }>(`/evidences/${evidenceId}/indexing/cancel`, { method: "POST", body: JSON.stringify(payload) }),
  pauseEvidenceIndexing: (evidenceId: string, payload: { reason?: string } = {}) => request<{ accepted: boolean; evidence_id: string; status: string; previous_status?: string; previous_phase?: string; stopped_live_job?: boolean; lock_released?: boolean; retry_allowed?: boolean }>(`/evidences/${evidenceId}/indexing/pause`, { method: "POST", body: JSON.stringify(payload) }),
  indexEvidenceMftSummary: (evidenceId: string, payload: { max_records?: number | null; force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/mft-summary-index`, { method: "POST", body: JSON.stringify(payload) }),
  indexEvidenceMftFull: (evidenceId: string, payload: { max_records?: number | null; force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/mft-full-index`, { method: "POST", body: JSON.stringify(payload) }),
  indexEvidenceRecmdUserActivity: (evidenceId: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/recmd-user-activity-index`, { method: "POST", body: JSON.stringify(payload) }),
  indexEvidenceRegistryPersistenceSummary: (evidenceId: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/registry-persistence-summary-index`, { method: "POST", body: JSON.stringify(payload) }),
  indexEvidenceDefenderEvtx: (evidenceId: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; parser: string; mode: string }>(`/evidences/${evidenceId}/defender-evtx-index`, { method: "POST", body: JSON.stringify(payload) }),
  getEvidencePersistenceChecks: (evidenceId: string) => request<EvidencePersistenceChecksStatus>(`/evidences/${evidenceId}/persistence-checks`),
  indexEvidencePersistenceChecks: (evidenceId: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/persistence-checks-index`, { method: "POST", body: JSON.stringify(payload) }),
  getEvidenceUsnJournal: (evidenceId: string) => request<EvidenceUsnJournalStatus>(`/evidences/${evidenceId}/usn-journal`),
  indexEvidenceUsnJournal: (evidenceId: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/usn-index`, { method: "POST", body: JSON.stringify(payload) }),
  indexEvidenceSrum: (evidenceId: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; backend: string; mode: string }>(`/evidences/${evidenceId}/srum-index`, { method: "POST", body: JSON.stringify(payload) }),
  rebuildEvidenceCoreEzArtifact: (evidenceId: string, artifactType: string, payload: { force?: boolean } = {}) => request<{ accepted: boolean; run_id: string; evidence_id: string; status: string; artifact_type: string; tool: string; backend: string; backend_variant: string }>(`/evidences/${evidenceId}/core-ez-rebuild/${artifactType}`, { method: "POST", body: JSON.stringify(payload) }),
  getProblematicArtifacts: (evidenceId: string) => request<ProblematicArtifactsResponse>(`/evidences/${evidenceId}/problematic-artifacts`),
  getProblematicRetryCandidates: (evidenceId: string) => request<ProblematicRetryCandidatesResponse>(`/evidences/${evidenceId}/problematic-artifacts/retry-candidates`),
  getLongTailArtifacts: (evidenceId: string) => request<LongTailArtifactsResponse>(`/evidences/${evidenceId}/long-tail-artifacts`),
  getEvidenceRuns: (evidenceId: string) => request<EvidenceRun[]>(`/evidences/${evidenceId}/runs`),
  getEvidenceRun: (evidenceId: string, runId: string) => request<EvidenceRun>(`/evidences/${evidenceId}/runs/${runId}`),
  generateEvidenceReport: (
    evidenceId: string,
    payload: {
      scope?: "evidence";
      report_type?: "summary";
      format?: "json" | "markdown" | "html";
      mode?: "on_demand";
      include_detections?: boolean;
      include_problematic_artifacts?: boolean;
      include_search_summary?: boolean;
      include_parser_contract?: boolean;
      force?: boolean;
    },
  ) => request<CaseReport>(`/evidences/${evidenceId}/reports/generate`, { method: "POST", body: JSON.stringify(payload) }),
  listEvidenceReports: (evidenceId: string) => request<CaseReport[]>(`/evidences/${evidenceId}/reports`),
  getReport: (reportId: string) => request<CaseReport>(`/reports/${reportId}`),
  downloadReport: async (reportId: string, format?: "json" | "markdown" | "html") => {
    const suffix = format ? `?format=${encodeURIComponent(format)}` : "";
    const response = await apiFetch(`/reports/${reportId}/download${suffix}`);
    if (!response.ok) {
      const body = await response.text();
      let detail = body || `HTTP ${response.status}`;
      try {
        const parsed = JSON.parse(body) as { detail?: string | Record<string, unknown> };
        detail =
          typeof parsed.detail === "string"
            ? parsed.detail
            : parsed.detail
              ? JSON.stringify(parsed.detail)
              : detail;
      } catch {
        // Keep raw body.
      }
      throw new Error(detail);
    }
    const fallbackExtension = format === "json" ? "json" : format === "html" ? "html" : "md";
    return {
      blob: await response.blob(),
      filename: extractDownloadFilename(response.headers.get("content-disposition"), `evidence-report-${reportId}.${fallbackExtension}`),
    };
  },
  runRulesForEvidence: (
    evidenceId: string,
    payload: {
  mode?: string;
      rule_types?: string[];
      engines?: string[];
      rule_ids?: string[];
      enabled_only?: boolean;
      engine?: string;
      severity?: string;
      namespace?: string;
      scope?: string;
      force?: boolean;
      search?: string;
      include_disabled?: boolean;
      enabled?: boolean;
      include_parsed_outputs?: boolean | null;
      include_archives?: boolean | null;
      include_text_outputs?: boolean | null;
      max_file_size_mb?: number | null;
      run_mode?: "fast_triage" | "balanced" | "exhaustive";
    },
  ) => request<{ accepted: boolean; run_id?: string; status: string; queued_rules?: number; message?: string }>(`/evidences/${evidenceId}/rules/run`, { method: "POST", body: JSON.stringify(payload) }),
  listEvidenceRuleRuns: (evidenceId: string) => request<RuleRun[]>(`/evidences/${evidenceId}/rules/runs`),
  listEvidenceDetections: (evidenceId: string) => request<Detection[]>(`/evidences/${evidenceId}/detections`),
  getEvidenceBenchmarks: (evidenceId: string) => request<EvidenceBenchmark[]>(`/evidences/${evidenceId}/benchmarks`),
  getEvidenceBenchmark: (evidenceId: string, benchmarkId: string) => request<EvidenceBenchmark>(`/evidences/${evidenceId}/benchmarks/${benchmarkId}`),
  runEvidenceBenchmark: (
    evidenceId: string,
    payload: {
      mode: "ingest" | "reprocess_previous_selection" | "reprocess_full" | "current";
      profile: "current" | "safe" | "balanced" | "performance" | "max";
      label?: string;
      notes?: string;
      stop_after_overlap_observed?: boolean;
      max_duration_seconds?: number;
      skip_detections?: boolean;
      skip_rules?: boolean;
      autopilot?: boolean;
      max_attempts?: number;
      max_wall_time_seconds?: number;
      no_progress_timeout_seconds?: number;
      heartbeat_timeout_seconds?: number;
    },
  ) => request<EvidenceBenchmarkQueuedResponse>(`/evidences/${evidenceId}/benchmarks`, { method: "POST", body: JSON.stringify(payload) }),
  runEvidenceBenchmarkWatchdog: (evidenceId: string, benchmarkId: string) =>
    request<EvidenceBenchmark>(`/evidences/${evidenceId}/benchmarks/${benchmarkId}/watchdog/run`, { method: "POST" }),
  compareEvidenceBenchmarks: (evidenceId: string, payload: { benchmark_ids: string[] }) =>
    request<Record<string, unknown>>(`/evidences/${evidenceId}/benchmarks/compare`, { method: "POST", body: JSON.stringify(payload) }),
  getStorageCapabilities: () => request<StorageCapabilities>("/storage/allowed-roots"),
  validateEvidencePath: (payload: { path: string; copy_to_storage: boolean; evidence_intent?: EvidenceIntent; packaging?: EvidencePackaging }) =>
    request<PathValidationResult>("/evidence/validate-path", { method: "POST", body: JSON.stringify(payload) }),
  registerEvidencePath: (
    caseId: string,
    payload: { path: string; name?: string; copy_to_storage: boolean; start_ingest: boolean; storage_mode?: string; evidence_intent?: EvidenceIntent; packaging?: EvidencePackaging; ingest_mode?: IngestMode; provided_host?: string; provided_platform?: EvidencePlatform; host_id?: string; evtx_profile?: EvtxProfile },
  ) =>
    request<Evidence>(`/cases/${caseId}/evidences/register-path`, { method: "POST", body: JSON.stringify(payload) }),
  uploadEvidence: async (
    caseId: string,
    file: File,
    options?: UploadOptions & { evidenceIntent?: EvidenceIntent; packaging?: EvidencePackaging; folderName?: string; folderUpload?: boolean; ingestMode?: IngestMode; providedHost?: string; providedPlatform?: EvidencePlatform; hostId?: string; evtxProfile?: EvtxProfile; memoryAuthorizationAcknowledged?: boolean; memoryUploadId?: string },
  ) => {
    const formData = new FormData();
    formData.append("file", file);
    if (options?.evidenceIntent) formData.append("evidence_intent", options.evidenceIntent);
    if (options?.packaging) formData.append("packaging", options.packaging);
    if (options?.ingestMode) formData.append("ingest_mode", options.ingestMode);
    if (options?.providedHost) formData.append("provided_host", options.providedHost);
    if (options?.providedPlatform) formData.append("provided_platform", options.providedPlatform);
    if (options?.hostId) formData.append("host_id", options.hostId);
    if (options?.evtxProfile) formData.append("evtx_profile", options.evtxProfile);
    if (options?.memoryAuthorizationAcknowledged) formData.append("memory_authorization_acknowledged", "true");
    if (options?.memoryUploadId) formData.append("memory_upload_id", options.memoryUploadId);
    if (options?.folderUpload) formData.append("folder_upload", "true");
    if (options?.folderName) formData.append("folder_name", options.folderName);
    return uploadFormData<Evidence>(`/cases/${caseId}/evidences/upload`, formData, { onProgress: options?.onProgress, transport: "xhr" });
  },
  uploadEvidenceFolder: async (caseId: string, files: File[], options?: UploadOptions & { evidenceIntent?: EvidenceIntent; ingestMode?: IngestMode; providedHost?: string; providedPlatform?: EvidencePlatform; hostId?: string; evtxProfile?: EvtxProfile }) => {
    const folderName = ((files[0] as File & { webkitRelativePath?: string } | undefined)?.webkitRelativePath || files[0]?.name || "uploaded-folder")
      .split("/")[0]
      .trim() || "uploaded-folder";
    const archive = await buildZipFromFolder(files, `${folderName}.zip`);
    return api.uploadEvidence(caseId, archive, {
      onProgress: options?.onProgress,
      evidenceIntent: options?.evidenceIntent ?? "raw",
      ingestMode: options?.ingestMode,
      providedHost: options?.providedHost,
      providedPlatform: options?.providedPlatform,
      hostId: options?.hostId,
      evtxProfile: options?.evtxProfile,
      packaging: "directory",
      folderUpload: true,
      folderName,
    });
  },
  uploadDiskImage: async (caseId: string, files: File[], options?: UploadOptions & { ingestMode?: IngestMode; providedHost?: string; providedPlatform?: EvidencePlatform; hostId?: string }) => {
    const formData = new FormData();
    files.forEach((file) => formData.append("files", file, file.name));
    if (options?.ingestMode) formData.append("ingest_mode", options.ingestMode);
    if (options?.providedHost) formData.append("provided_host", options.providedHost);
    if (options?.providedPlatform) formData.append("provided_platform", options.providedPlatform);
    if (options?.hostId) formData.append("host_id", options.hostId);
    return uploadFormData<Evidence>(`/cases/${caseId}/disk-images/upload`, formData, { onProgress: options?.onProgress, transport: "xhr" });
  },
  getEvidenceDiskImage: (evidenceId: string) => request<DiskImage>(`/evidences/${evidenceId}/disk-image`),
  getDiskFileVolumes: (caseId: string, evidenceId: string) => request<DiskFileVolumes>(`/cases/${caseId}/evidences/${evidenceId}/files/volumes`),
  listDiskFiles: (caseId: string, evidenceId: string, volumeId: string, params: { path?: string; inode?: number | null }) =>
    request<DiskFileListing>(`/cases/${caseId}/evidences/${evidenceId}/files/volumes/${volumeId}/list${diskFilesQuery({ path: params.path, inode: params.inode ?? undefined })}`),
  findDiskFiles: (caseId: string, evidenceId: string, volumeId: string, params: { q: string; path?: string; include_deleted?: boolean }) =>
    request<DiskFileSearch>(`/cases/${caseId}/evidences/${evidenceId}/files/volumes/${volumeId}/find${diskFilesQuery({ q: params.q, path: params.path, include_deleted: params.include_deleted ? "true" : undefined })}`),
  exportDiskFiles: async (caseId: string, evidenceId: string, volumeId: string, items: DiskFileExportItem[], includeDeleted: boolean) => {
    const response = await apiFetch(`/cases/${caseId}/evidences/${evidenceId}/files/volumes/${volumeId}/export`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items, include_deleted: includeDeleted }),
    });
    if (!response.ok) {
      const body = await response.text();
      let message = body || `HTTP ${response.status}`;
      try {
        const parsed = JSON.parse(body) as { detail?: { message?: string } | string };
        message = typeof parsed.detail === "string" ? parsed.detail : parsed.detail?.message ?? message;
      } catch {
        // plain-text error body
      }
      throw new Error(message);
    }
    return {
      blob: await response.blob(),
      filename: extractDownloadFilename(response.headers.get("content-disposition"), "kairon-export.zip"),
      summary: response.headers.get("x-kairon-export-summary") ?? "",
    };
  },
  getCaseDiskImageInstallations: (caseId: string) => request<InstallationSummary[]>(`/cases/${caseId}/disk-image-installations`),
  getIngestionReadiness: (caseId: string) => request<IngestionReadiness>(`/cases/${caseId}/ingestion-readiness`),
  getCaseActivity: (caseId: string) => request<ActivityCenterResponse>(`/cases/${caseId}/activity`),
  retryEvidenceOperation: (caseId: string, operationId: string) =>
    request<{ status: string; operation_id: string; job_type?: string; job_id?: string }>(`/cases/${caseId}/evidence-operations/${operationId}/retry`, { method: "POST" }),
  dismissEvidenceOperation: (caseId: string, operationId: string) =>
    request<{ status: string; operation_id: string }>(`/cases/${caseId}/evidence-operations/${operationId}/dismiss`, { method: "POST" }),
  getEvidenceUploadSession: (caseId: string, sessionId: string) =>
    request<{ session: EvidenceUploadSessionRead; health: IngestionReadiness | null; unified: UnifiedUploadInfo | null }>(`/cases/${caseId}/evidence-uploads/${sessionId}`),
  listResumableEvidenceUploads: (caseId: string) =>
    request<ResumableUploadSessionsResponse>(`/cases/${caseId}/evidence-uploads`),
  createResumableEvidenceUploadSession: (
    caseId: string,
    payload: {
      filename: string;
      expected_size_bytes: number;
      declared_platform?: EvidencePlatform;
      client_sha256?: string;
      is_folder?: boolean;
      intake_category?: string;
      host_id?: string;
      provided_host?: string;
      memory_authorization_acknowledged?: boolean;
      notes?: string;
      evidence_intent?: EvidenceIntent;
      ingest_mode?: IngestMode;
      evtx_profile?: EvtxProfile;
    },
  ) =>
    request<{ session: EvidenceUploadSessionRead; health: IngestionReadiness | null; unified: UnifiedUploadInfo | null }>(`/cases/${caseId}/evidence-uploads/resumable`, { method: "POST", body: JSON.stringify(payload) }),
  appendResumableEvidenceUpload: (caseId: string, sessionId: string, blob: Blob, offset: number, options?: { signal?: AbortSignal; onProgress?: (progress: UploadProgress) => void }) =>
    uploadBlob<{ session: EvidenceUploadSessionRead; offset: number }>(`/cases/${caseId}/evidence-uploads/${sessionId}/bytes?offset=${offset}`, blob, {
      method: "PUT",
      contentType: "application/octet-stream",
      signal: options?.signal,
      onProgress: options?.onProgress ? (progress) => options.onProgress?.({ loaded: progress.loaded, total: progress.total, lengthComputable: true }) : undefined,
    }),
  finalizeResumableEvidenceUploadSession: (caseId: string, sessionId: string) =>
    request<EvidenceUploadSessionCreateResponse>(`/cases/${caseId}/evidence-uploads/${sessionId}/finalize`, { method: "POST" }),
  createEvidenceUploadSession: async (
    caseId: string,
    input: { file: File } | { files: File[]; folderUpload?: boolean } | { serverPath: string },
    options?: { declaredPlatform?: EvidencePlatform; clientSha256?: string; onProgress?: (progress: UploadProgress) => void },
  ) => {
    const formData = new FormData();
    if ("serverPath" in input) {
      formData.append("server_path", input.serverPath);
    } else if ("files" in input) {
      input.files.forEach((file) => formData.append("files", file, (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name));
      if (input.folderUpload) formData.append("folder_upload", "true");
    } else {
      formData.append("files", input.file, input.file.name);
    }
    if (options?.declaredPlatform) formData.append("declared_platform", options.declaredPlatform);
    if (options?.clientSha256) formData.append("client_sha256", options.clientSha256);
    return uploadFormData<EvidenceUploadSessionCreateResponse>(`/cases/${caseId}/evidence-uploads`, formData, { onProgress: options?.onProgress, transport: "xhr" });
  },
  rerunEvidenceUploadPreflight: (caseId: string, sessionId: string, declaredPlatform?: EvidencePlatform | null) =>
    request<PreflightReport>(`/cases/${caseId}/evidence-uploads/${sessionId}/preflight`, {
      method: "POST",
      body: JSON.stringify({ declared_platform: declaredPlatform ?? null }),
    }),
  promoteEvidenceUploadSession: (
    caseId: string,
    sessionId: string,
    payload: {
      provided_platform?: string | null;
      host_id?: string | null;
      provided_host?: string | null;
      evtx_profile?: EvtxProfile | null;
      memory_authorization_acknowledged?: boolean;
      folder_name?: string | null;
      labels?: string[];
      notes?: string | null;
      evidence_intent?: EvidenceIntent;
      ingest_mode?: IngestMode;
      forced_evidence_kind?: "disk_image" | "memory_dump" | "collection" | "archive" | "unknown" | null;
      full_csv_tables?: boolean;
      archive_password?: string;
    },
  ) => request<Evidence>(`/cases/${caseId}/evidence-uploads/${sessionId}/promote`, { method: "POST", body: JSON.stringify(payload) }),
  cancelEvidenceUploadSession: (caseId: string, sessionId: string) =>
    request<{ status: string; session_id: string }>(`/cases/${caseId}/evidence-uploads/${sessionId}`, { method: "DELETE" }),
  discoverVelociraptorZip: async (caseId: string, file: File, options?: UploadOptions) => {
    const formData = new FormData();
    formData.append("file", file);
    if (options?.ingestMode) formData.append("ingest_mode", options.ingestMode);
    if (options?.providedHost) formData.append("provided_host", options.providedHost);
    if (options?.providedPlatform) formData.append("provided_platform", options.providedPlatform);
    if (options?.evtxProfile) formData.append("evtx_profile", options.evtxProfile);
    return uploadFormData<VelociraptorDiscoverResponse>(`/cases/${caseId}/velociraptor/discover-zip`, formData, { onProgress: options?.onProgress, transport: "xhr" });
  },
  discoverVelociraptorFolder: async (caseId: string, files: File[], options?: UploadOptions) => {
    const folderName = ((files[0] as File & { webkitRelativePath?: string } | undefined)?.webkitRelativePath || files[0]?.name || "raw-folder")
      .split("/")[0]
      .trim() || "raw-folder";
    const archive = await buildZipFromFolder(files, `${folderName}.zip`);
    const formData = new FormData();
    formData.append("file", archive);
    if (options?.ingestMode) formData.append("ingest_mode", options.ingestMode);
    if (options?.providedHost) formData.append("provided_host", options.providedHost);
    if (options?.providedPlatform) formData.append("provided_platform", options.providedPlatform);
    if (options?.evtxProfile) formData.append("evtx_profile", options.evtxProfile);
    return uploadFormData<VelociraptorDiscoverResponse>(`/cases/${caseId}/velociraptor/discover-zip`, formData, { onProgress: options?.onProgress, transport: "xhr" });
  },
  parseVelociraptorSelection: (payload: { evidence_id: string; selected_candidate_ids?: string[]; categories?: string[]; parse_all?: boolean; ingest_mode?: IngestMode; provided_host?: string; evtx_profile?: EvtxProfile }) =>
    request<VelociraptorParseResponse>("/velociraptor/parse", { method: "POST", body: JSON.stringify(payload) }),
  previewReprocessEvidence: (evidenceId: string, payload: { mode: "previous_selection" | "choose_again" | "full_rediscovery" | "manual_selection" }) =>
    request<EvidenceReprocessPreview>(`/evidences/${evidenceId}/reprocess/preview`, { method: "POST", body: JSON.stringify(payload) }),
  reprocessEvidence: (
    evidenceId: string,
    payload: {
      mode: "previous_selection" | "choose_again" | "full_rediscovery" | "manual_selection";
      selected_candidate_ids?: string[];
      parser_options?: Record<string, unknown>;
      preserve_analyst_state?: boolean;
      explicit_confirm?: boolean;
      ingest_mode?: IngestMode;
      provided_host?: string;
      evtx_profile?: EvtxProfile;
    },
  ) => request<EvidenceRunQueuedResponse>(`/evidences/${evidenceId}/reprocess`, { method: "POST", body: JSON.stringify(payload) }),
  retryProblematicArtifact: (
    evidenceId: string,
    artifactId: string,
    payload: {
      mode?: string;
      timeout_seconds?: number | null;
      preserve_existing_events?: boolean;
      replace_existing_events_for_artifact?: boolean;
    },
  ) => request<{ accepted: boolean; run_id?: string; artifact_ids?: string[]; mode?: string }>(`/evidences/${evidenceId}/artifacts/${artifactId}/retry`, { method: "POST", body: JSON.stringify(payload) }),
  retryProblematicArtifacts: (
    evidenceId: string,
    payload: {
      artifact_ids?: string[];
      mode?: string;
      timeout_seconds?: number | null;
      preserve_existing_events?: boolean;
      replace_existing_events_for_artifact?: boolean;
    },
  ) => request<{ accepted: boolean; run_id?: string; artifact_ids?: string[]; mode?: string }>(`/evidences/${evidenceId}/problematic-artifacts/retry`, { method: "POST", body: JSON.stringify(payload) }),
  checkEvtxHealth: (
    evidenceId: string,
    artifactId: string,
    payload?: {
      record_timeout_seconds?: number | null;
      max_records?: number | null;
    },
  ) => request<EvtxHealthCheckResult>(`/evidences/${evidenceId}/artifacts/${artifactId}/evtx-health-check`, { method: "POST", body: JSON.stringify(payload ?? {}) }),
  acceptProblematicArtifactWarning: (evidenceId: string, artifactId: string, payload?: { accepted_reason?: string | null }) =>
    request<ProblematicArtifact>(`/evidences/${evidenceId}/problematic-artifacts/${artifactId}/accept-warning`, { method: "POST", body: JSON.stringify(payload ?? {}) }),
  deferLongTailArtifact: (evidenceId: string, artifactId: string, payload?: { reason?: string | null }) =>
    request<{ accepted: boolean; artifact_ids: string[]; reason?: string | null; status: string }>(
      `/evidences/${evidenceId}/artifacts/${artifactId}/defer-long-tail`,
      { method: "POST", body: JSON.stringify(payload ?? {}) },
    ),
  deferLongTailArtifacts: (evidenceId: string, payload?: { artifact_ids?: string[]; reason?: string | null }) =>
    request<{ accepted: boolean; artifact_ids: string[]; reason?: string | null; status: string }>(
      `/evidences/${evidenceId}/long-tail/defer`,
      { method: "POST", body: JSON.stringify(payload ?? {}) },
    ),
  deleteEvidence: (evidenceId: string) => request<void>(`/evidences/${evidenceId}`, { method: "DELETE" }),
  listArtifacts: (caseId: string) => request<Artifact[]>(`/cases/${caseId}/artifacts`),
  getProcessTree: (caseId: string, params?: { scope?: "case" | "evidence"; evidence_id?: string; host?: string; pid?: number; process_name?: string; entity_id?: string; include_activity?: boolean; aggregate_activity?: boolean; edge_types?: string; max_nodes?: number; max_activity_per_process?: number; only_suspicious?: boolean; only_marked?: boolean }) => {
    const query = new URLSearchParams();
    query.set("scope", params?.scope ?? "case");
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params?.host) query.set("host", params.host);
    if (params?.pid !== undefined) query.set("pid", String(params.pid));
    if (params?.process_name) query.set("process_name", params.process_name);
    if (params?.entity_id) query.set("entity_id", params.entity_id);
    if (params?.include_activity !== undefined) query.set("include_activity", String(params.include_activity));
    if (params?.aggregate_activity !== undefined) query.set("aggregate_activity", String(params.aggregate_activity));
    if (params?.edge_types) query.set("edge_types", params.edge_types);
    if (params?.max_nodes) query.set("max_nodes", String(params.max_nodes));
    if (params?.max_activity_per_process) query.set("max_activity_per_process", String(params.max_activity_per_process));
    if (params?.only_suspicious !== undefined) query.set("only_suspicious", String(params.only_suspicious));
    if (params?.only_marked !== undefined) query.set("only_marked", String(params.only_marked));
    return request<ProcessTreeBundle>(`/cases/${caseId}/process-tree?${query.toString()}`);
  },
  expandProcessTree: (
    caseId: string,
    params: {
      scope?: "case" | "evidence";
      evidence_id?: string;
      source_category?: string;
      source?: string;
      host?: string;
      node_id?: string;
      process_guid?: string;
      process_pid?: number | null;
      process_name?: string | null;
      timestamp?: string | null;
      expansion_type: "children" | "parents" | "siblings" | "activity" | "commands";
      depth?: number;
      time_window_before?: number;
      time_window_after?: number;
      max_nodes?: number;
      max_activity?: number;
      edge_types?: string;
    },
  ) => {
    const query = new URLSearchParams();
    query.set("scope", params.scope ?? "case");
    if (params.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params.host) query.set("host", params.host);
    if (params.node_id) query.set("node_id", params.node_id);
    if (params.process_guid) query.set("process_guid", params.process_guid);
    if (params.process_pid !== undefined && params.process_pid !== null) query.set("process_pid", String(params.process_pid));
    if (params.process_name) query.set("process_name", params.process_name);
    if (params.timestamp) query.set("timestamp", params.timestamp);
    query.set("expansion_type", params.expansion_type);
    if (params.depth) query.set("depth", String(params.depth));
    if (params.time_window_before !== undefined) query.set("time_window_before", String(params.time_window_before));
    if (params.time_window_after !== undefined) query.set("time_window_after", String(params.time_window_after));
    if (params.max_nodes) query.set("max_nodes", String(params.max_nodes));
    if (params.max_activity) query.set("max_activity", String(params.max_activity));
    if (params.edge_types) query.set("edge_types", params.edge_types);
    return request<ProcessTreeExpansion>(`/cases/${caseId}/process-tree/expand?${query.toString()}`);
  },
  getFocusedProcessTree: (
    caseId: string,
    params: {
      scope?: "case" | "evidence";
      evidence_id?: string;
      host?: string;
      pid?: number | null;
      process_guid?: string | null;
      source_event_id?: string | null;
      process_name?: string | null;
      timestamp?: string | null;
      parent_depth?: number;
      child_depth?: number;
      include_siblings?: boolean;
      include_activity?: boolean;
      time_window_before?: number;
      time_window_after?: number;
      max_nodes?: number;
      max_activity?: number;
    },
  ) => {
    const query = new URLSearchParams();
    query.set("scope", params.scope ?? "case");
    if (params.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params.host) query.set("host", params.host);
    if (params.pid !== undefined && params.pid !== null) query.set("pid", String(params.pid));
    if (params.process_guid) query.set("process_guid", params.process_guid);
    if (params.source_event_id) query.set("source_event_id", params.source_event_id);
    if (params.process_name) query.set("process_name", params.process_name);
    if (params.timestamp) query.set("timestamp", params.timestamp);
    if (params.parent_depth !== undefined) query.set("parent_depth", String(params.parent_depth));
    if (params.child_depth !== undefined) query.set("child_depth", String(params.child_depth));
    if (params.include_siblings !== undefined) query.set("include_siblings", String(params.include_siblings));
    if (params.include_activity !== undefined) query.set("include_activity", String(params.include_activity));
    if (params.time_window_before !== undefined) query.set("time_window_before", String(params.time_window_before));
    if (params.time_window_after !== undefined) query.set("time_window_after", String(params.time_window_after));
    if (params.max_nodes) query.set("max_nodes", String(params.max_nodes));
    if (params.max_activity) query.set("max_activity", String(params.max_activity));
    return request<ProcessTreeFocused>(`/cases/${caseId}/process-tree/focused?${query.toString()}`);
  },
  getExecutionStory: (
    caseId: string,
    params: {
      scope?: "case" | "evidence";
      evidence_id?: string;
      host?: string;
      pid?: number | null;
      process_guid?: string | null;
      source_event_id?: string | null;
      command_history_row_id?: string | null;
      origin?: string | null;
      q?: string | null;
      timestamp?: string | null;
      parent_depth?: number;
      child_depth?: number;
      include_activity?: boolean;
      time_window_before?: number;
      time_window_after?: number;
      max_nodes?: number;
    },
  ) => {
    const query = new URLSearchParams();
    query.set("scope", params.scope ?? "case");
    if (params.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params.host) query.set("host", params.host);
    if (params.pid !== undefined && params.pid !== null) query.set("pid", String(params.pid));
    if (params.process_guid) query.set("process_guid", params.process_guid);
    if (params.source_event_id) query.set("source_event_id", params.source_event_id);
    if (params.command_history_row_id) query.set("command_history_row_id", params.command_history_row_id);
    if (params.origin) query.set("origin", params.origin);
    if (params.q) query.set("q", params.q);
    if (params.timestamp) query.set("timestamp", params.timestamp);
    if (params.parent_depth !== undefined) query.set("parent_depth", String(params.parent_depth));
    if (params.child_depth !== undefined) query.set("child_depth", String(params.child_depth));
    if (params.include_activity !== undefined) query.set("include_activity", String(params.include_activity));
    if (params.time_window_before !== undefined) query.set("time_window_before", String(params.time_window_before));
    if (params.time_window_after !== undefined) query.set("time_window_after", String(params.time_window_after));
    if (params.max_nodes) query.set("max_nodes", String(params.max_nodes));
    return request<ExecutionStory>(`/cases/${caseId}/execution-story?${query.toString()}`);
  },
  getCommandHistory: (
    caseId: string,
    params?: {
      evidence_id?: string;
      host?: string;
      host_id?: string | null;
      user?: string;
      shell?: string;
      family?: string;
      launcher?: string;
      classification_confidence?: string;
      source_type?: string;
      source_category?: string;
      source?: string;
      run_id?: string;
      memory_run_id?: string;
      pid?: number;
      ppid?: number;
      process_name?: string;
      source_plugin?: string;
      q?: string;
      search_mode?: TextMatchMode;
      time_from?: string;
      time_to?: string;
      risk_min?: number;
      risk_max?: number;
      only_suspicious?: boolean;
      has_supporting_sources?: boolean;
      page?: number;
      page_size?: number;
      sort?: "timestamp_asc" | "timestamp_desc";
      sort_by?: "timestamp";
      sort_order?: "asc" | "desc";
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null) continue;
      query.set(key, String(value));
    }
    return request<CommandHistoryResponse>(`/cases/${caseId}/command-history${query.size ? `?${query.toString()}` : ""}`);
  },
  extractIndicators: (caseId: string, payload: Record<string, unknown>) =>
    request<{ case_id: string; indicators: ExtractedIndicator[] }>(`/cases/${caseId}/indicators/extract`, { method: "POST", body: JSON.stringify(payload) }),
  resolveIndicators: (caseId: string, payload: Record<string, unknown>) =>
    request<IndicatorResolutionResponse>(`/cases/${caseId}/indicators/resolve`, { method: "POST", body: JSON.stringify(payload) }),
  extractAndResolveIndicators: (caseId: string, payload: Record<string, unknown>) =>
    request<IndicatorResolutionResponse>(`/cases/${caseId}/indicators/extract-resolve`, { method: "POST", body: JSON.stringify(payload) }),
  getStartupPersistence: (
    caseId: string,
    params?: {
      host?: string[];
      evidence_id?: string[];
      parser?: string[];
      type?: string[];
      source?: string[];
      q?: string;
      suspicious_only?: boolean;
      risk_min?: number;
      risk_max?: number;
      enabled?: boolean;
      page?: number;
      page_size?: number;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null || value === "") continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null && item !== "") query.append(key, String(item));
        }
        continue;
      }
      query.set(key, String(value));
    }
    return request<StartupPersistenceResponse>(`/cases/${caseId}/startup-persistence${query.size ? `?${query.toString()}` : ""}`);
  },
  getMotw: (
    caseId: string,
    params?: {
      host?: string[];
      q?: string;
      zone_id?: number[];
      extension?: string[];
      source?: string[];
      risk_min?: number;
      page?: number;
      page_size?: number;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null || value === "") continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null && item !== "") query.append(key, String(item));
        }
        continue;
      }
      query.set(key, String(value));
    }
    return request<MotwResponse>(`/cases/${caseId}/motw${query.size ? `?${query.toString()}` : ""}`);
  },
  getLinuxAuthentication: (
    caseId: string,
    params?: {
      username?: string;
      source_ip?: string;
      result?: string;
      service?: string;
      time_from?: string;
      time_to?: string;
      evidence_id?: string;
      host_id?: string | null;
      event_group?: string;
      offset?: number;
      limit?: number;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null || value === "") continue;
      query.set(key, String(value));
    }
    return request<LinuxAuthenticationInvestigation>(`/cases/${caseId}/linux-authentication${query.size ? `?${query.toString()}` : ""}`);
  },
  getEmailArtifacts: (
    caseId: string,
    params?: {
      host?: string[];
      artifact_type?: string[];
      client?: string[];
      q?: string;
      interesting_only?: boolean;
      risk_min?: number;
      page?: number;
      page_size?: number;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null || value === "") continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null && item !== "") query.append(key, String(item));
        }
        continue;
      }
      query.set(key, String(value));
    }
    return request<EmailArtifactsResponse>(`/cases/${caseId}/email-artifacts${query.size ? `?${query.toString()}` : ""}`);
  },
  search: (payload: Record<string, unknown>) => request<SearchResponse>("/search", { method: "POST", body: JSON.stringify(payload) }),
  searchCase: (
    caseId: string,
    params?: {
      q?: string;
      search_mode?: TextMatchMode;
      exclude_q?: string;
      filters?: string;
      scope?: "events" | "findings" | "all";
      evidence_id?: string;
      platform?: string;
      source_category?: string;
      source?: string;
      artifact_type?: string[];
      parser?: string[];
      backend_variant?: string[];
      parser_backend?: string[];
      exclude_artifact_type?: string[];
      exclude_parser?: string[];
      event_type?: string[];
      event_category?: string[];
      severity?: string[];
      risk_min?: number;
      risk_max?: number;
      status?: string[];
      confidence?: string[];
      finding_type?: string[];
      host?: string;
      host_id?: string | null;
      user?: string;
      exclude_host?: string;
      exclude_user?: string;
      process_name?: string;
      source_file?: string;
      exclude_source_file?: string;
      file_name?: string;
      file_path?: string;
      domain?: string;
      ip?: string;
      hash?: string;
      url?: string;
      suspicious_reason?: string;
      tag?: string;
      marked_only?: boolean;
      marking_status?: string;
      marked_has_note?: boolean;
      marked_in_finding?: boolean;
      time_from?: string;
      time_to?: string;
      sort?: "timestamp_desc" | "timestamp_asc" | "risk_desc" | "risk_asc" | "relevance" | `${string}:asc` | `${string}:desc`;
      page?: number;
      page_size?: number;
      cursor?: string;
      include_highlights?: boolean;
      include_facets?: boolean;
      include_filesystem_timeline?: boolean;
      hide_routine?: boolean;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null) continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null && item !== "") query.append(key, String(item));
        }
        continue;
      }
      query.set(key, String(value));
    }
    return request<SearchV2Response>(`/cases/${caseId}/search${query.size ? `?${query.toString()}` : ""}`);
  },
  getSearchQuickFilters: (caseId: string) => request<SearchQuickFiltersResponse>(`/cases/${caseId}/search/quick-filters`),
  getSearchPresets: (caseId: string) => request<SearchPresetsResponse>(`/cases/${caseId}/search/presets`),
  searchAroundEvent: (caseId: string, eventId: string, params?: { window?: string; page_size?: number }) => {
    const query = new URLSearchParams();
    if (params?.window) query.set("window", params.window);
    if (params?.page_size) query.set("page_size", String(params.page_size));
    return request<SearchV2Response>(`/cases/${caseId}/search/around-event/${eventId}${query.size ? `?${query.toString()}` : ""}`);
  },
  searchRelatedToFinding: (caseId: string, findingId: string, params?: { page_size?: number }) => {
    const query = new URLSearchParams();
    if (params?.page_size) query.set("page_size", String(params.page_size));
    return request<SearchV2Response>(`/cases/${caseId}/search/related-to-finding/${findingId}${query.size ? `?${query.toString()}` : ""}`);
  },
  getEventContext: (caseId: string, eventId: string) => request<EventContextResponse>(`/cases/${caseId}/events/${eventId}/context`),
  markEvent: (
    eventId: string,
    payload: {
      case_id: string;
      evidence_id?: string | null;
      search_doc_id?: string | null;
      stable_event_id?: string | null;
      artifact_type?: string | null;
      timestamp?: string | null;
      host?: string | null;
      status: EventMarkingStatus;
      labels?: string[];
      note?: string | null;
      finding_id?: string | null;
      created_by?: string;
    },
  ) => request<EventMarking>(`/events/${encodeURIComponent(eventId)}/mark`, { method: "POST", body: JSON.stringify(payload) }),
  updateEventMarking: (markingId: string, payload: Partial<Pick<EventMarking, "status" | "labels" | "note" | "finding_id">>) =>
    request<EventMarking>(`/event-markings/${markingId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteEventMarking: (markingId: string) => request<void>(`/event-markings/${markingId}`, { method: "DELETE" }),
  bulkSetEventMarkingStatus: (
    caseId: string,
    payload: {
      status: EventMarkingStatus;
      items: Array<{
        event_id: string;
        evidence_id?: string | null;
        stable_event_id?: string | null;
        artifact_type?: string | null;
        timestamp?: string | null;
        host?: string | null;
      }>;
    },
  ) => request<EventMarking[]>(`/cases/${caseId}/event-markings/bulk-status`, { method: "POST", body: JSON.stringify(payload) }),
  listEventMarkings: (caseId: string, params?: { status?: string; has_note?: boolean; finding_id?: string }) => {
    const query = new URLSearchParams();
    if (params?.status) query.set("status", params.status);
    if (params?.has_note !== undefined) query.set("has_note", String(params.has_note));
    if (params?.finding_id) query.set("finding_id", params.finding_id);
    return request<EventMarking[]>(`/cases/${caseId}/event-markings${query.size ? `?${query.toString()}` : ""}`);
  },
  searchByEntity: (caseId: string, params: { type: string; value: string; page_size?: number }) => {
    const query = new URLSearchParams();
    query.set("type", params.type);
    query.set("value", params.value);
    if (params.page_size) query.set("page_size", String(params.page_size));
    return request<SearchV2Response>(`/cases/${caseId}/search/entity?${query.toString()}`);
  },
  getTimeline: (
    caseId: string,
    params?: {
      host?: string;
      host_id?: string | null;
      evidence_id?: string;
      source_category?: string;
      source?: string;
      run_id?: string;
      memory_run_id?: string;
      process_entity_id?: string;
      pid?: number;
      event_kind?: string[];
      artifact_family?: string[];
      include_undated?: boolean;
      has_correlations?: boolean;
      mode?: TimelineMode;
      q?: string;
      search_mode?: TextMatchMode;
      artifact_type?: string[];
      event_type?: string[];
      event_category?: string[];
      kind?: string;
      risk_min?: number;
      risk_max?: number;
      severity?: string[];
      finding_id?: string;
      process_node_id?: string;
      file_path?: string;
      process_name?: string;
      domain?: string;
      ip?: string;
      user?: string;
      time_from?: string;
      time_to?: string;
      sort?: "timestamp_desc" | "timestamp_asc" | "risk_desc" | "risk_asc";
      page?: number;
      page_size?: number;
      cursor?: string;
      include_findings?: boolean;
      include_bookmarks?: boolean;
      include_facets?: boolean;
      lightweight?: boolean;
      group_by?: "none" | "hour" | "day" | "finding" | "process" | "artifact";
      key_events_only?: boolean;
      hide_routine?: boolean;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null || value === "") continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null && item !== "") query.append(key, String(item));
        }
        continue;
      }
      query.set(key, String(value));
    }
    return request<TimelineResponse>(`/cases/${caseId}/timeline${query.size ? `?${query.toString()}` : ""}`);
  },
  getTimelineQuickFilters: (caseId: string) => request<SearchQuickFiltersResponse>(`/cases/${caseId}/timeline/quick-filters`),
  getTimelineAroundEvent: (caseId: string, eventId: string, params?: { window?: string; page_size?: number }) => {
    const query = new URLSearchParams();
    if (params?.window) query.set("window", params.window);
    if (params?.page_size) query.set("page_size", String(params.page_size));
    return request<TimelineResponse>(`/cases/${caseId}/timeline/around-event/${eventId}${query.size ? `?${query.toString()}` : ""}`);
  },
  getTimelineAroundFinding: (caseId: string, findingId: string, params?: { window?: string; page_size?: number }) => {
    const query = new URLSearchParams();
    if (params?.window) query.set("window", params.window);
    if (params?.page_size) query.set("page_size", String(params.page_size));
    return request<TimelineResponse>(`/cases/${caseId}/timeline/around-finding/${findingId}${query.size ? `?${query.toString()}` : ""}`);
  },
  listTimelineKeyEvents: (caseId: string) => request<TimelineBookmark[]>(`/cases/${caseId}/timeline/key-events`),
  createTimelineKeyEvent: (
    caseId: string,
    payload: {
      event_id: string;
      finding_id?: string | null;
      note?: string;
      category?: TimelineBookmark["category"];
      importance?: TimelineBookmark["importance"];
      created_by?: string;
      include_in_report?: boolean;
    },
  ) => request<TimelineBookmark>(`/cases/${caseId}/timeline/key-events`, { method: "POST", body: JSON.stringify(payload) }),
  updateTimelineKeyEvent: (caseId: string, bookmarkId: string, payload: Partial<TimelineBookmark>) =>
    request<TimelineBookmark>(`/cases/${caseId}/timeline/key-events/${bookmarkId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteTimelineKeyEvent: (caseId: string, bookmarkId: string) => request<void>(`/cases/${caseId}/timeline/key-events/${bookmarkId}`, { method: "DELETE" }),
  exportTimelineKeyEventsMarkdown: (caseId: string, params?: { host?: string; evidence_id?: string }) => {
    const query = new URLSearchParams({ format: "markdown" });
    if (params?.host) query.set("host", params.host);
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    return request<string>(`/cases/${caseId}/timeline/key-events/export?${query.toString()}`);
  },
  getIncidentTimelineDraft: (
    caseId: string,
    params?: {
      sources?: string[];
      host?: string[];
      phase?: string[];
      include_low_signal?: boolean;
      max_items?: number;
      regenerate?: boolean;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value === undefined || value === null) continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null && item !== "") query.append(key, String(item));
        }
        continue;
      }
      query.set(key, String(value));
    }
    return request<IncidentTimelineDraftResponse>(`/cases/${caseId}/incident-timeline/draft${query.size ? `?${query.toString()}` : ""}`);
  },
  regenerateIncidentTimelineDraft: (
    caseId: string,
    payload: {
      sources?: string[];
      host?: string[];
      phase?: string[];
      include_low_signal?: boolean;
      max_items?: number;
    },
  ) => request<IncidentTimelineDraftResponse>(`/cases/${caseId}/incident-timeline/draft`, { method: "POST", body: JSON.stringify(payload) }),
  updateIncidentTimelineItemStatus: (caseId: string, timelineId: string, itemId: string, payload: { status?: string; note?: string; phase?: string }) =>
    request<{ timeline_id: string; item: IncidentTimelineItem; curation?: IncidentTimelineDraftResponse["curation"] }>(
      `/cases/${caseId}/incident-timeline/draft/${timelineId}/items`,
      { method: "PATCH", body: JSON.stringify({ ...payload, item_id: itemId }) },
    ),
  getIncidentTimelineStoryBundle: (caseId: string, itemId: string) =>
    request<IncidentTimelineStoryBundle>(`/cases/${caseId}/incident-timeline/story-bundle?item_id=${encodeURIComponent(itemId)}`),
  exportIncidentTimelineMarkdown: (caseId: string, payload: { items: IncidentTimelineItem[]; title?: string; group_by?: string; include_candidates?: boolean }) =>
    request<string>(`/cases/${caseId}/incident-timeline/export`, { method: "POST", body: JSON.stringify(payload) }),
  listReportTemplates: (caseId: string) => request<{ case_id: string; items: ReportTemplate[] }>(`/cases/${caseId}/reports/templates`),
  listCaseReports: (caseId: string) => request<CaseReport[]>(`/cases/${caseId}/reports`),
  createCaseReportDraft: (
    caseId: string,
    payload: {
      title?: string;
      template?: string;
      filters?: Record<string, unknown>;
      time_range?: Record<string, unknown>;
      sections_enabled?: Record<string, boolean>;
      analyst_notes?: Record<string, string>;
      selected_finding_ids?: string[];
      selected_key_event_ids?: string[];
      selected_process_chain_ids?: string[];
      auto_select?: boolean;
      include_raw_appendix?: boolean;
      include_debug_metadata?: boolean;
    },
  ) => request<CaseReport>(`/cases/${caseId}/reports/draft`, { method: "POST", body: JSON.stringify(payload) }),
  getCaseReport: (caseId: string, reportId: string) => request<CaseReport>(`/cases/${caseId}/reports/${reportId}`),
  updateCaseReport: (caseId: string, reportId: string, payload: Partial<CaseReport>) =>
    request<CaseReport>(`/cases/${caseId}/reports/${reportId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  startCaseReportAiDraft: (caseId: string, reportId: string) =>
    request<{ job: AiJob<AiReportDraft> }>(`/cases/${caseId}/reports/${reportId}/ai-draft`, { method: "POST" }),
  getCaseReportAiDraft: (caseId: string, reportId: string) =>
    request<{ job: AiJob<AiReportDraft> | null }>(`/cases/${caseId}/reports/${reportId}/ai-draft`),
  startFindingSuggestions: (caseId: string) =>
    request<{ job: AiJob<AiFindingSuggestions> }>(`/cases/${caseId}/ai/finding-suggestions`, { method: "POST" }),
  getFindingSuggestions: (caseId: string) =>
    request<{ job: AiJob<AiFindingSuggestions> | null }>(`/cases/${caseId}/ai/finding-suggestions`),
  getCaseReportPreview: (caseId: string, reportId: string) => request<CaseReportPreview>(`/cases/${caseId}/reports/${reportId}/preview`),
  exportCaseReport: async (caseId: string, reportId: string, format: "markdown" | "pdf" = "markdown") => {
    const path = format === "markdown" ? `/reports/${reportId}/download?format=markdown` : `/cases/${caseId}/reports/${reportId}/export?format=${format}`;
    const response = await apiFetch(path);
    if (!response.ok) {
      const body = await response.text();
      let detail = body || `HTTP ${response.status}`;
      try {
        const parsed = JSON.parse(body) as { detail?: string | Record<string, unknown> };
        detail =
          typeof parsed.detail === "string"
            ? parsed.detail
            : parsed.detail
              ? JSON.stringify(parsed.detail)
              : detail;
      } catch {
        // Keep raw body.
      }
      throw new Error(detail);
    }
    return {
      blob: await response.blob(),
      filename: extractDownloadFilename(response.headers.get("content-disposition"), `case-report-${caseId}.${format === "pdf" ? "pdf" : "md"}`),
    };
  },
  searchFacets: (params?: { caseId?: string; evidenceId?: string; hostId?: string }) => {
    const query = new URLSearchParams();
    if (params?.caseId) query.append("case_id", params.caseId);
    if (params?.evidenceId) query.append("evidence_id", params.evidenceId);
    if (params?.hostId) query.append("host_id", params.hostId);
    return request<SearchFacets>(`/search/facets${query.size ? `?${query.toString()}` : ""}`);
  },
  fileHistory: (caseId: string, params: { path: string; host?: string; evidenceId?: string }) => {
    const query = new URLSearchParams({ path: params.path });
    if (params.host) query.append("host", params.host);
    if (params.evidenceId) query.append("evidence_id", params.evidenceId);
    return request<FileHistoryResponse>(`/cases/${caseId}/file-history?${query.toString()}`);
  },
  siem: (payload: Record<string, unknown>) => request<SearchResponse>("/siem", { method: "POST", body: JSON.stringify(payload) }),
  siemFields: (caseId?: string) => request<SiemFieldsResponse>(`/siem/fields${caseId ? `?case_id=${caseId}` : ""}`),
  siemExternalLinks: (params?: { case_id?: string; query?: string; artifact_type?: string; event_id?: string; detection_id?: string }) => {
    const query = new URLSearchParams();
    if (params?.case_id) query.append("case_id", params.case_id);
    if (params?.query) query.append("query", params.query);
    if (params?.artifact_type) query.append("artifact_type", params.artifact_type);
    if (params?.event_id) query.append("event_id", params.event_id);
    if (params?.detection_id) query.append("detection_id", params.detection_id);
    return request<SiemExternalLinks>(`/siem/external/links${query.size ? `?${query.toString()}` : ""}`);
  },
  listSiemQueryHistory: () => request<Array<Record<string, unknown>>>("/siem/query-history"),
  saveSiemQueryHistory: (payload: Record<string, unknown>) => request<Array<Record<string, unknown>>>("/siem/query-history", { method: "POST", body: JSON.stringify(payload) }),
  listSiemSavedSearches: () => request<Array<Record<string, unknown>>>("/siem/saved-searches"),
  createSiemSavedSearch: (payload: Record<string, unknown>) => request<Record<string, unknown>>("/siem/saved-searches", { method: "POST", body: JSON.stringify(payload) }),
  deleteSiemSavedSearch: (searchId: string) => request<{ status: string }>(`/siem/saved-searches/${searchId}`, { method: "DELETE" }),
  timeline: (payload: Record<string, unknown>) => request<SearchResponse>("/timeline", { method: "POST", body: JSON.stringify(payload) }),
  listActivity: () => request<ActivityEvent[]>("/activity"),
  listCaseActivity: (caseId: string) => request<ActivityEvent[]>(`/cases/${caseId}/activity`),
  listFindings: (
    caseId: string,
    params?: {
      severity?: string;
      confidence?: string;
      status?: string;
      finding_type?: string;
      evidence_id?: string;
      linked_evidence_id?: string;
      linked_host_id?: string;
      host?: string;
      host_id?: string;
      tag?: string;
      q?: string;
      include_archived?: boolean;
    },
  ) => {
    const query = new URLSearchParams();
    if (params?.severity) query.set("severity", params.severity);
    if (params?.confidence) query.set("confidence", params.confidence);
    if (params?.status) query.set("status", params.status);
    if (params?.finding_type) query.set("finding_type", params.finding_type);
    if (params?.evidence_id) query.set("evidence_id", params.evidence_id);
    if (params?.linked_evidence_id) query.set("linked_evidence_id", params.linked_evidence_id);
    if (params?.linked_host_id) query.set("linked_host_id", params.linked_host_id);
    if (params?.host) query.set("host", params.host);
    if (params?.host_id) query.set("host_id", params.host_id);
    if (params?.tag) query.set("tag", params.tag);
    if (params?.q) query.set("q", params.q);
    if (params?.include_archived) query.set("include_archived", "true");
    return request<Finding[] | FindingListResponse>(`/cases/${caseId}/findings${query.size ? `?${query.toString()}` : ""}`).then((payload) => Array.isArray(payload) ? payload : payload.items);
  },
  listFindingsPage: (
    caseId: string,
    params?: {
      status?: string;
      severity?: string;
      confidence?: string;
      rule?: string;
      category?: string;
      source_category?: string;
      evidence_id?: string;
      linked_evidence_id?: string;
      linked_host_id?: string;
      process_entity_id?: string;
      pid?: number | string;
      tag?: string;
      q?: string;
      include_archived?: boolean;
      suppressed?: boolean;
      assigned_to?: string;
      has_correlations?: boolean;
      time_from?: string;
      time_to?: string;
      page?: number;
      page_size?: number;
      host_id?: string;
    },
  ) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== "") query.set(key, String(value));
    }
    return request<FindingListResponse | Finding[]>(`/cases/${caseId}/findings${query.size ? `?${query.toString()}` : ""}`).then((payload) => Array.isArray(payload) ? { items: payload, results: payload, total: payload.length, page: params?.page ?? 1, page_size: params?.page_size ?? payload.length, total_pages: payload.length ? 1 : 0 } : payload);
  },
  getFinding: (caseId: string, findingId: string) => request<FindingDetail | Finding>(`/cases/${caseId}/findings/${findingId}`),
  createFinding: (caseId: string, payload: Partial<Finding>) => request<Finding>(`/cases/${caseId}/findings`, { method: "POST", body: JSON.stringify(payload) }),
  updateFinding: (caseId: string, findingId: string, payload: Partial<Finding>) => request<Finding>(`/cases/${caseId}/findings/${findingId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteFinding: (caseId: string, findingId: string) => request<void>(`/cases/${caseId}/findings/${findingId}`, { method: "DELETE" }),
  updateFindingStatus: (caseId: string, findingId: string, payload: { status: string; analyst?: string; note?: string | null }) =>
    request<Finding>(`/cases/${caseId}/findings/${findingId}/status`, { method: "POST", body: JSON.stringify(payload) }),
  suppressFinding: (caseId: string, findingId: string, payload?: { analyst?: string; reason?: string | null }) =>
    request<Finding>(`/cases/${caseId}/findings/${findingId}/suppress`, { method: "POST", body: JSON.stringify(payload ?? {}) }),
  unsuppressFinding: (caseId: string, findingId: string, payload: { analyst?: string; reason: string; target_status?: string }) =>
    request<Finding>(`/cases/${caseId}/findings/${findingId}/unsuppress`, { method: "POST", body: JSON.stringify(payload) }),
  assignFinding: (caseId: string, findingId: string, payload: { assignee: string; assigned_by?: string }) =>
    request<Finding>(`/cases/${caseId}/findings/${findingId}/assign`, { method: "POST", body: JSON.stringify(payload) }),
  unassignFinding: (caseId: string, findingId: string) =>
    request<Finding>(`/cases/${caseId}/findings/${findingId}/unassign`, { method: "POST", body: JSON.stringify({}) }),
  resolveFindingIndicators: (caseId: string, payload: FindingIndicatorResolveRequest) =>
    request<FindingIndicatorResolveResponse>(`/cases/${caseId}/finding-indicators/resolve`, { method: "POST", body: JSON.stringify(payload) }),
  bulkFindingStatus: (caseId: string, payload: { finding_ids: string[]; status: string; analyst?: string; note?: string | null }) =>
    request<{ updated: number; items: Finding[] }>(`/cases/${caseId}/findings/bulk-status`, { method: "POST", body: JSON.stringify(payload) }),
  runCorrelation: (
    caseId: string,
    payload?: {
      evidence_id?: string | null;
      host?: string | null;
      canonical_host?: string | null;
      host_alias_mode?: string | null;
      finding_types?: string[];
      force?: boolean;
      force_reset_status?: boolean;
      page?: number;
      page_size?: number;
      host_id?: string | null;
    },
  ) => request<{ report: CorrelationRunResult; findings: Finding[] }>(`/cases/${caseId}/correlate`, { method: "POST", body: JSON.stringify(payload ?? {}) }),
  exportFindingMarkdown: (findingId: string) => request<string>(`/findings/${findingId}/export-markdown`, { method: "POST" }),
  listRules: (params?: Record<string, string | number | boolean | undefined>) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== "") query.append(key, String(value));
    }
    return request<RuleListResponse>(`/rules${query.size ? `?${query.toString()}` : ""}`);
  },
  listHuntingRules: (caseId: string, params?: Record<string, string | number | boolean | undefined>) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== "") query.append(key, String(value));
    }
    return request<HuntingRuleListResponse>(`/cases/${caseId}/rules${query.size ? `?${query.toString()}` : ""}`);
  },
  getHuntingRule: (caseId: string, ruleId: string) => request<{ rule: HuntingRule }>(`/cases/${caseId}/rules/${encodeURIComponent(ruleId)}`),
  getCaseRuleQuality: (caseId: string, params?: Record<string, string>) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value) query.set(key, value);
    }
    return request<RuleQualityResponse>(`/cases/${caseId}/rules/quality${query.size ? "?" + query.toString() : ""}`);
  },
  getGlobalRuleQuality: (params?: Record<string, string>) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value) query.set(key, value);
    }
    return request<RuleQualityResponse>(`/rules/hunting/quality${query.size ? "?" + query.toString() : ""}`);
  },
  evaluateHuntingRule: (caseId: string, ruleId: string, payload?: { evidence_id?: string | null; process_entity_id?: string | null; artifact_family?: string | null; dry_run?: boolean; apply?: boolean; include_disabled?: boolean }) =>
    request<HuntingEvaluationEnqueueResponse | HuntingEvaluationResult>(`/cases/${caseId}/rules/${encodeURIComponent(ruleId)}/evaluate`, { method: "POST", body: JSON.stringify(payload ?? { dry_run: true }) }),
  evaluateHuntingRules: (caseId: string, payload?: { rule_id?: string | null; evidence_id?: string | null; process_entity_id?: string | null; artifact_family?: string | null; dry_run?: boolean; apply?: boolean; include_disabled?: boolean }) =>
    request<HuntingEvaluationEnqueueResponse | HuntingEvaluationResult>(`/cases/${caseId}/rules/evaluate`, { method: "POST", body: JSON.stringify(payload ?? { dry_run: true }) }),
  cancelDetectionRun: (caseId: string, runId: string) =>
    request<HuntingDetectionRun & { job_id?: string | null; cancelled?: boolean }>(`/cases/${caseId}/detection-runs/${runId}/cancel`, { method: "POST", body: JSON.stringify({}) }),
  listDetectionRuns: (caseId: string) => request<{ items: HuntingDetectionRun[]; total: number }>(`/cases/${caseId}/detection-runs`),
  getDetectionRun: (caseId: string, runId: string) => request<HuntingDetectionRun>(`/cases/${caseId}/detection-runs/${runId}`),
  getSigmaCoverage: (params?: { case_id?: string; scope?: "global" | "case" | "all" }) => {
    const query = new URLSearchParams();
    if (params?.case_id) query.set("case_id", params.case_id);
    if (params?.scope) query.set("scope", params.scope);
    return request<SigmaCoverageReport>(`/rules/sigma/coverage${query.size ? `?${query.toString()}` : ""}`);
  },
  createSigmaSnapshot: (payload: { case_id?: string; scope?: "global" | "case" | "all"; label?: string }) =>
    request<SigmaRuleLibrarySnapshot>("/rules/sigma/snapshot", { method: "POST", body: JSON.stringify(payload) }),
  getRuleCoverageSummary: (params?: { case_id?: string; scope?: "global" | "case" | "all" }) => {
    const query = new URLSearchParams();
    if (params?.case_id) query.set("case_id", params.case_id);
    if (params?.scope) query.set("scope", params.scope);
    return request<SigmaCoverageReport>(`/rules/coverage/summary${query.size ? `?${query.toString()}` : ""}`);
  },
  listRuleCoverage: (params?: { case_id?: string; scope?: "global" | "case" | "all"; status?: string; logsource?: string; missing_field?: string; severity?: string; page?: number; page_size?: number }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== "") query.set(key, String(value));
    }
    return request<{ total: number; page: number; page_size: number; total_pages: number; items: Array<Record<string, unknown>> }>(`/rules/coverage${query.size ? `?${query.toString()}` : ""}`);
  },
  promoteCaseSigmaRulesToGlobal: (payload: { case_id: string; confirm: string; mode?: "copy_keep_case" | "convert_to_global" }) =>
    request<SigmaPromotionResult>("/rules/sigma/promote-case-to-global", { method: "POST", body: JSON.stringify(payload) }),
  getRule: (ruleId: string) => request<Rule>(`/rules/${ruleId}`),
  createRule: (payload: Partial<Rule>) => request<Rule>("/rules", { method: "POST", body: JSON.stringify(payload) }),
  validateRule: (payload: { engine: string; content: string }) => request<Record<string, unknown>>("/rules/validate", { method: "POST", body: JSON.stringify(payload) }),
  uploadRule: (file: File, options?: { engine?: string; import_mode?: string; case_id?: string; namespace?: string; enabled?: boolean }) => {
    const formData = new FormData();
    formData.append("file", file);
    if (options?.engine) formData.append("engine", options.engine);
    if (options?.import_mode) formData.append("import_mode", options.import_mode);
    if (options?.case_id) formData.append("case_id", options.case_id);
    if (options?.namespace) formData.append("namespace", options.namespace);
    if (typeof options?.enabled === "boolean") formData.append("enabled", String(options.enabled));
    return uploadFormData<RuleImportResponse>("/rules/upload", formData);
  },
  updateRule: (ruleId: string, payload: Partial<Rule>) => request<Rule>(`/rules/${ruleId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  toggleRule: (ruleId: string) => request<Rule>(`/rules/${ruleId}/toggle`, { method: "PATCH" }),
  deleteRule: (ruleId: string) => request<void>(`/rules/${ruleId}`, { method: "DELETE" }),
  bulkUpdateRules: (payload: {
    rule_ids?: string[];
    mode: "selected" | "matching" | "all_imported";
    engine?: string;
    namespace?: string;
    severity?: string;
    import_run_id?: string;
    source_pack?: string;
    enabled?: boolean | null;
    scope?: string;
    case_id?: string;
    search?: string;
    confirm?: string;
  }) => request<RuleBulkUpdateResult>("/rules/bulk", { method: "PATCH", body: JSON.stringify(payload) }),
  previewBulkRules: (payload: {
    rule_ids?: string[];
    mode: "selected" | "matching" | "all_imported";
    engine?: string;
    namespace?: string;
    severity?: string;
    import_run_id?: string;
    source_pack?: string;
    enabled?: boolean | null;
    scope?: string;
    case_id?: string;
    search?: string;
  }) => request<RuleBulkPreviewResult>("/rules/bulk/preview", { method: "POST", body: JSON.stringify(payload) }),
  bulkDeleteRules: (payload: {
    rule_ids?: string[];
    mode: "selected" | "matching" | "all_imported";
    engine?: string;
    namespace?: string;
    severity?: string;
    import_run_id?: string;
    source_pack?: string;
    enabled?: boolean | null;
    scope?: string;
    case_id?: string;
    search?: string;
    confirm?: string;
  }) => request<RuleBulkDeleteResult>("/rules/bulk", { method: "DELETE", body: JSON.stringify(payload) }),
  importRuleFile: async (file: File, options?: { engine?: string; import_mode?: string; case_id?: string; namespace?: string; enabled?: boolean }) => {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("engine", options?.engine ?? "auto");
    formData.append("import_mode", options?.import_mode ?? "auto");
    if (options?.case_id) formData.append("case_id", options.case_id);
    if (options?.namespace) formData.append("namespace", options.namespace);
    formData.append("enabled", String(options?.enabled ?? true));
    const response = await apiFetch(`/rules/import-file`, { method: "POST", body: formData });
    if (!response.ok) throw new Error(await response.text());
    return (await response.json()) as RuleImportResponse;
  },
  importRuleArchive: async (file: File, options?: { engine?: string; import_mode?: string; case_id?: string; namespace?: string; enabled?: boolean }) => {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("engine", options?.engine ?? "auto");
    formData.append("import_mode", options?.import_mode ?? "auto");
    if (options?.case_id) formData.append("case_id", options.case_id);
    if (options?.namespace) formData.append("namespace", options.namespace);
    formData.append("enabled", String(options?.enabled ?? true));
    const response = await apiFetch(`/rules/import-archive`, { method: "POST", body: formData });
    if (!response.ok) throw new Error(await response.text());
    return (await response.json()) as RuleImportResponse;
  },
  listRuleImports: (options?: { case_id?: string; engine?: string; limit?: number }) => {
    const query = new URLSearchParams();
    if (options?.case_id) query.append("case_id", options.case_id);
    if (options?.engine) query.append("engine", options.engine);
    if (typeof options?.limit === "number") query.append("limit", String(options.limit));
    return request<RuleImportRunListResponse>(`/rules/imports${query.size ? `?${query.toString()}` : ""}`);
  },
  getRuleImport: (importRunId: string) => request<RuleImportRun>(`/rules/imports/${importRunId}`),
  cancelRuleImport: (importRunId: string) => request<RuleImportRun>(`/rules/imports/${importRunId}/cancel`, { method: "POST" }),
  getRuleEngineStatus: () => request<RuleEngineStatus>("/rules/engines/status"),
  listRuleSets: (params?: Record<string, string | number | boolean | undefined>) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== "") query.append(key, String(value));
    }
    return request<RuleSetListResponse>(`/rule-sets${query.size ? `?${query.toString()}` : ""}`);
  },
  getRuleSet: (ruleSetId: string) => request<RuleSet>(`/rule-sets/${ruleSetId}`),
  toggleRuleSet: (ruleSetId: string) => request<RuleSet>(`/rule-sets/${ruleSetId}/toggle`, { method: "PATCH" }),
  deleteRuleSet: (ruleSetId: string) => request<void>(`/rule-sets/${ruleSetId}`, { method: "DELETE" }),
  bulkDeleteRuleSets: (payload: {
    pack_ids?: string[];
    mode: "selected" | "matching";
    engine?: string;
    namespace?: string;
    enabled?: boolean | null;
    scope?: string;
    case_id?: string;
    search?: string;
    confirm?: string;
  }) => request<RuleBulkDeleteResult>("/rule-sets/bulk", { method: "DELETE", body: JSON.stringify(payload) }),
  runRule: (ruleId: string, payload: { case_id: string; evidence_id?: string | null; mode?: string; dry_run?: boolean; include_parsed_outputs?: boolean | null; include_archives?: boolean | null; include_text_outputs?: boolean | null; max_file_size_mb?: number | null }) =>
    request<RuleRunResult>(`/rules/${ruleId}/run`, { method: "POST", body: JSON.stringify(payload) }),
  runRuleSet: (ruleSetId: string, payload: { case_id: string; evidence_id?: string | null; mode?: string; dry_run?: boolean; include_parsed_outputs?: boolean | null; include_archives?: boolean | null; include_text_outputs?: boolean | null; max_file_size_mb?: number | null }) =>
    request<RuleRunResult>(`/rule-sets/${ruleSetId}/run`, { method: "POST", body: JSON.stringify(payload) }),
  preflightSigmaSmoke: (payload: SigmaSmokeRequest) =>
    request<SigmaSmokeResponse>("/rules/sigma/smoke/preflight", { method: "POST", body: JSON.stringify(payload) }),
  runSigmaSmoke: (payload: SigmaSmokeRequest) =>
    request<SigmaSmokeResponse>("/rules/sigma/smoke/run", { method: "POST", body: JSON.stringify(payload) }),
  listRuleRuns: (ruleId: string) => request<RuleRun[]>(`/rules/${ruleId}/runs`),
  getRuleRun: (runId: string) => request<RuleRun>(`/rule-runs/${runId}`),
  getCaseRuleRun: (caseId: string, runId: string) => request<RuleRun>(`/cases/${caseId}/rules/runs/${runId}`),
  listCaseRuleRuns: (caseId: string) => request<RuleRun[]>(`/cases/${caseId}/rule-runs`),
  cancelRuleRun: (runId: string) => request<RuleRunActionResult>(`/rule-runs/${runId}/cancel`, { method: "POST" }),
  markRuleRunStale: (runId: string) => request<RuleRunActionResult>(`/rule-runs/${runId}/mark-stale`, { method: "POST" }),
  retryRuleRun: (runId: string) => request<RuleRunActionResult>(`/rule-runs/${runId}/retry`, { method: "POST" }),
  deleteRuleRun: (runId: string) => request<void>(`/rule-runs/${runId}`, { method: "DELETE" }),
  bulkCancelRuleRuns: (payload: { run_ids?: string[]; statuses?: string[]; engine?: string; case_id?: string; older_than_minutes?: number | null; mode: "selected" | "matching" }) =>
    request<RuleRunBulkActionResult>("/rule-runs/bulk/cancel", { method: "POST", body: JSON.stringify(payload) }),
  bulkMarkStaleRuleRuns: (payload: { run_ids?: string[]; statuses?: string[]; engine?: string; case_id?: string; older_than_minutes?: number | null; mode: "selected" | "matching" }) =>
    request<RuleRunBulkActionResult>("/rule-runs/mark-stale", { method: "POST", body: JSON.stringify(payload) }),
  markAbandonedRuleRunsStale: (params?: { case_id?: string; older_than_minutes?: number | null }) => {
    const query = new URLSearchParams();
    if (params?.case_id) query.set("case_id", params.case_id);
    if (typeof params?.older_than_minutes === "number") query.set("older_than_minutes", String(params.older_than_minutes));
    return request<RuleRunBulkActionResult>(`/rule-runs/mark-stale-abandoned${query.size ? `?${query.toString()}` : ""}`, { method: "POST" });
  },
  bulkRetryRuleRuns: (payload: { run_ids?: string[]; statuses?: string[]; engine?: string; case_id?: string; older_than_minutes?: number | null; mode: "selected" | "matching" }) =>
    request<RuleRunBulkActionResult>("/rule-runs/bulk/retry", { method: "POST", body: JSON.stringify(payload) }),
  bulkDeleteRuleRuns: (payload: { run_ids?: string[]; statuses?: string[]; engine?: string; case_id?: string; older_than_minutes?: number | null; mode: "selected" | "matching" }) =>
    request<RuleRunBulkActionResult>("/rule-runs/bulk", { method: "DELETE", body: JSON.stringify(payload) }),
  runRulesForCase: (
    caseId: string,
    payload: {
      rule_types?: string[];
      engines?: string[];
      rule_ids?: string[];
      enabled_only?: boolean;
      engine?: string;
      severity?: string;
      namespace?: string;
      scope?: string;
      evidence_id?: string | null;
      host?: string;
      time_from?: string | null;
      time_to?: string | null;
      selected_paths?: string[];
      force?: boolean;
      search?: string;
      include_disabled?: boolean;
      enabled?: boolean;
      include_parsed_outputs?: boolean | null;
      include_archives?: boolean | null;
      include_text_outputs?: boolean | null;
      max_file_size_mb?: number | null;
      run_mode?: "fast_triage" | "balanced" | "exhaustive";
    },
  ) => request<{ accepted: boolean; run_id?: string; status: string; queued_rules?: number; message?: string }>(`/cases/${caseId}/rules/run`, { method: "POST", body: JSON.stringify(payload) }),
  listDetections: (
    caseId: string,
    options?: {
      include_deleted?: boolean;
      include_stale?: boolean;
      include_event_preview?: boolean;
      source?: string;
      engine?: string;
      rule_id?: string;
      rule_run_id?: string;
      import_run_id?: string;
      source_pack?: string;
      severity?: string;
      status?: string;
      rule_name?: string;
      evidence_id?: string;
      host?: string;
      user?: string;
      artifact_type?: string;
      source_file?: string;
      matched_object_type?: string;
      q?: string;
      has_linked_event?: boolean;
      has_file_target?: boolean;
      created_from?: string;
      created_to?: string;
      orphaned_only?: boolean;
      run_type?: string;
      page?: number;
      page_size?: number;
      sort_field?: string;
      sort_direction?: string;
    },
  ) => {
    const query = new URLSearchParams();
    if (options?.include_deleted) query.append("include_deleted", "true");
    if (options?.include_stale) query.append("include_stale", "true");
    if (options?.include_event_preview) query.append("include_event_preview", "true");
    if (options?.source) query.append("source", options.source);
    if (options?.engine) query.append("engine", options.engine);
    if (options?.rule_id) query.append("rule_id", options.rule_id);
    if (options?.rule_run_id) query.append("rule_run_id", options.rule_run_id);
    if (options?.import_run_id) query.append("import_run_id", options.import_run_id);
    if (options?.source_pack) query.append("source_pack", options.source_pack);
    if (options?.severity) query.append("severity", options.severity);
    if (options?.status) query.append("status", options.status);
    if (options?.rule_name) query.append("rule_name", options.rule_name);
    if (options?.evidence_id) query.append("evidence_id", options.evidence_id);
    if (options?.host) query.append("host", options.host);
    if (options?.user) query.append("user", options.user);
    if (options?.artifact_type) query.append("artifact_type", options.artifact_type);
    if (options?.source_file) query.append("source_file", options.source_file);
    if (options?.matched_object_type) query.append("matched_object_type", options.matched_object_type);
    if (options?.q) query.append("q", options.q);
    if (typeof options?.has_linked_event === "boolean") query.append("has_linked_event", String(options.has_linked_event));
    if (typeof options?.has_file_target === "boolean") query.append("has_file_target", String(options.has_file_target));
    if (options?.created_from) query.append("created_from", options.created_from);
    if (options?.created_to) query.append("created_to", options.created_to);
    if (options?.orphaned_only) query.append("orphaned_only", "true");
    if (options?.run_type) query.append("run_type", options.run_type);
    if (options?.page) query.append("page", String(options.page));
    if (options?.page_size) query.append("page_size", String(options.page_size));
    if (options?.sort_field) query.append("sort_field", options.sort_field);
    if (options?.sort_direction) query.append("sort_direction", options.sort_direction);
    return request<PaginatedDetections>(`/cases/${caseId}/detections${query.size ? `?${query.toString()}` : ""}`);
  },
  listAllDetections: (
    options?: {
      case_id?: string;
      include_deleted?: boolean;
      include_stale?: boolean;
      include_event_preview?: boolean;
      source?: string;
      engine?: string;
      rule_id?: string;
      rule_run_id?: string;
      import_run_id?: string;
      source_pack?: string;
      severity?: string;
      status?: string;
      rule_name?: string;
      evidence_id?: string;
      host?: string;
      user?: string;
      artifact_type?: string;
      source_file?: string;
      matched_object_type?: string;
      q?: string;
      has_linked_event?: boolean;
      has_file_target?: boolean;
      created_from?: string;
      created_to?: string;
      orphaned_only?: boolean;
      run_type?: string;
      page?: number;
      page_size?: number;
      sort_field?: string;
      sort_direction?: string;
    },
  ) => {
    const query = new URLSearchParams();
    if (options?.case_id) query.append("case_id", options.case_id);
    if (options?.include_deleted) query.append("include_deleted", "true");
    if (options?.include_stale) query.append("include_stale", "true");
    if (options?.include_event_preview) query.append("include_event_preview", "true");
    if (options?.source) query.append("source", options.source);
    if (options?.engine) query.append("engine", options.engine);
    if (options?.rule_id) query.append("rule_id", options.rule_id);
    if (options?.rule_run_id) query.append("rule_run_id", options.rule_run_id);
    if (options?.import_run_id) query.append("import_run_id", options.import_run_id);
    if (options?.source_pack) query.append("source_pack", options.source_pack);
    if (options?.severity) query.append("severity", options.severity);
    if (options?.status) query.append("status", options.status);
    if (options?.rule_name) query.append("rule_name", options.rule_name);
    if (options?.evidence_id) query.append("evidence_id", options.evidence_id);
    if (options?.host) query.append("host", options.host);
    if (options?.user) query.append("user", options.user);
    if (options?.artifact_type) query.append("artifact_type", options.artifact_type);
    if (options?.source_file) query.append("source_file", options.source_file);
    if (options?.matched_object_type) query.append("matched_object_type", options.matched_object_type);
    if (options?.q) query.append("q", options.q);
    if (typeof options?.has_linked_event === "boolean") query.append("has_linked_event", String(options.has_linked_event));
    if (typeof options?.has_file_target === "boolean") query.append("has_file_target", String(options.has_file_target));
    if (options?.created_from) query.append("created_from", options.created_from);
    if (options?.created_to) query.append("created_to", options.created_to);
    if (options?.orphaned_only) query.append("orphaned_only", "true");
    if (options?.run_type) query.append("run_type", options.run_type);
    if (options?.page) query.append("page", String(options.page));
    if (options?.page_size) query.append("page_size", String(options.page_size));
    if (options?.sort_field) query.append("sort_field", options.sort_field);
    if (options?.sort_direction) query.append("sort_direction", options.sort_direction);
    return request<PaginatedDetections>(`/detections${query.size ? `?${query.toString()}` : ""}`);
  },
  getDetectionFacets: (caseId?: string) => request<DetectionFacets>(`/detections/facets${caseId ? `?case_id=${caseId}` : ""}`),
  getDetectionSummary: (options?: {
    case_id?: string;
    source?: string;
    engine?: string;
    rule_id?: string;
    rule_run_id?: string;
    import_run_id?: string;
    source_pack?: string;
    severity?: string;
    status?: string;
    rule_name?: string;
    evidence_id?: string;
    host?: string;
    user?: string;
    artifact_type?: string;
    source_file?: string;
    q?: string;
    run_type?: string;
    limit?: number;
  }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(options ?? {})) {
      if (value !== undefined && value !== null && value !== "") query.append(key, String(value));
    }
    return request<DetectionSummary>(`/detections/summary${query.size ? `?${query.toString()}` : ""}`);
  },
  getEvidenceDetectionSummary: (evidenceId: string, options?: {
    case_id?: string;
    source?: string;
    engine?: string;
    rule_id?: string;
    rule_run_id?: string;
    import_run_id?: string;
    source_pack?: string;
    severity?: string;
    status?: string;
    rule_name?: string;
    host?: string;
    user?: string;
    artifact_type?: string;
    source_file?: string;
    q?: string;
    run_type?: string;
    limit?: number;
  }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(options ?? {})) {
      if (value !== undefined && value !== null && value !== "") query.append(key, String(value));
    }
    return request<DetectionSummary>(`/evidences/${evidenceId}/detections/summary${query.size ? `?${query.toString()}` : ""}`);
  },
  getDetection: (detectionId: string) => request<Detection>(`/detections/${detectionId}`),
  getCaseDetection: (caseId: string, detectionId: string) => request<Detection>(`/cases/${caseId}/detections/${detectionId}`),
  updateDetection: (detectionId: string, payload: { status?: string; confidence?: number | null; analyst_note?: string | null }) =>
    request<Detection>(`/detections/${detectionId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteDetection: (detectionId: string) => request<void>(`/detections/${detectionId}`, { method: "DELETE" }),
  previewBulkDetections: (payload: {
    mode: "selected" | "matching" | "rule_run" | "rule" | "import_run" | "source_pack" | "orphaned_rules";
    detection_ids?: string[];
    filters?: DetectionBulkFilterSet;
    case_id?: string;
    rule_run_id?: string;
    rule_id?: string;
    import_run_id?: string;
    source_pack?: string;
  }) => request<DetectionBulkPreviewResult>("/detections/bulk/preview", { method: "POST", body: JSON.stringify(payload) }),
  updateBulkDetections: (payload: {
    action: "mark_reviewed" | "mark_dismissed" | "mark_new";
    mode: "selected" | "matching" | "rule_run" | "rule" | "import_run" | "source_pack" | "orphaned_rules";
    detection_ids?: string[];
    filters?: DetectionBulkFilterSet;
    case_id?: string;
    rule_run_id?: string;
    rule_id?: string;
    import_run_id?: string;
    source_pack?: string;
    confirm?: string | null;
  }) => request<DetectionBulkActionResult>("/detections/bulk", { method: "PATCH", body: JSON.stringify(payload) }),
  deleteBulkDetections: (payload: {
    mode: "selected" | "matching" | "rule_run" | "rule" | "import_run" | "source_pack" | "orphaned_rules";
    detection_ids?: string[];
    filters?: DetectionBulkFilterSet;
    case_id?: string;
    rule_run_id?: string;
    rule_id?: string;
    import_run_id?: string;
    source_pack?: string;
    confirm?: string | null;
  }) => request<DetectionBulkActionResult>("/detections/bulk", { method: "DELETE", body: JSON.stringify(payload) }),
  bulkDetections: (payload: {
    detection_ids: string[];
    action: "delete" | "archive" | "mark_reviewed" | "mark_false_positive";
    case_id?: string;
    engine?: string;
    severity?: string;
    status?: string;
    rule_name?: string;
    evidence_id?: string;
    has_linked_event?: boolean;
    has_file_target?: boolean;
  }) =>
    request<{ updated: number }>("/detections/bulk", { method: "POST", body: JSON.stringify(payload) }),
  getDetectionEvent: (detectionId: string) => request<Record<string, unknown>>(`/detections/${detectionId}/event`),
  promoteDetectionToFinding: (detectionId: string) => request<Finding>(`/detections/${detectionId}/promote-to-finding`, { method: "POST" }),
  getSystemStatus: () => request<SystemStatus>("/system/status"),
  getSystemVersion: () => request<SystemVersionInfo>("/system/version"),
  getSystemCapabilities: () => request<SystemCapabilities>("/system/capabilities"),
  getSystemSettings: () => request<SystemSettingsResponse>("/system/settings"),
  getUpdateStatus: () => request<UpdateStatus>("/system/update-status"),
  checkForUpdates: () => request<UpdateStatus>("/system/update-status/check", { method: "POST" }),
  getHostAgent: () => request<HostAgentState>("/admin/host-agent"),
  getMemoryModule: () => request<MemoryModuleState>("/admin/memory-module"),
  requestHostAgentAction: (payload: { action: "restart" | "upgrade" | "memory"; services?: string[]; memory?: "on" | "off" }) =>
    request<HostAgentRequest>("/admin/host-agent/requests", { method: "POST", body: JSON.stringify(payload) }),
  getInstanceSettings: () => request<InstanceSettingsResponse>("/admin/instance-settings"),
  updateInstanceSettings: (settings: Record<string, InstanceSettingValue | null>) =>
    request<InstanceSettingsResponse>("/admin/instance-settings", { method: "PATCH", body: JSON.stringify({ settings }) }),
  updateSystemSettings: (settings: Record<string, unknown>) =>
    request<SystemSettingsPatchResponse>("/system/settings", { method: "PATCH", body: JSON.stringify({ settings }) }),
  resetSystemSettings: () => request<SystemSettingsPatchResponse>("/system/settings/reset", { method: "POST" }),
  getAdminPerformance: () => request<PerformanceState>("/admin/performance"),
  getAdminPerformanceResources: () => request<PerformanceState["resources"]>("/admin/performance/resources"),
  updateAdminPerformance: (payload: { profile: string; settings?: Record<string, unknown>; confirm_max?: boolean }) =>
    request<PerformancePatchResponse>("/admin/performance", { method: "PATCH", body: JSON.stringify(payload) }),
  applyAdminPerformance: (payload: { profile: string; settings?: Record<string, unknown>; confirm_max?: boolean }) =>
    request<PerformancePatchResponse>("/admin/performance/apply", { method: "POST", body: JSON.stringify(payload) }),
  applyAdminPerformanceProfile: (payload: { profile: string; settings?: Record<string, unknown>; confirm_max?: boolean }) =>
    request<PerformancePatchResponse>("/admin/performance/apply-profile", { method: "POST", body: JSON.stringify(payload) }),
  applyAdminPerformanceRecommended: (payload?: { confirm_max?: boolean }) =>
    request<PerformancePatchResponse>("/admin/performance/apply-recommended", { method: "POST", body: JSON.stringify(payload ?? {}) }),
  restartAdminPerformance: (services: string[]) =>
    request<PerformanceRestartResponse>("/admin/performance/restart", { method: "POST", body: JSON.stringify({ services }) }),
  getAdminPerformanceRestartInstructions: () =>
    request<{
      restart_supported: boolean;
      restart_method: string;
      services_to_restart: string[];
      restart_instructions: NonNullable<PerformanceState["restart_instructions"]>;
    }>("/admin/performance/restart-instructions"),
  getAdminPerformanceRecommendation: () => request<PerformanceState["recommendation"]>("/admin/performance/recommendation"),
  login: (payload: { username: string; password: string }) =>
    request<AuthUser>("/auth/login", { method: "POST", body: JSON.stringify(payload) }),
  logout: () => request<{ status: string }>("/auth/logout", { method: "POST" }),
  me: () => request<AuthUser>("/auth/me"),
  changePassword: (payload: { current_password: string; new_password: string }) =>
    request<{ status: string }>("/auth/change-password", { method: "POST", body: JSON.stringify(payload) }),
};

export type FindingIndicatorSummary = {
  total: number;
  active: number;
  unreviewed: number;
  investigating: number;
  confirmed: number;
  terminal: number;
  suppressed: number;
  visible: number;
  highest_severity: string | null;
  highest_confidence: string | null;
  statuses: Record<string, number>;
  finding_ids: string[];
  suppressed_count: number;
  association_basis: string[];
  partial: boolean;
};

export type FindingIndicatorResolveRequest = {
  entities: Array<{
    key: string;
    entity_type: string;
    process_entity_id?: string | null;
    artifact_id?: string | null;
    event_id?: string | null;
    evidence_id?: string | null;
    pid?: number | null;
  }>;
  visibility?: {
    statuses?: string[];
    include_rule_generated?: boolean;
    include_suppressed?: boolean;
  } | null;
};

export type FindingIndicatorResolveResponse = {
  results: Record<string, FindingIndicatorSummary>;
};

export type RuleQualityMetric = {
  rule_id: string;
  version: string;
  total_findings: number;
  unreviewed_findings: number;
  reviewed_findings: number;
  triaged_findings: number;
  investigating_findings: number;
  confirmed_findings: number;
  false_positive_findings: number;
  suppressed_findings: number;
  accepted_risk_findings: number;
  resolved_findings: number;
  review_coverage: number | null;
  observed_confirmation_rate: number | null;
  observed_false_positive_rate: number | null;
  sample_size: number;
  minimum_sample: number;
  sufficient_sample: boolean;
  quality_status: string;
};

export type RuleQualityResponse = {
  items: RuleQualityMetric[];
  total: number;
};

// --- AI assistant ---------------------------------------------------------

export type AiProviderEntry = {
  provider: string;
  label: string;
  /** cloud | local | custom -- drives the "evidence leaves the lab" warning. */
  hosting: string;
  requires_api_key: boolean;
  base_url_editable: boolean;
  help: string;
  default_model: string;
  default_base_url: string | null;
  model: string;
  base_url: string;
  /** The key itself is never sent to the browser, only its presence. */
  has_api_key: boolean;
  configured: boolean;
};

export type S3ConfigResponse = {
  enabled: boolean;
  endpoint_url: string;
  region: string;
  access_key_id: string;
  default_bucket: string;
  path_style: boolean;
  has_secret_access_key: boolean;
  secret_access_key_masked: string | null;
  configured: boolean;
};

export type S3ConfigUpdate = {
  endpoint_url?: string;
  region?: string;
  access_key_id?: string;
  // Omitted keeps the stored secret, "" clears it.
  secret_access_key?: string;
  default_bucket?: string;
  path_style?: boolean;
};

export type S3StatusResponse = { enabled: boolean; configured: boolean; default_bucket: string };

export type S3ObjectEntry = { key: string; name: string; size: number; last_modified: string | null; storage_class: string | null };

export type S3ObjectListResponse = { bucket: string; prefix: string; prefixes: string[]; objects: S3ObjectEntry[]; next_token: string | null };

/** A read-only, every-case credential for an integration such as the MCP server (never contains the secret). */
export type ServiceToken = {
  id: string;
  name: string;
  token_prefix: string;
  scope: string;
  created_at: string;
  created_by: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
};

/** Returned once, at creation: ``token`` is the secret and cannot be read again. */
export type CreatedServiceToken = ServiceToken & { token: string };

/** Buckets (S3) or containers (Azure Blob) the configured credential can list. */
export type CloudContainerListResponse = { containers: string[]; truncated: boolean };

export type AzureBlobAuthMethod = "account_key" | "sas_token" | "service_principal";

export type AzureBlobConfigResponse = {
  enabled: boolean;
  account_url: string;
  auth_method: AzureBlobAuthMethod;
  account_name: string;
  tenant_id: string;
  client_id: string;
  default_container: string;
  has_secret: boolean;
  secret_masked: string | null;
  configured: boolean;
};

export type AzureBlobConfigUpdate = {
  account_url?: string;
  auth_method?: AzureBlobAuthMethod;
  account_name?: string;
  tenant_id?: string;
  client_id?: string;
  // The account key, SAS token or client secret. Omitted keeps the stored one, "" clears it.
  secret?: string;
  default_container?: string;
};

export type AzureBlobStatusResponse = { enabled: boolean; configured: boolean; default_container: string; account_name: string };

export type AzureBlobEntry = { key: string; name: string; size: number; last_modified: string | null; storage_class: string | null; blob_type: string | null; archived: boolean };

export type AzureBlobListResponse = { container: string; prefix: string; prefixes: string[]; objects: AzureBlobEntry[]; next_token: string | null };

export type AiConfigResponse = {
  enabled: boolean;
  active_provider: string | null;
  max_tokens: number;
  providers: AiProviderEntry[];
};

export type AiStatusResponse = {
  enabled: boolean;
  provider: string | null;
  label?: string;
  model: string | null;
  hosting: string | null;
};

export type AiProviderProbe = {
  model?: string;
  base_url?: string;
  api_key?: string;
};

export type AiProviderTestResponse = {
  ok: boolean;
  models?: string[];
  model_count?: number;
  error?: string;
};

export type AiProviderModelsResponse = {
  ok: boolean;
  models: string[];
  error?: string;
};

export type AiChatMessage = {
  role: "user" | "assistant";
  content: string;
};

/** One decoded frame of the assistant's answer stream. */
export type AiStreamEvent = {
  type: "meta" | "text" | "notice" | "error" | "done" | "conversation";
  text?: string;
  provider?: string;
  model?: string;
  /** Present on "conversation": the thread this answer is being stored in. */
  conversation_id?: string;
  /** Present on a lookup notice: which tool the assistant is running. */
  tool?: string;
  arguments?: Record<string, unknown>;
};

/**
 * Stream one answer over SSE. Resolves once the server closes the stream;
 * abort through `signal` to stop generating.
 */
export type AiConversationSummary = {
  id: string;
  title: string;
  provider: string | null;
  model: string | null;
  message_count: number;
  created_at: string | null;
  updated_at: string | null;
};

export type AiConversationLookup = { tool: string; arguments: Record<string, unknown> };

export type AiConversationDetail = {
  id: string;
  title: string;
  provider: string | null;
  model: string | null;
  created_at: string | null;
  messages: Array<{ id: string; role: string; content: string; lookups: AiConversationLookup[] }>;
};

export async function streamCaseAiChat(
  caseId: string,
  payload: {
    messages: AiChatMessage[];
    provider?: string | null;
    conversation_id?: string | null;
    active_host?: string | null;
  },
  onEvent: (event: AiStreamEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const response = await apiFetch(`/cases/${caseId}/ai/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
    body: JSON.stringify(payload),
    signal,
  });
  if (!response.ok) {
    const body = await response.text();
    let message = body;
    try {
      const parsed = JSON.parse(body) as { detail?: string };
      if (typeof parsed.detail === "string") message = parsed.detail;
    } catch {
      // Keep the raw body as the message.
    }
    throw new ApiError(response.status, null, message || `Request failed (${response.status})`, body);
  }
  if (!response.body) throw new Error("The assistant returned no stream");

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    // SSE frames are separated by a blank line; keep the trailing partial.
    const frames = buffer.split("\n\n");
    buffer = frames.pop() ?? "";
    for (const frame of frames) {
      for (const line of frame.split("\n")) {
        if (!line.startsWith("data:")) continue;
        try {
          onEvent(JSON.parse(line.slice(5).trim()) as AiStreamEvent);
        } catch {
          // A frame we cannot parse is dropped rather than breaking the stream.
        }
      }
    }
  }
}
