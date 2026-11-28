import { useQuery } from "@tanstack/react-query";

import { api } from "../api/client";
import { isBrowsableEvidence } from "./browsableEvidence";

/** The three ways the case's files can be looked at, each only when the case has its source. */
export type FileSources = {
  /** Browse a disk image or collection as a file system. */
  browse: boolean;
  /** Every file with its times (a UAC collection's bodyfile). */
  listing: boolean;
  /** The file system's change journal (macOS FSEvents). */
  changes: boolean;
};

const LISTING_CAPABILITIES = new Set(["macos.filesystem.bodyfile", "linux.filesystem.bodyfile"]);
const CHANGES_CAPABILITIES = new Set(["macos.filesystem.fsevents"]);

export function fileSourcePaths(caseId: string) {
  return {
    browse: `/cases/${caseId}/files`,
    listing: `/cases/${caseId}/files/bodyfile`,
    changes: `/cases/${caseId}/mac/filesystem/fsevents`,
  };
}

/** Whether a path is one of the Files views (the evidence file explorer included). */
export function isFilesPath(pathname: string): boolean {
  return /^\/cases\/[^/]+\/(files(\/bodyfile)?|mac\/filesystem\/fsevents|evidence\/[^/]+\/files)\/?$/.test(pathname);
}

/** Same query keys as the sidebar, so both read one cached answer. */
export function useFileSources(caseId: string): { sources: FileSources; loaded: boolean } {
  const capabilitiesQuery = useQuery({
    queryKey: ["case-capabilities", caseId],
    queryFn: () => api.getCaseCapabilities(caseId),
    enabled: Boolean(caseId),
    staleTime: 15_000,
    refetchOnWindowFocus: false,
  });
  const evidencesQuery = useQuery({
    queryKey: ["case-evidences", caseId, "browsable"],
    queryFn: () => api.listEvidences(caseId),
    enabled: Boolean(caseId),
    staleTime: 15_000,
    refetchOnWindowFocus: false,
  });
  const capabilities = capabilitiesQuery.data?.capabilities ?? [];
  const onDemand = (ids: Set<string>) => capabilities.some((item) => ids.has(item.id) && item.visible && item.readiness === "on_demand");
  return {
    sources: {
      browse: (evidencesQuery.data ?? []).some((item) => isBrowsableEvidence(item)),
      listing: onDemand(LISTING_CAPABILITIES),
      changes: onDemand(CHANGES_CAPABILITIES),
    },
    loaded: capabilitiesQuery.isFetched && evidencesQuery.isFetched,
  };
}
