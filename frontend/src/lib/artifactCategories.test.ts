import { describe, expect, it } from "vitest";
import { caseArtifactTypes, memprocfsTypeLabel } from "./artifactCategories";

describe("memprocfsTypeLabel", () => {
  it("names MemProcFS timelines", () => {
    expect(memprocfsTypeLabel("memprocfs_ntfs")).toBe("MemProcFS: NTFS files");
    expect(memprocfsTypeLabel("memprocfs_eventlog")).toBe("MemProcFS: Event logs");
    expect(memprocfsTypeLabel("memprocfs_something_new")).toBe("MemProcFS: Something new");
    expect(memprocfsTypeLabel("prefetch")).toBeNull();
  });

  it("is used for the type list, under Memory", () => {
    const entries = caseArtifactTypes({ memprocfs_registry: 3, prefetch: 2 }, {}, (value) => `label:${value}`);
    const memprocfs = entries.find((entry) => entry.value === "memprocfs_registry");
    expect(memprocfs?.label).toBe("MemProcFS: Registry");
    expect(memprocfs?.category).toBe("memory");
    expect(entries.find((entry) => entry.value === "prefetch")?.label).toBe("label:prefetch");
  });
});
