import { describe, expect, it } from "vitest";

import { evidenceRoute } from "./canonicalRoutes";

describe("evidenceRoute", () => {
  it("opens a memory image straight in its analysis", () => {
    expect(evidenceRoute({ id: "e1", case_id: "c1", evidence_type: "memory_dump" })).toBe("/cases/c1/m/e1/overview");
  });

  it("opens any other evidence on its evidence page", () => {
    expect(evidenceRoute({ id: "e2", case_id: "c1", evidence_type: "raw_collection" })).toBe("/evidences/e2");
  });

  it("keeps an unclassified evidence on its evidence page", () => {
    expect(evidenceRoute({ id: "e3", case_id: "c1", evidence_type: "unknown" })).toBe("/evidences/e3");
  });
});
