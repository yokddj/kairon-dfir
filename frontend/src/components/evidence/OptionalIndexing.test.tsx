import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import OptionalIndexing from "./OptionalIndexing";

const checksMock = vi.fn();
const runChecksMock = vi.fn();
const usnMock = vi.fn(() => Promise.resolve({ source_present: false }));
const runUsnMock = vi.fn();
vi.mock("../../api/client", () => ({
  api: {
    getEvidenceMftDiagnostic: () => Promise.resolve({}),
    getEvidenceRegistryDiagnostic: () => Promise.resolve({ hives_present: false }),
    getEvidencePersistenceChecks: (...args: unknown[]) => checksMock(...args),
    indexEvidencePersistenceChecks: (...args: unknown[]) => runChecksMock(...args),
    getEvidenceUsnJournal: () => usnMock(),
    indexEvidenceUsnJournal: (...args: unknown[]) => runUsnMock(...args),
  },
}));
vi.mock("../../context/NotificationsContext", () => ({ useNotifications: () => ({ notify: vi.fn() }) }));

const base = { evidence_id: "ev-1", source_present: true, tool_available: true, tool_version: "0.11.0", records_indexed: 0, roots: [], not_read: [] };

function renderRow() {
  return render(
    <MemoryRouter>
      <QueryClientProvider client={new QueryClient()}>
        <OptionalIndexing caseId="case-1" evidenceId="ev-1" locked={false} />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe("OptionalIndexing persistence checks", () => {
  it("offers Run on an evidence with a system folder that was never scanned", async () => {
    checksMock.mockResolvedValue({ ...base, status: "not_run" });
    runChecksMock.mockResolvedValue({ accepted: true });
    renderRow();
    expect(await screen.findByText(/not run/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => expect(runChecksMock).toHaveBeenCalledWith("ev-1", { force: true }));
  });

  it("shows the findings and what the scan could not read, with Rebuild", async () => {
    checksMock.mockResolvedValue({ ...base, status: "completed", records_indexed: 34, roots: [{ root: "staging/C", os: "windows", status: "completed", findings: 34 }], not_read: [{ source: "DEFAULT", outcome: "NOT_COLLECTED" }] });
    renderRow();
    const link = await screen.findByRole("link", { name: /34 findings/ });
    expect(link).toHaveAttribute("href", "/cases/case-1/search?evidence_id=ev-1&artifact_type=persistence_sniper");
    expect(screen.getByText("Not in the collection, so not checked: DEFAULT")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rebuild" })).toBeInTheDocument();
  });

  it("shows no row when the evidence has no Windows or Linux system folder", async () => {
    checksMock.mockResolvedValue({ ...base, status: "no_data" });
    const { container } = renderRow();
    await waitFor(() => expect(checksMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

describe("OptionalIndexing USN journal", () => {
  const usnBase = { evidence_id: "ev-1", source_present: true, tool_available: true, records_indexed: 0, sources_total: 1, sources_with_mft: 1, warnings: [] };

  it("offers Index for a raw $J that was not indexed", async () => {
    checksMock.mockResolvedValue({ ...base, source_present: false, status: "not_run" });
    usnMock.mockResolvedValueOnce({ ...usnBase, status: "not_run" } as never);
    runUsnMock.mockResolvedValue({ accepted: true });
    renderRow();
    expect(await screen.findByText(/not indexed/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Index" }));
    await waitFor(() => expect(runUsnMock).toHaveBeenCalledWith("ev-1", { force: true }));
  });

  it("links the records and says when no $MFT gave their folders", async () => {
    checksMock.mockResolvedValue({ ...base, source_present: false, status: "not_run" });
    usnMock.mockResolvedValueOnce({ ...usnBase, status: "completed", records_indexed: 120, sources_with_mft: 0 } as never);
    renderRow();
    const link = await screen.findByRole("link", { name: /120 records/ });
    expect(link).toHaveAttribute("href", "/cases/case-1/search?evidence_id=ev-1&artifact_type=usn");
    expect(screen.getByText(/No \$MFT beside the journal/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rebuild" })).toBeInTheDocument();
  });
});
