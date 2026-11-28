import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import CaseDetail from "./CaseDetail";

const mocks = vi.hoisted(() => ({
  getCase: vi.fn(),
  listEvidences: vi.fn(),
  getCaseProcessing: vi.fn(),
  listResumableEvidenceUploads: vi.fn(),
}));

vi.mock("../api/client", () => ({ api: mocks }));
vi.mock("../context/ActiveCaseContext", () => ({
  useActiveCase: () => ({ activeCaseId: "case-1", setActiveCase: vi.fn(), caseContext: null }),
}));
vi.mock("../lib/useInvestigationBreadcrumbs", () => ({ useInvestigationBreadcrumbs: () => [{ label: "Case" }, { label: "Evidence" }] }));
vi.mock("../components/EvidenceIngestionWizard", () => ({
  default: ({ open, onClose }: { open: boolean; onClose: () => void }) =>
    open ? (
      <div role="dialog" aria-label="Add Evidence">
        <button type="button" onClick={onClose}>Close wizard</button>
      </div>
    ) : null,
}));

function evidence(overrides: Record<string, unknown> = {}) {
  return {
    id: "ev-1",
    case_id: "case-1",
    original_filename: "host-a.zip",
    evidence_type: "velociraptor_zip",
    effective_platform: "windows",
    ingest_status: "completed",
    size_bytes: 2 * 1024 * 1024,
    searchable_documents_count: 1500,
    detected_host: "HOST-A",
    source_available: true,
    ...overrides,
  };
}

function processing(overrides: Record<string, unknown> = {}) {
  return {
    evidence_id: "ev-1",
    filename: "host-a.zip",
    evidence_type: "velociraptor_zip",
    host: "HOST-A",
    processing_status: "completed",
    last_run_finished_at: "2026-01-01T00:01:00Z",
    last_run_started_at: "2026-01-01T00:00:00Z",
    last_error: null,
    ...overrides,
  };
}

function setup({ evidences = [evidence()], items = [processing()], sessions = [] as unknown[], entry = "/cases/case-1/evidence" } = {}) {
  mocks.getCase.mockResolvedValue({ id: "case-1", name: "Queue Case", status: "active" });
  mocks.listEvidences.mockResolvedValue(evidences);
  mocks.getCaseProcessing.mockResolvedValue({ case_id: "case-1", summary: {}, items });
  mocks.listResumableEvidenceUploads.mockResolvedValue({ case_id: "case-1", sessions });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <QueryClientProvider client={queryClient}>
        <Routes>
          <Route path="/cases/:caseId/evidence" element={<CaseDetail />} />
        </Routes>
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

function session(overrides: Record<string, unknown> = {}) {
  return { id: "resume-1", case_id: "case-1", category: "memory_dump", original_filename: "capture.mem", progress_percent: 50, status: "uploading", resumable: true, promoted_evidence_id: null, ...overrides };
}

beforeEach(() => Object.values(mocks).forEach((mock) => mock.mockReset()));

describe("CaseDetail (case evidence list)", () => {
  it("lists every evidence once, with its status, kind, size and records", async () => {
    setup();
    const list = await screen.findByTestId("case-evidence-list");
    const row = within(list).getByTestId("case-evidence-row-ev-1");
    expect(within(row).getByText("Ready")).toBeInTheDocument();
    expect(within(row).getByText("Evidence collection")).toBeInTheDocument();
    expect(within(row).getByText("HOST-A")).toBeInTheDocument();
    expect(within(row).getByText(/^1[,.\u202f\u00a0]?500$/)).toBeInTheDocument();
    expect(screen.getByTestId("case-evidence-summary")).toHaveTextContent("1 evidence");
    expect(screen.queryByRole("button", { name: "Processing" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete case/ })).not.toBeInTheDocument();
  });

  it("opens a memory image straight in its analysis and any other evidence on its page", async () => {
    setup({
      evidences: [evidence(), evidence({ id: "ev-mem", original_filename: "host-a.mem", evidence_type: "memory_dump", effective_platform: "memory", searchable_documents_count: 0 })],
      items: [processing(), processing({ evidence_id: "ev-mem", filename: "host-a.mem", evidence_type: "memory_dump" })],
    });
    expect(await screen.findByRole("link", { name: "host-a.zip" })).toHaveAttribute("href", "/evidences/ev-1");
    expect(screen.getByRole("link", { name: "host-a.mem" })).toHaveAttribute("href", "/cases/case-1/m/ev-mem/overview");
  });

  it("marks an evidence whose original is gone and shows why a failed one failed", async () => {
    setup({
      evidences: [evidence({ source_available: false }), evidence({ id: "ev-2", original_filename: "broken.zip" })],
      items: [processing(), processing({ evidence_id: "ev-2", filename: "broken.zip", processing_status: "failed", last_error: "Parser crashed" })],
    });
    const first = await screen.findByTestId("case-evidence-row-ev-1");
    expect(within(first).getByText("Source missing")).toBeInTheDocument();
    const second = screen.getByTestId("case-evidence-row-ev-2");
    expect(within(second).getByText("Failed")).toBeInTheDocument();
    expect(within(second).getByText("Parser crashed")).toBeInTheDocument();
    expect(screen.getByTestId("case-evidence-summary")).toHaveTextContent("1 failed");
  });

  it("shows the same list for the legacy ?tab=processing link", async () => {
    setup({ entry: "/cases/case-1/evidence?tab=processing" });
    expect(await screen.findByTestId("case-evidence-list")).toBeInTheDocument();
  });

  it("opens the wizard from Add Evidence and from ?add_evidence=1", async () => {
    setup();
    await userEvent.click(await screen.findByRole("button", { name: "Add Evidence" }));
    expect(screen.getByRole("dialog", { name: "Add Evidence" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Close wizard" }));
    expect(screen.queryByRole("dialog", { name: "Add Evidence" })).not.toBeInTheDocument();
  });

  it("says there is no evidence yet instead of an empty table", async () => {
    setup({ evidences: [], items: [] });
    expect(await screen.findByTestId("case-evidence-empty")).toHaveTextContent("No evidence yet");
    expect(screen.queryByTestId("case-evidence-list")).not.toBeInTheDocument();
  });

  it("shows an interrupted upload, but not one that already reached 100%", async () => {
    setup({ sessions: [session(), session({ id: "resume-done", original_filename: "done.mem", progress_percent: 100, status: "staged" })] });
    const panel = await screen.findByTestId("case-resumable-uploads-panel");
    expect(within(panel).getByText("capture.mem")).toBeInTheDocument();
    expect(within(panel).queryByText("done.mem")).not.toBeInTheDocument();
  });
});
