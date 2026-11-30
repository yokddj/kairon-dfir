import type { ReactNode } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import Topbar from "./Topbar";

const listCasesMock = vi.fn();
const getUpdateStatusMock = vi.fn();
const authState: any = { user: { username: "admin", is_admin: true } };

const activeCaseState: any = {
  activeCase: { id: "case-1", name: "Case Alpha" },
  activeCaseId: "case-1",
  selectedHostId: "host-1",
  selectedHost: "TEST-WIN10-01",
  selectedEvidenceId: "ev-1",
  caseContext: {
    case: { id: "case-1", name: "Case Alpha" },
    hosts: [{ id: "host-1", canonical_name: "TEST-WIN10-01", display_name: "TEST-WIN10-01", confidence: "manual", source: "manual", event_count: 15000, evidence_count: 1, findings_count: 8, high_risk_count: 4, aliases: ["desktop-old01"], alias_rows: [{ id: "alias-1", alias: "TEST-WIN10-01", normalized_alias: "test-win10-01", is_primary: true, event_count: 15000 }], all_names: ["TEST-WIN10-01", "desktop-old01"], alias_count: 1 }],
    evidences: [{ id: "ev-1", name: "Collection.zip", status: "completed", storage_mode: "uploaded", is_external: false, events_indexed: 15000, parser_errors: 0, detected_host: "TEST-WIN10-01" }],
    summary: { events_indexed: 15000, findings_total: 8, findings_high: 4, parser_errors: 0, warnings: [] },
  },
  isCaseContextLoading: false,
  setActiveCase: vi.fn(),
  setActiveCaseId: vi.fn(),
  clearActiveCase: vi.fn(),
  setSelectedHostId: vi.fn(),
  setSelectedHost: vi.fn(),
  clearSelectedHost: vi.fn(),
  setSelectedEvidenceId: vi.fn(),
  clearSelectedEvidenceId: vi.fn(),
};

vi.mock("../api/client", () => ({
  API_BASE_URL: "http://127.0.0.1:8000/api",
  api: {
    listCases: (...args: unknown[]) => listCasesMock(...args),
    getUpdateStatus: () => getUpdateStatusMock(),
  },
}));

vi.mock("../context/ActiveCaseContext", () => ({
  useActiveCase: () => activeCaseState,
}));

vi.mock("../context/AuthContext", () => ({
  useAuth: () => authState,
}));

vi.mock("../context/TimezoneContext", () => ({
  useTimezonePreference: () => ({
    timezoneMode: "utc",
    setTimezoneMode: vi.fn(),
    effectiveTimezone: "UTC",
    userTimezone: "Europe/Madrid",
  }),
}));

function renderWithProviders(node: ReactNode) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={queryClient}>{node}</QueryClientProvider>
    </MemoryRouter>,
  );
}

describe("Topbar", () => {
  beforeEach(() => {
    listCasesMock.mockResolvedValue([{ id: "case-1", name: "Case Alpha" }]);
    getUpdateStatusMock.mockReset();
    getUpdateStatusMock.mockResolvedValue({ state: "up_to_date", branch: "main" });
    authState.user = { username: "admin", is_admin: true };
    activeCaseState.activeCase = { id: "case-1", name: "Case Alpha" };
    activeCaseState.activeCaseId = "case-1";
    activeCaseState.selectedHostId = "host-1";
    activeCaseState.selectedHost = "TEST-WIN10-01";
    activeCaseState.selectedEvidenceId = "ev-1";
    activeCaseState.caseContext.summary.warnings = [];
  });

  it("renders topbar with active case, host and evidence selectors", async () => {
    renderWithProviders(<Topbar />);
    expect(await screen.findByRole("combobox", { name: /active case/i })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: /host filter/i })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: /evidence filter/i })).toBeInTheDocument();
    expect(screen.getByText(/Case: Case Alpha/i)).toBeInTheDocument();
    expect(screen.getByText(/includes 1 aliases/i)).toBeInTheDocument();
  });

  it("shows actionable warnings in plain words and leaves informational codes out", async () => {
    activeCaseState.caseContext.summary.warnings = ["multi_host_case", "failed_evidence_present", "parser_errors_present"];
    renderWithProviders(<Topbar />);
    const warning = await screen.findByRole("link", { name: /Some evidence failed to process \(\+1\)/ });
    expect(warning).toHaveAttribute("href", "/cases/case-1/evidence");
    expect(screen.queryByText(/multi_host_case/)).not.toBeInTheDocument();
  });

  it("shows an update notice on every page when the followed branch has new commits", async () => {
    getUpdateStatusMock.mockResolvedValue({ state: "update_available", branch: "main", commits_behind: 3 });
    renderWithProviders(<Topbar />);
    const notice = await screen.findByTestId("topbar-update-available");
    expect(notice).toHaveTextContent("Update available");
    expect(notice).toHaveAttribute("href", "/system?tab=updates");
  });

  it("shows no update notice when up to date or to non-administrators", async () => {
    renderWithProviders(<Topbar />);
    await screen.findByText("Case: Case Alpha · Timezone: UTC");
    expect(screen.queryByTestId("topbar-update-available")).not.toBeInTheDocument();
    authState.user = { username: "analyst", is_admin: false };
    getUpdateStatusMock.mockResolvedValue({ state: "update_available", branch: "main" });
    renderWithProviders(<Topbar />);
    expect(screen.queryByTestId("topbar-update-available")).not.toBeInTheDocument();
    expect(getUpdateStatusMock).toHaveBeenCalledTimes(1);
  });

  it("shows no technical API address", async () => {
    renderWithProviders(<Topbar />);
    await screen.findByRole("combobox", { name: /active case/i });
    expect(screen.queryByText(/127\.0\.0\.1:8000|^API /)).not.toBeInTheDocument();
  });

  it("lists the evidence filter only while it is active, with a way to clear it", async () => {
    renderWithProviders(<Topbar />);
    expect(await screen.findByText("Evidence: Collection.zip")).toBeInTheDocument();
    screen.getByRole("button", { name: "Clear evidence filter" }).click();
    expect(activeCaseState.clearSelectedEvidenceId).toHaveBeenCalled();
  });

  it("does not repeat 'All hosts / All evidence' when nothing is filtered", async () => {
    activeCaseState.selectedEvidenceId = "";
    renderWithProviders(<Topbar />);
    await screen.findByRole("combobox", { name: /active case/i });
    expect(screen.queryByText("Evidence: Collection.zip")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Clear evidence filter" })).not.toBeInTheDocument();
  });
});
