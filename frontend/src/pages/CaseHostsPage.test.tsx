import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import CaseHostsPage from "./CaseHostsPage";

const getCaseHostsMock = vi.fn();
const getCaseHostAuditMock = vi.fn();
const mergeCaseHostsMock = vi.fn();
const renameCaseHostMock = vi.fn();
const splitCaseHostAliasMock = vi.fn();
const getCaseHostDeletionPreviewMock = vi.fn();
const deleteCaseHostMock = vi.fn();
const dismissCaseHostCandidateMock = vi.fn();

vi.mock("../api/client", () => ({
  api: {
    getCaseHosts: (...args: unknown[]) => getCaseHostsMock(...args),
    getCaseHostAudit: (...args: unknown[]) => getCaseHostAuditMock(...args),
    mergeCaseHosts: (...args: unknown[]) => mergeCaseHostsMock(...args),
    renameCaseHost: (...args: unknown[]) => renameCaseHostMock(...args),
    splitCaseHostAlias: (...args: unknown[]) => splitCaseHostAliasMock(...args),
    getCaseHostDeletionPreview: (...args: unknown[]) => getCaseHostDeletionPreviewMock(...args),
    deleteCaseHost: (...args: unknown[]) => deleteCaseHostMock(...args),
    dismissCaseHostCandidate: (...args: unknown[]) => dismissCaseHostCandidateMock(...args),
  },
}));

vi.mock("../context/ActiveCaseContext", () => ({
  useActiveCase: () => ({
    setActiveCaseId: vi.fn(),
  }),
}));

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MemoryRouter initialEntries={["/cases/case-1/hosts"]}>
      <QueryClientProvider client={queryClient}>
        <Routes>
          <Route path="/cases/:caseId/hosts" element={<CaseHostsPage />} />
        </Routes>
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

const hostsPayload = {
  case_id: "case-1",
  host_candidates: [
    {
      key: "pair:host-1:host-2",
      candidate_type: "short_hostname_match",
      reason: "hosta and DESKTOP-OLD01 share the short name hosta.",
      shared_short_names: ["hosta"],
      hosts: [
        { id: "host-1", display_name: "hosta", names: ["hosta", "hosta.example.local"] },
        { id: "host-2", display_name: "DESKTOP-OLD01", names: ["desktop-old01"] },
      ],
    },
  ],
  hosts: [
    {
      id: "host-1",
      canonical_name: "hosta",
      display_name: "hosta",
      confidence: "manual",
      source: "manual",
      event_count: 123,
      evidence_count: 2,
      findings_count: 4,
      high_risk_count: 2,
      aliases: ["hosta.example.local"],
      alias_rows: [
        { id: "alias-1", alias: "hosta", normalized_alias: "hosta", is_primary: true, event_count: 80 },
        { id: "alias-2", alias: "hosta.example.local", normalized_alias: "hosta.example.local", is_primary: false, event_count: 43 },
      ],
      all_names: ["hosta", "hosta.example.local"],
      alias_count: 1,
    },
    {
      id: "host-2",
      canonical_name: "desktop-old01",
      display_name: "DESKTOP-OLD01",
      confidence: "high",
      source: "observed",
      event_count: 15,
      evidence_count: 1,
      findings_count: 0,
      high_risk_count: 0,
      aliases: [],
      alias_rows: [{ id: "alias-3", alias: "DESKTOP-OLD01", normalized_alias: "desktop-old01", is_primary: true, event_count: 15 }],
      all_names: ["DESKTOP-OLD01"],
      alias_count: 0,
    },
  ],
};

describe("CaseHostsPage", () => {
  beforeEach(() => {
    getCaseHostsMock.mockResolvedValue(hostsPayload);
    getCaseHostAuditMock.mockResolvedValue({ case_id: "case-1", items: [] });
    mergeCaseHostsMock.mockResolvedValue({ case_id: "case-1", host: hostsPayload.hosts[0] });
    renameCaseHostMock.mockResolvedValue({ case_id: "case-1", host: hostsPayload.hosts[0] });
    splitCaseHostAliasMock.mockResolvedValue({ case_id: "case-1", detached_host: hostsPayload.hosts[1], source_host_id: "host-1" });
    getCaseHostDeletionPreviewMock.mockResolvedValue({
      case_id: "case-1",
      host: hostsPayload.hosts[0],
      evidence_count: 2,
      evidences: [{ id: "ev-1", name: "collection.zip", evidence_type: "velociraptor_zip" }],
      findings_count: 1,
      requires_reassignment: true,
      eligible_target_hosts: [{ id: "host-2", display_name: "DESKTOP-OLD01" }],
      can_delete: true,
    });
    deleteCaseHostMock.mockResolvedValue({ case_id: "case-1", deleted_host_id: "host-1", moved_evidence_count: 2, target_host_id: "host-2", unlinked_findings_count: 1 });
  });

  it("lists detected hosts and unresolved candidates", async () => {
    renderPage();
    expect(await screen.findByText(/Manage host aliases/i)).toBeInTheDocument();
    expect(await screen.findByLabelText("Select DESKTOP-OLD01")).toBeInTheDocument();
    const candidate = await screen.findByTestId("host-identity-candidate");
    expect(candidate).toHaveTextContent("Possibly the same machine");
    expect(candidate).toHaveTextContent("share the short name hosta");
  });

  it("merges selected hosts into the chosen canonical host", async () => {
    renderPage();
    await screen.findByLabelText("Select DESKTOP-OLD01");
    await userEvent.click(await screen.findByLabelText("Select hosta"));
    await userEvent.click(await screen.findByLabelText("Select DESKTOP-OLD01"));
    await userEvent.click(screen.getByRole("button", { name: /Merge selected hosts/i }));
    await waitFor(() => expect(mergeCaseHostsMock).toHaveBeenCalled());
  });

  it("requires moving evidence to another host before deleting, then deletes", async () => {
    renderPage();
    await screen.findByLabelText("Select DESKTOP-OLD01");

    await userEvent.click(screen.getByTestId("delete-host-host-1"));
    expect(await screen.findByText("This host has evidence assigned")).toBeInTheDocument();

    const deleteButton = screen.getByRole("button", { name: /^Delete host$/i });
    expect(deleteButton).toBeDisabled();

    await userEvent.type(screen.getByLabelText(/Type DELETE to confirm/i), "DELETE");
    expect(deleteButton).toBeDisabled();

    await userEvent.selectOptions(screen.getByLabelText("Move evidence to host"), "host-2");
    expect(deleteButton).toBeEnabled();

    await userEvent.click(deleteButton);
    await waitFor(() => expect(deleteCaseHostMock).toHaveBeenCalledWith("case-1", "host-1", expect.objectContaining({ target_host_id: "host-2" })));
  });

  it("does not require a target host when the host has no evidence", async () => {
    getCaseHostDeletionPreviewMock.mockResolvedValueOnce({
      case_id: "case-1",
      host: hostsPayload.hosts[1],
      evidence_count: 0,
      evidences: [],
      findings_count: 0,
      requires_reassignment: false,
      eligible_target_hosts: [{ id: "host-1", display_name: "hosta" }],
      can_delete: true,
    });
    renderPage();
    await screen.findByLabelText("Select DESKTOP-OLD01");

    await userEvent.click(screen.getByTestId("delete-host-host-2"));
    expect(await screen.findByText(/No evidence is assigned to this host/i)).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText(/Type DELETE to confirm/i), "DELETE");
    const deleteButton = screen.getByRole("button", { name: /^Delete host$/i });
    expect(deleteButton).toBeEnabled();

    await userEvent.click(deleteButton);
    await waitFor(() => expect(deleteCaseHostMock).toHaveBeenCalledWith("case-1", "host-2", expect.objectContaining({ target_host_id: null })));
  });

  it("merges a suggested pair under the chosen name, or remembers they are different machines", async () => {
    getCaseHostsMock.mockResolvedValue(hostsPayload);
    getCaseHostAuditMock.mockResolvedValue({ case_id: "case-1", items: [] });
    mergeCaseHostsMock.mockResolvedValue({ case_id: "case-1", host: hostsPayload.hosts[0] });
    dismissCaseHostCandidateMock.mockResolvedValue({ case_id: "case-1", dismissed: "pair:host-1:host-2" });
    renderPage();

    await userEvent.click(await screen.findByRole("button", { name: "Merge as hosta" }));
    await waitFor(() => expect(mergeCaseHostsMock).toHaveBeenCalledWith("case-1", expect.objectContaining({ canonical_host_id: "host-1", aliases: ["desktop-old01"] })));

    await userEvent.click(screen.getByRole("button", { name: "Different machines" }));
    await waitFor(() => expect(dismissCaseHostCandidateMock).toHaveBeenCalledWith("case-1", expect.objectContaining({ key: "pair:host-1:host-2" })));
  });
});
