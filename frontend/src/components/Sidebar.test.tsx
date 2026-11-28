import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import Sidebar from "./Sidebar";
import type { CaseCapabilitiesResponse } from "../api/client";

const getCaseCapabilitiesMock = vi.fn();
const getSystemCapabilitiesMock = vi.fn();
const listEvidencesMock = vi.fn();
const getUpdateStatusMock = vi.fn();
const logoutMock = vi.fn();

const activeCaseState: any = {
  activeCaseId: "case-1",
  activeCase: { id: "case-1", name: "Case Alpha" },
  setActiveCaseId: vi.fn(),
};

vi.mock("../context/ActiveCaseContext", () => ({
  useActiveCase: () => activeCaseState,
}));

vi.mock("../context/AuthContext", () => ({
  useAuth: () => ({
    user: { username: "admin", display_name: "Admin", is_admin: true },
    logout: logoutMock,
  }),
}));

vi.mock("../api/client", () => ({
  api: {
    getCaseCapabilities: (...args: unknown[]) => getCaseCapabilitiesMock(...args),
    getSystemCapabilities: () => getSystemCapabilitiesMock(),
    listEvidences: (...args: unknown[]) => listEvidencesMock(...args),
    getUpdateStatus: () => getUpdateStatusMock(),
  },
}));

type WorkbenchPatch = Partial<CaseCapabilitiesResponse["workbenches"][number]>;

function workbench(patch: WorkbenchPatch = {}): CaseCapabilitiesResponse["workbenches"][number] {
  return {
    id: "linux",
    label: "Linux",
    kind: "platform",
    icon: "shield-check",
    capability_ids: [],
    domains: [],
    overview_route: "/cases/case-1/l",
    ...patch,
  };
}

function registry(workbenches: CaseCapabilitiesResponse["workbenches"] = []): CaseCapabilitiesResponse {
  return {
    registry_version: "test",
    generated_at: "2026-07-27T00:00:00Z",
    case: { id: "case-1", name: "Case Alpha", status: "active" },
    platforms: [],
    evidence_domains: [],
    workbenches,
    capabilities: [],
    hosts: [],
    evidence: [],
  };
}

function renderSidebar(initialEntry = "/cases/case-1/overview") {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Sidebar />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("registry-driven sidebar", () => {
  beforeEach(() => {
    activeCaseState.activeCaseId = "case-1";
    activeCaseState.activeCase = { id: "case-1", name: "Case Alpha" };
    getCaseCapabilitiesMock.mockReset();
    getSystemCapabilitiesMock.mockReset();
    getSystemCapabilitiesMock.mockResolvedValue({ memory: { enabled: true } });
    logoutMock.mockReset();
    listEvidencesMock.mockReset();
    listEvidencesMock.mockResolvedValue([]);
    getUpdateStatusMock.mockReset();
    getUpdateStatusMock.mockResolvedValue({ state: "up_to_date", branch: "main" });
  });

  it("marks System for administrators only when the followed branch has new commits", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry());
    const { unmount } = renderSidebar();
    expect(await screen.findByRole("link", { name: "System" })).toHaveAttribute("href", "/system");
    expect(screen.queryByTestId("sidebar-update-available")).not.toBeInTheDocument();
    unmount();

    getUpdateStatusMock.mockResolvedValue({ state: "update_available", branch: "main", commits_behind: 4 });
    renderSidebar();
    expect(await screen.findByTestId("sidebar-update-available")).toHaveTextContent("Update");
    expect(screen.getByRole("link", { name: /System/ })).toHaveAttribute("href", "/system?tab=updates");
  });

  it("lists Files only when the case has a disk image or a collection", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry());
    listEvidencesMock.mockResolvedValue([{ id: "ev-1", evidence_type: "evtx", original_filename: "Security.evtx", disk_image: null }]);
    const { unmount } = renderSidebar();
    await screen.findByRole("link", { name: "Overview" });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.queryByRole("link", { name: "Files" })).not.toBeInTheDocument();
    unmount();

    listEvidencesMock.mockResolvedValue([{ id: "ev-2", evidence_type: "velociraptor_zip", original_filename: "PC.ad1", disk_image: null }]);
    renderSidebar();
    expect(await screen.findByRole("link", { name: "Files" })).toHaveAttribute("href", "/cases/case-1/files");
  });

  it("groups the views under Case, Explore, Activity and Report", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry());
    renderSidebar();
    const labels = (title: string) => within(screen.getByTestId(`sidebar-section-${title}`)).getAllByRole("link").map((link) => link.textContent);
    await screen.findByTestId("sidebar-section-case");
    expect(labels("case")).toEqual(["Overview", "Evidence", "Host Information"]);
    expect(labels("explore")).toEqual(["Search", "Timeline", "Artifact Views", "Source Tables"]);
    expect(labels("activity")).toEqual(["Command History", "Lateral Movement"]);
    expect(labels("report")).toEqual(["Incident Timeline", "Detections", "Findings", "Reports"]);
    expect(screen.getByRole("link", { name: "Artifact Views" })).toHaveAttribute("href", "/cases/case-1/artifacts");
  });

  it("puts the evidence-specific views in Activity, in a fixed order", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry([
      workbench({ id: "memory", label: "Memory", kind: "evidence_domain", icon: "cpu", overview_route: "/cases/case-1/m" }),
      workbench({ id: "windows", label: "Windows", icon: "hard-drive", overview_route: "/cases/case-1/w" }),
      workbench({ id: "linux", label: "Linux", icon: "shield-check", overview_route: "/cases/case-1/l" }),
    ]));
    renderSidebar();
    const activity = await screen.findByTestId("sidebar-section-activity");
    await within(activity).findByRole("link", { name: "Memory" });
    expect(within(activity).getAllByRole("link").map((link) => link.textContent)).toEqual([
      "Command History", "Execution Stories", "Linux Authentication", "Lateral Movement", "Memory",
    ]);
    expect(screen.queryByText("Investigation Surfaces")).not.toBeInTheDocument();
  });

  it("links straight to the evidence-specific views", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry([
      workbench({ id: "memory" }),
      workbench({ id: "windows" }),
      workbench({ id: "linux" }),
    ]));
    renderSidebar();

    expect(await screen.findByRole("link", { name: "Memory" })).toHaveAttribute("href", "/cases/case-1/m");
    expect(screen.getByRole("link", { name: "Execution Stories" })).toHaveAttribute("href", "/cases/case-1/w/execution/stories");
    expect(screen.getByRole("link", { name: "Linux Authentication" })).toHaveAttribute("href", "/cases/case-1/l/access/authentication");
  });

  it("has one Files entry for every file view, opening the first the case has and active on all of them", async () => {
    const capability = (id: string, readiness: string) => ({ id, visible: true, readiness });
    getCaseCapabilitiesMock.mockResolvedValue({
      ...registry([workbench({ id: "macos", label: "macOS", icon: "laptop", overview_route: "/cases/case-1/mac" })]),
      capabilities: [capability("macos.filesystem.bodyfile", "on_demand"), capability("macos.filesystem.fsevents", "on_demand")],
    });
    renderSidebar("/cases/case-1/mac/filesystem/fsevents");
    const files = await screen.findByRole("link", { name: "Files" });
    expect(files).toHaveAttribute("href", "/cases/case-1/files/bodyfile");
    expect(files.className).toContain("text-accent");
    expect(screen.queryByRole("link", { name: /FSEvents|bodyfile/ })).not.toBeInTheDocument();
  });

  it("shows only the views the case has evidence for", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry([workbench({ id: "memory" })]));
    renderSidebar();

    expect(await screen.findByRole("link", { name: "Memory" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Execution Stories" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Linux Authentication" })).not.toBeInTheDocument();
  });

  it("never lists Memory when the deployment disables it, even if the registry cannot be read", async () => {
    getSystemCapabilitiesMock.mockResolvedValue({ memory: { enabled: false } });
    getCaseCapabilitiesMock.mockRejectedValue(new Error("boom"));
    renderSidebar();
    expect(await screen.findByRole("link", { name: "Execution Stories" })).toBeInTheDocument();
    await vi.waitFor(() => expect(getSystemCapabilitiesMock).toHaveBeenCalled());
    await vi.waitFor(() => expect(screen.queryByRole("link", { name: "Memory" })).not.toBeInTheDocument());
  });

  it("marks Memory active on any memory route", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry([workbench({ id: "memory" })]));
    renderSidebar("/cases/case-1/m/ev-1/timeline");

    expect(await screen.findByRole("link", { name: "Memory" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Timeline" })).not.toHaveAttribute("aria-current", "page");
  });

  it("hides evidence-specific views while the registry loads", () => {
    getCaseCapabilitiesMock.mockReturnValue(new Promise(() => {}));
    renderSidebar();
    expect(screen.getByRole("link", { name: "Timeline" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Memory" })).not.toBeInTheDocument();
  });

  it("lists every evidence-specific view when the registry cannot be read, rather than hiding them", async () => {
    getCaseCapabilitiesMock.mockRejectedValue(new Error("boom"));
    renderSidebar();
    expect(await screen.findByRole("link", { name: "Memory" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Execution Stories" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Linux Authentication" })).toBeInTheDocument();
  });

  it("renders an empty registry with only the views every case has", async () => {
    getCaseCapabilitiesMock.mockResolvedValue(registry());
    renderSidebar();
    expect(await screen.findByRole("link", { name: "Artifact Views" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Memory" })).not.toBeInTheDocument();
  });

  it("does not call the registry endpoint when no case is active", () => {
    activeCaseState.activeCaseId = "";
    activeCaseState.activeCase = null;
    renderSidebar();
    expect(getCaseCapabilitiesMock).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: "Memory" })).not.toBeInTheDocument();
  });
});
