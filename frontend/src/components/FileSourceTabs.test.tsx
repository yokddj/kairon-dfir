import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import FileSourceTabs from "./FileSourceTabs";

const mocks = vi.hoisted(() => ({ getCaseCapabilities: vi.fn(), listEvidences: vi.fn() }));
vi.mock("../api/client", () => ({ api: mocks }));

const capability = (id: string, readiness = "on_demand") => ({ id, visible: true, readiness });

function renderTabs(path: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <FileSourceTabs caseId="case-1" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => Object.values(mocks).forEach((mock) => mock.mockReset()));

describe("FileSourceTabs", () => {
  it("offers only the file views the case has, marking the current one", async () => {
    mocks.getCaseCapabilities.mockResolvedValue({ capabilities: [capability("macos.filesystem.bodyfile"), capability("macos.filesystem.fsevents")] });
    mocks.listEvidences.mockResolvedValue([{ id: "ev-1", evidence_type: "macos_triage", disk_image: null }]);
    renderTabs("/cases/case-1/evidence/ev-1/files");
    const tabs = await screen.findByTestId("file-source-tabs");
    expect(within(tabs).getAllByRole("link").map((link) => link.textContent)).toEqual(["Browse", "File listing", "File changes"]);
    expect(within(tabs).getByRole("link", { name: "Browse" })).toHaveAttribute("aria-current", "page");
    expect(within(tabs).getByRole("link", { name: "File changes" })).toHaveAttribute("href", "/cases/case-1/mac/filesystem/fsevents");
  });

  it("shows nothing when the case has a single file view", async () => {
    mocks.getCaseCapabilities.mockResolvedValue({ capabilities: [capability("macos.filesystem.fsevents", "not_collected")] });
    mocks.listEvidences.mockResolvedValue([{ id: "ev-1", evidence_type: "disk_image", disk_image: { format: "e01" } }]);
    renderTabs("/cases/case-1/files");
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.queryByTestId("file-source-tabs")).not.toBeInTheDocument();
  });
});
