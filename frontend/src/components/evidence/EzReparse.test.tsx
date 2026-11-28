import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import EzReparse from "./EzReparse";

const rebuildMock = vi.fn();
vi.mock("../../api/client", () => ({ api: { rebuildEvidenceCoreEzArtifact: (...args: unknown[]) => rebuildMock(...args) } }));
vi.mock("../../context/NotificationsContext", () => ({ useNotifications: () => ({ notify: vi.fn() }) }));

function renderCard(counts: Record<string, number>) {
  return render(
    <MemoryRouter>
      <QueryClientProvider client={new QueryClient()}>
        <EzReparse caseId="case-1" evidenceId="ev-1" artifactTypeCounts={counts} locked={false} />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe("EzReparse", () => {
  it("offers the EZ tool only for the sources the evidence holds", async () => {
    rebuildMock.mockResolvedValue({ tool: "AmcacheParser" });
    renderCard({ amcache: 12, windows_event: 400 });
    expect(screen.getByText("Amcache")).toBeInTheDocument();
    expect(screen.queryByText("LNK shortcuts")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Both in Search" })).toHaveAttribute("href", "/cases/case-1/search?evidence_id=ev-1&artifact_type=amcache&backend_variant=all");
    await userEvent.click(screen.getByRole("button", { name: "Re-parse with AmcacheParser" }));
    await waitFor(() => expect(rebuildMock).toHaveBeenCalledWith("ev-1", "amcache", { force: true }));
  });

  it("shows nothing when the evidence has none of them", () => {
    const { container } = renderCard({ windows_event: 400 });
    expect(container).toBeEmptyDOMElement();
  });
});
