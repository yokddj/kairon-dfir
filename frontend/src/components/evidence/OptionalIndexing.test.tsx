import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import OptionalIndexing from "./OptionalIndexing";

const checksMock = vi.fn();
const runChecksMock = vi.fn();
vi.mock("../../api/client", () => ({
  api: {
    getEvidenceMftDiagnostic: () => Promise.resolve({}),
    getEvidenceRegistryDiagnostic: () => Promise.resolve({ hives_present: false }),
    getEvidencePersistenceChecks: (...args: unknown[]) => checksMock(...args),
    indexEvidencePersistenceChecks: (...args: unknown[]) => runChecksMock(...args),
  },
}));
vi.mock("../../context/NotificationsContext", () => ({ useNotifications: () => ({ notify: vi.fn() }) }));

const base = { evidence_id: "ev-1", source_present: true, tool_available: true, tool_version: "0.11.0", records_indexed: 0, roots: [], not_read: [] };

function renderRow() {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <OptionalIndexing evidenceId="ev-1" locked={false} />
    </QueryClientProvider>,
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
    expect(await screen.findByText(/34 findings/)).toBeInTheDocument();
    expect(screen.getByText("Not read: DEFAULT NOT_COLLECTED")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rebuild" })).toBeInTheDocument();
  });

  it("shows no row when the evidence has no Windows or Linux system folder", async () => {
    checksMock.mockResolvedValue({ ...base, status: "no_data" });
    const { container } = renderRow();
    await waitFor(() => expect(checksMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
