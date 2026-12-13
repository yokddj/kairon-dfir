import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import ReprocessDialog from "./ReprocessDialog";

const reprocessMock = vi.fn();
const previewMock = vi.fn();
vi.mock("../../api/client", () => ({
  api: {
    reprocessEvidence: (...args: unknown[]) => reprocessMock(...args),
    previewReprocessEvidence: (...args: unknown[]) => previewMock(...args),
  },
}));

function renderDialog() {
  const onStarted = vi.fn();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ReprocessDialog evidenceId="ev-1" providedHost="host-1" allowFamilyChoice={false} onClose={vi.fn()} onStarted={onStarted} onError={vi.fn()} />
    </QueryClientProvider>,
  );
  return { onStarted };
}

describe("ReprocessDialog", () => {
  it("re-indexes with full forensic processing by default", async () => {
    previewMock.mockResolvedValue({ previous_plan_available: true, summary: { available_again: 3, previous_selected: 3, missing: 0 }, selected_candidates: [] });
    reprocessMock.mockResolvedValue({ run_id: "run-1" });
    const { onStarted } = renderDialog();

    expect(screen.getByRole("radio", { name: /Full forensic/ })).toBeChecked();
    await waitFor(() => expect(screen.getByRole("button", { name: "Re-index" })).toBeEnabled());
    await userEvent.click(screen.getByRole("button", { name: "Re-index" }));

    await waitFor(() => expect(reprocessMock).toHaveBeenCalledWith("ev-1", expect.objectContaining({ mode: "previous_selection", ingest_mode: "full_forensic", preserve_analyst_state: true })));
    expect(onStarted).toHaveBeenCalledWith("run-1");
  });

  it("sends usable search when the analyst picks it", async () => {
    previewMock.mockResolvedValue({ previous_plan_available: true, summary: { available_again: 3, previous_selected: 3, missing: 0 }, selected_candidates: [] });
    reprocessMock.mockResolvedValue({ run_id: "run-2" });
    renderDialog();

    await userEvent.click(screen.getByRole("radio", { name: /Usable search/ }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Re-index" })).toBeEnabled());
    await userEvent.click(screen.getByRole("button", { name: "Re-index" }));

    await waitFor(() => expect(reprocessMock).toHaveBeenCalledWith("ev-1", expect.objectContaining({ ingest_mode: "usable_search" })));
  });
});
