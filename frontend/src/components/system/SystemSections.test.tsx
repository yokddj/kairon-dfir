import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import InstanceSettingsSection, { formatSettingValue } from "./InstanceSettingsSection";
import MemoryModuleCard from "./MemoryModuleCard";
import UpdatesSection from "./UpdatesSection";
import type { InstanceSettingEntry, InstanceSettingsResponse } from "../../api/client";

const getUpdateStatusMock = vi.fn();
const checkForUpdatesMock = vi.fn();
const getInstanceSettingsMock = vi.fn();
const updateInstanceSettingsMock = vi.fn();
const getHostAgentMock = vi.fn();
const requestHostAgentActionMock = vi.fn();
const getMemoryModuleMock = vi.fn();

vi.mock("../../api/client", () => ({
  api: {
    getUpdateStatus: () => getUpdateStatusMock(),
    checkForUpdates: () => checkForUpdatesMock(),
    getInstanceSettings: () => getInstanceSettingsMock(),
    updateInstanceSettings: (settings: unknown) => updateInstanceSettingsMock(settings),
    getHostAgent: () => getHostAgentMock(),
    requestHostAgentAction: (payload: unknown) => requestHostAgentActionMock(payload),
    getMemoryModule: () => getMemoryModuleMock(),
  },
}));

function renderWithClient(node: React.ReactNode) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={queryClient}>{node}</QueryClientProvider>);
}

function entry(patch: Partial<InstanceSettingEntry>): InstanceSettingEntry {
  return {
    key: "MAX_ARCHIVE_DEPTH",
    group: "ingest",
    label: "Nested archive depth",
    description: "How many archives inside archives are extracted.",
    value_type: "int",
    unit: null,
    min: 1,
    max: 20,
    choices: [],
    env_value: 5,
    override: null,
    running_value: 5,
    applies: "restart",
    services: ["backend", "worker"],
    pending_restart: false,
    ...patch,
  };
}

function settingsResponse(settings: InstanceSettingEntry[], restart: string | null = null): InstanceSettingsResponse {
  return {
    settings,
    read_only: [{ key: "S3_SOURCE_ENABLED", value: false, reason: "Evidence from S3: the server downloads from outside the lab." }],
    restart_services: restart ? ["backend", "worker"] : [],
    restart_command: restart,
  };
}

const NO_AGENT = { available: false, active_jobs: { total: 0, queues: {} }, requests: [] };
const UPDATE_AVAILABLE = {
  enabled: true,
  repository: "example/kairon",
  branch: "main",
  running_commit: "aaaaaaaaaaaa",
  interval_hours: 6,
  state: "update_available",
  commits_behind: 1,
  commits: [{ sha: "111111111111", title: "Change" }],
};

beforeEach(() => {
  getHostAgentMock.mockReset();
  getHostAgentMock.mockResolvedValue(NO_AGENT);
  requestHostAgentActionMock.mockReset();
  getMemoryModuleMock.mockReset();
  getMemoryModuleMock.mockResolvedValue({ enabled: true, worker_online: true, queue: "memory" });
});

describe("UpdatesSection", () => {
  beforeEach(() => {
    getUpdateStatusMock.mockReset();
    checkForUpdatesMock.mockReset();
  });

  it("updates from the page through the host agent, after confirming", async () => {
    getUpdateStatusMock.mockResolvedValue(UPDATE_AVAILABLE);
    getHostAgentMock.mockResolvedValue({ available: true, active_jobs: { total: 0, queues: {} }, requests: [] });
    requestHostAgentActionMock.mockResolvedValue({ id: "r1", action: "upgrade", services: [], state: "queued" });
    renderWithClient(<UpdatesSection />);
    fireEvent.click(await screen.findByRole("button", { name: "Update now" }));
    expect(requestHostAgentActionMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm: update now" }));
    await waitFor(() => expect(requestHostAgentActionMock).toHaveBeenCalledWith({ action: "upgrade" }));
  });

  it("does not offer the update while jobs run, and shows the agent's progress", async () => {
    getUpdateStatusMock.mockResolvedValue(UPDATE_AVAILABLE);
    getHostAgentMock.mockResolvedValue({
      available: true,
      active_jobs: { total: 2, queues: { "dfir-ingest": 2 } },
      requests: [{ id: "r0", action: "upgrade", services: [], state: "running", step: "backup", message: "Backing up the database.", log_tail: "$ dfir-backup.sh" }],
    });
    renderWithClient(<UpdatesSection />);
    expect(await screen.findByRole("button", { name: "Update now" })).toBeDisabled();
    expect(screen.getByText(/2 job\(s\) are queued or running/)).toBeInTheDocument();
    expect(screen.getByTestId("host-agent-request-upgrade")).toHaveTextContent("Running · backup");
  });

  it("without the agent shows the commands and how to enable it", async () => {
    getUpdateStatusMock.mockResolvedValue(UPDATE_AVAILABLE);
    renderWithClient(<UpdatesSection />);
    expect(await screen.findByText(/host-agent\.sh enable/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Update now" })).not.toBeInTheDocument();
  });

  it("lists the new commits and how to update", async () => {
    getUpdateStatusMock.mockResolvedValue({
      enabled: true,
      repository: "example/kairon",
      branch: "main",
      running_commit: "aaaaaaaaaaaa",
      interval_hours: 6,
      state: "update_available",
      checked_at: "2026-11-27T10:00:00Z",
      commits_behind: 2,
      commits: [
        { sha: "222222222222", title: "Second change" },
        { sha: "111111111111", title: "First change" },
      ],
      compare_url: "https://github.com/example/kairon/compare/aaaaaaaaaaaa...main",
    });
    renderWithClient(<UpdatesSection />);
    expect(await screen.findByTestId("update-summary")).toHaveTextContent("2 new commits on main");
    expect(within(screen.getByTestId("update-commits")).getAllByRole("listitem").map((item) => item.textContent)).toEqual(["22222222Second change", "11111111First change"]);
    expect(screen.getByText(/\.\/scripts\/upgrade\.sh/)).toBeInTheDocument();
  });

  it("says plainly when it is up to date, and checks again on request", async () => {
    const status = { enabled: true, repository: "example/kairon", branch: "main", running_commit: "aaaaaaaaaaaa", interval_hours: 6, state: "up_to_date" };
    getUpdateStatusMock.mockResolvedValue(status);
    checkForUpdatesMock.mockResolvedValue({ ...status, state: "update_available", commits_behind: 1, commits: [{ sha: "333333333333", title: "New" }] });
    renderWithClient(<UpdatesSection />);
    expect(await screen.findByTestId("update-summary")).toHaveTextContent("Up to date with main");
    expect(screen.queryByText(/How to update/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    expect(await screen.findByText("1 new commit on main")).toBeInTheDocument();
  });

  it("offers an update instead of a check when the build does not know its commit", async () => {
    getUpdateStatusMock.mockResolvedValue({ enabled: true, repository: "example/kairon", branch: "main", running_commit: null, interval_hours: 6, state: "unknown_commit" });
    getHostAgentMock.mockResolvedValue({ available: true, active_jobs: { total: 0, queues: {} }, requests: [] });
    renderWithClient(<UpdatesSection />);
    expect(await screen.findByTestId("update-summary")).toHaveTextContent("does not record its commit");
    expect(screen.queryByRole("button", { name: "Check now" })).not.toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Update now" })).toBeEnabled();
  });
});

describe("InstanceSettingsSection", () => {
  beforeEach(() => {
    getInstanceSettingsMock.mockReset();
    updateInstanceSettingsMock.mockReset();
  });

  it("formats values with their unit", () => {
    expect(formatSettingValue({ value_type: "int", unit: "bytes" }, 10 * 1024 ** 3)).toBe("10 GiB");
    expect(formatSettingValue({ value_type: "int", unit: "seconds" }, 10800)).toBe("3 h");
    expect(formatSettingValue({ value_type: "bool", unit: null }, false)).toBe("off");
  });

  it("saves only what changed and shows the restart it needs", async () => {
    const depth = entry({});
    const level = entry({ key: "BACKEND_LOG_LEVEL", group: "general", label: "Log level", value_type: "choice", choices: ["DEBUG", "INFO"], env_value: "INFO", running_value: "INFO", min: null, max: null });
    getInstanceSettingsMock.mockResolvedValue(settingsResponse([depth, level]));
    updateInstanceSettingsMock.mockResolvedValue(settingsResponse([{ ...depth, override: 8, pending_restart: true }, level], "docker compose restart backend worker"));
    renderWithClient(<InstanceSettingsSection />);

    const input = await screen.findByLabelText("Nested archive depth");
    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "8" } });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(updateInstanceSettingsMock).toHaveBeenCalledWith({ MAX_ARCHIVE_DEPTH: 8 }));
    expect(await screen.findByTestId("instance-settings-restart")).toHaveTextContent("docker compose restart backend worker");
    expect(within(screen.getByTestId("instance-setting-MAX_ARCHIVE_DEPTH")).getByText("restart needed")).toBeInTheDocument();
    expect(screen.getByText("S3_SOURCE_ENABLED")).toBeInTheDocument();
  });

  it("blocks values out of range and sends null to go back to .env", async () => {
    getInstanceSettingsMock.mockResolvedValue(settingsResponse([entry({ override: 9, running_value: 9 })]));
    updateInstanceSettingsMock.mockResolvedValue(settingsResponse([entry({})]));
    renderWithClient(<InstanceSettingsSection />);

    const input = await screen.findByLabelText("Nested archive depth");
    fireEvent.change(input, { target: { value: "50" } });
    expect(screen.getByText("At most 20.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Use .env" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(updateInstanceSettingsMock).toHaveBeenCalledWith({ MAX_ARCHIVE_DEPTH: null }));
  });
});


describe("MemoryModuleCard", () => {
  beforeEach(() => {
    getMemoryModuleMock.mockReset();
    getHostAgentMock.mockReset();
    requestHostAgentActionMock.mockReset();
  });

  it("shows memory analysis off with the command when there is no host agent", async () => {
    getMemoryModuleMock.mockResolvedValue({ enabled: false, worker_online: false, queue: "memory" });
    getHostAgentMock.mockResolvedValue({ available: false, active_jobs: null, requests: [] });
    renderWithClient(<MemoryModuleCard />);
    expect(await screen.findByTestId("memory-module-state")).toHaveTextContent("Off");
    expect(await screen.findByText("./scripts/setup.sh --set-memory on")).toBeInTheDocument();
    // Off is a choice, not a problem: no worker warning.
    expect(screen.queryByTestId("memory-module-worker-down")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Turn memory analysis on" })).not.toBeInTheDocument();
  });

  it("asks the host agent to turn it on after a confirmation that names the licenses", async () => {
    getMemoryModuleMock.mockResolvedValue({ enabled: false, worker_online: false, queue: "memory" });
    getHostAgentMock.mockResolvedValue({ available: true, active_jobs: { total: 0, queues: {} }, requests: [] });
    requestHostAgentActionMock.mockResolvedValue({ id: "r1", action: "memory", memory: "on", services: [], state: "queued" });
    renderWithClient(<MemoryModuleCard />);
    fireEvent.click(await screen.findByRole("button", { name: "Turn memory analysis on" }));
    expect(screen.getByText(/AGPL-3.0/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Confirm: turn memory analysis on" }));
    await waitFor(() => expect(requestHostAgentActionMock).toHaveBeenCalledWith({ action: "memory", memory: "on" }));
  });

  it("offers to turn it off and warns only when no memory worker is running", async () => {
    getMemoryModuleMock.mockResolvedValue({ enabled: true, worker_online: false, queue: "memory" });
    getHostAgentMock.mockResolvedValue({ available: true, active_jobs: { total: 0, queues: {} }, requests: [] });
    renderWithClient(<MemoryModuleCard />);
    expect(await screen.findByTestId("memory-module-state")).toHaveTextContent("On");
    expect(await screen.findByTestId("memory-module-worker-down")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Turn memory analysis off" })).toBeInTheDocument();
  });

  it("does not warn when the worker state is unknown", async () => {
    getMemoryModuleMock.mockResolvedValue({ enabled: true, worker_online: null, queue: "memory" });
    getHostAgentMock.mockResolvedValue({ available: false, active_jobs: null, requests: [] });
    renderWithClient(<MemoryModuleCard />);
    expect(await screen.findByTestId("memory-module-state")).toHaveTextContent("On");
    expect(screen.queryByTestId("memory-module-worker-down")).not.toBeInTheDocument();
  });
});
