import {
  BookOpen,
  Bot,
  Cloud,
  Compass,
  Cpu,
  Database,
  FileArchive,
  Fingerprint,
  Flag,
  FolderSearch2,
  FolderTree,
  GitCommitHorizontal,
  Home,
  KeyRound,
  LogOut,
  Network,
  ShieldCheck,
  Search,
  Settings2,
  ShieldAlert,
  SquareTerminal,
  Table2,
  UserCog,
  Waypoints,
  ArrowLeftRight,
} from "lucide-react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useActiveCase } from "../context/ActiveCaseContext";
import { useAuth } from "../context/AuthContext";
import { useMemoryEnabled } from "../hooks/useMemoryEnabled";
import { fileSourcePaths, isFilesPath, useFileSources } from "../lib/fileSources";
import { useQuery } from "@tanstack/react-query";

type NavItem = {
  to: string;
  label: string;
  icon: typeof Home;
  requiresCase?: boolean;
  description?: string;
  // Shown only when the case has evidence of this kind (a workbench id of the capability
  // registry: "windows", "linux", "macos", "memory"). Every view is one click away, with no submenus.
  workbench?: string | string[];
  // The one Files entry: shown when the case has any file view (browse, listing, changes),
  // opens the first of them and stays active on all of them.
  files?: boolean;
  section: "Case" | "Explore" | "Activity" | "Report";
};

// Grouped by what the analyst is doing; every view stays one click away (no submenus).
const INVESTIGATION_ITEMS: NavItem[] = [
  { to: "/cases/:caseId/overview", label: "Overview", icon: Home, requiresCase: true, section: "Case" },
  { to: "/cases/:caseId/evidence", label: "Evidence", icon: Database, requiresCase: true, section: "Case" },
  { to: "/cases/:caseId/host-information", label: "Host Information", icon: Fingerprint, requiresCase: true, section: "Case" },
  { to: "/cases/:caseId/search", label: "Search", icon: Search, requiresCase: true, section: "Explore" },
  {
    to: "/cases/:caseId/timeline",
    label: "Timeline",
    icon: Waypoints,
    requiresCase: true,
    section: "Explore",
    description: "Raw, broad event timeline across every indexed artifact -- use this for open-ended exploration.",
  },
  { to: "/cases/:caseId/artifacts", label: "Artifact Views", icon: FolderSearch2, requiresCase: true, section: "Explore" },
  {
    to: "/cases/:caseId/tables",
    label: "Source Tables",
    icon: Table2,
    requiresCase: true,
    section: "Explore",
    description: "CSV files indexed whole, with all their columns, to sort and filter like Timeline Explorer.",
  },
  {
    to: "/cases/:caseId/files",
    label: "Files",
    icon: FolderTree,
    requiresCase: true,
    files: true,
    section: "Explore",
    description: "The case's files: browse disk images and collections, every file with its times (bodyfile) and the change journal (FSEvents).",
  },
  {
    to: "/cases/:caseId/command-history",
    label: "Command History",
    icon: SquareTerminal,
    requiresCase: true,
    section: "Activity",
    description: "Every command found in the case, from disk and memory: process creation and PowerShell events, shell history files, console history and process command lines recovered from memory.",
  },
  {
    to: "/cases/:caseId/w/execution/stories",
    label: "Execution Stories",
    icon: Network,
    requiresCase: true,
    workbench: "windows",
    section: "Activity",
    description: "Execution graph of the case: Windows process trees and what each process did, scoped by host and evidence.",
  },
  {
    to: "/cases/:caseId/l/access/authentication",
    label: "Linux Authentication",
    icon: ShieldCheck,
    requiresCase: true,
    workbench: "linux",
    section: "Activity",
    description: "Logins, failed attempts, sudo and SSH activity from Linux authentication logs.",
  },
  {
    to: "/cases/:caseId/lateral-movement",
    label: "Lateral Movement",
    icon: ArrowLeftRight,
    requiresCase: true,
    section: "Activity",
    description: "Remote logons between machines on any platform (network and Remote Desktop logons, SSH), with the source resolved to a case host.",
  },
  {
    to: "/cases/:caseId/m",
    label: "Memory",
    icon: Cpu,
    requiresCase: true,
    workbench: "memory",
    section: "Activity",
    description: "Memory images of the case: processes, Find Evil, shell history, network, timeline and the rest of the memory analysis.",
  },
  {
    to: "/cases/:caseId/incident-timeline",
    label: "Incident Timeline",
    icon: GitCommitHorizontal,
    requiresCase: true,
    section: "Report",
    description: "Curated chronology for reporting: high-signal findings, marked events, command history and detections -- noisy raw artifacts excluded.",
  },
  { to: "/cases/:caseId/detections", label: "Detections", icon: ShieldAlert, requiresCase: true, section: "Report" },
  { to: "/cases/:caseId/findings", label: "Findings", icon: Flag, requiresCase: true, section: "Report" },
  { to: "/cases/:caseId/reports", label: "Reports", icon: FileArchive, requiresCase: true, section: "Report" },
];

const SECTIONS: NavItem["section"][] = ["Case", "Explore", "Activity", "Report"];

function activeMemoryEvidenceId(pathname: string, activeCaseId: string): string | null {
  const match = pathname.match(/^\/cases\/([^/]+)\/(?:memory|m)\/([^/]+)(?:\/[^/]+)?$/);
  if (!match || match[1] !== activeCaseId) return null;
  const evidenceId = match[2];
  if (evidenceId === "landing" || evidenceId === "upload") return null;
  return evidenceId;
}

function resolveTarget(to: string, activeCaseId: string, pathname: string): string {
  const baseTarget = activeCaseId ? to.replace(":caseId", activeCaseId) : to;
  const currentMemoryEvidenceId = activeMemoryEvidenceId(pathname, activeCaseId);
  if (baseTarget.includes(":evidenceId")) {
    return currentMemoryEvidenceId ? baseTarget.replace(":evidenceId", currentMemoryEvidenceId) : `/cases/${activeCaseId}/m`;
  }
  return baseTarget;
}

function SidebarLink({ item, activeCaseId, filesTarget }: { item: NavItem; activeCaseId: string; filesTarget?: string }) {
  const location = useLocation();
  const disabled = Boolean(item.requiresCase && !activeCaseId);
  const target = disabled ? item.to : item.files && filesTarget ? filesTarget : resolveTarget(item.to, activeCaseId, location.pathname);
  const filesActive = Boolean(item.files) && isFilesPath(location.pathname);
  const Icon = item.icon;

  if (disabled) {
    return (
      <div aria-disabled="true" data-disabled="true" title="Select or create a case first." className="cursor-not-allowed rounded-2xl px-4 py-3 text-sm text-muted/45">
        <div className="flex items-center gap-3">
          <Icon size={16} />
          <span>{item.label}</span>
        </div>
      </div>
    );
  }

  return (
    <NavLink
      to={target}
      title={item.description}
      className={({ isActive }) =>
        `flex items-center gap-3 rounded-2xl px-4 py-2.5 text-sm transition ${
          isActive || filesActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
        }`
      }
    >
      <Icon size={16} />
      {item.label}
    </NavLink>
  );
}

function NavigationSection({ title, items, activeCaseId, filesTarget }: { title: string; items: NavItem[]; activeCaseId: string; filesTarget?: string }) {
  if (!items.length) return null;
  return (
    <section className="space-y-1" data-testid={`sidebar-section-${title.toLowerCase()}`}>
      <p className="px-4 font-mono text-[11px] uppercase tracking-[0.18em] text-muted">{title}</p>
      <div className="space-y-0.5">
        {items.map((item) => <SidebarLink key={`${title}-${item.to}`} item={item} activeCaseId={activeCaseId} filesTarget={filesTarget} />)}
      </div>
    </section>
  );
}

export default function Sidebar() {
  const { activeCaseId } = useActiveCase();
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const capabilitiesQuery = useQuery({
    queryKey: ["case-capabilities", activeCaseId],
    queryFn: () => api.getCaseCapabilities(activeCaseId),
    enabled: Boolean(activeCaseId),
    staleTime: 15_000,
    refetchOnWindowFocus: false,
  });
  const { sources: fileSources } = useFileSources(activeCaseId);
  const filePaths = fileSourcePaths(activeCaseId);
  const filesTarget = fileSources.browse ? filePaths.browse : fileSources.listing ? filePaths.listing : fileSources.changes ? filePaths.changes : undefined;
  // Administrators see a dot on System when the branch the instance follows has new commits. The
  // backend asks GitHub at most every few hours; this only reads its stored answer.
  const updateQuery = useQuery({
    queryKey: ["system-update-status"],
    queryFn: api.getUpdateStatus,
    enabled: Boolean(user?.is_admin),
    staleTime: 30 * 60_000,
    refetchInterval: 60 * 60_000,
    refetchOnWindowFocus: false,
    retry: false,
  });
  const updateAvailable = updateQuery.data?.state === "update_available";
  const memoryEnabled = useMemoryEnabled();
  // Views that exist only for some evidence (Memory, Execution Stories, Linux Authentication) are
  // listed once the registry says the case has that evidence; if the registry cannot be read,
  // they are all listed rather than hidden. Memory is never listed when the deployment disables it.
  const presentWorkbenches = new Set((capabilitiesQuery.data?.workbenches ?? []).map((workbench) => workbench.id));
  const investigationItems = INVESTIGATION_ITEMS.filter(
    (item) =>
      (item.workbench !== "memory" || memoryEnabled) &&
      (!item.workbench || capabilitiesQuery.isError || (Array.isArray(item.workbench) ? item.workbench.some((id) => presentWorkbenches.has(id)) : presentWorkbenches.has(item.workbench))) &&
      (!item.files || Boolean(filesTarget)),
  );

  return (
    <aside className="hidden min-h-screen w-64 shrink-0 overflow-y-auto border-r border-line/80 bg-panel/70 px-4 py-5 backdrop-blur lg:block">
      <div className="mb-8 flex items-center gap-3">
        <img src="/brand/kairon-dfir-mark.svg" alt="" className="h-11 w-11 rounded-2xl border border-accent/30 bg-accent/10 p-1.5" />
        <div>
          <p className="font-mono text-xs uppercase tracking-[0.22em] text-accent">Kairon DFIR</p>
          <p className="text-sm text-muted">Investigation workspace</p>
        </div>
      </div>

      <nav className="space-y-5">
        <NavLink
          to="/cases"
          className={({ isActive }) =>
            `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
              isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
            }`
          }
        >
          <Database size={16} />
          Cases
        </NavLink>

        {SECTIONS.map((section) => (
          <NavigationSection key={section} title={section} items={investigationItems.filter((item) => item.section === section)} activeCaseId={activeCaseId} filesTarget={filesTarget} />
        ))}
      </nav>

      <div className="mt-auto border-t border-line/80 pt-5">
        <div className="mb-4 flex items-center gap-3 rounded-2xl px-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-full bg-accent/10 text-xs font-bold text-accent">
            {user?.username?.[0]?.toUpperCase() || "?"}
          </div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm text-ink">{user?.display_name || user?.username || "User"}</p>
            <p className="truncate text-[11px] text-muted">{user?.is_admin ? "Admin" : "User"}</p>
          </div>
        </div>
        {user?.is_admin && (
          <NavLink
            to={updateAvailable ? "/system?tab=updates" : "/system"}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
                isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
              }`
            }
          >
            <Settings2 size={16} />
            System
            {updateAvailable ? (
              <span className="ml-auto rounded-full bg-accent/15 px-2 py-0.5 text-[11px] text-accent" data-testid="sidebar-update-available" title={`${updateQuery.data?.commits_behind ?? ""} new commits on ${updateQuery.data?.branch ?? "main"}`}>
                Update
              </span>
            ) : null}
          </NavLink>
        )}
        {user?.is_admin && (
          <NavLink
            to="/admin/users"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
                isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
              }`
            }
          >
            <UserCog size={16} />
            Users
          </NavLink>
        )}
        {user?.is_admin && (
          <NavLink
            to="/admin/service-tokens"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
                isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
              }`
            }
          >
            <KeyRound size={16} />
            Service Tokens
          </NavLink>
        )}
        {user?.is_admin && (
          <NavLink
            to="/settings/ai"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
                isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
              }`
            }
          >
            <Bot size={16} />
            AI Assistant
          </NavLink>
        )}
        {user?.is_admin && (
          <NavLink
            to="/settings/s3"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
                isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
              }`
            }
          >
            <Cloud size={16} />
            S3 Source
          </NavLink>
        )}
        {user?.is_admin && (
          <NavLink
            to="/settings/azure-blob"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
                isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
              }`
            }
          >
            <Cloud size={16} />
            Azure Blob Source
          </NavLink>
        )}
        <NavLink
          to="/docs"
          className={({ isActive }) =>
            `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
              isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
            }`
          }
        >
          <BookOpen size={16} />
          Docs
        </NavLink>
        <NavLink
          to="/guide"
          className={({ isActive }) =>
            `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
              isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
            }`
          }
        >
          <Compass size={16} />
          Investigation Guide
        </NavLink>
        <NavLink
          to="/account/change-password"
          className={({ isActive }) =>
            `flex items-center gap-3 rounded-2xl px-4 py-3 text-sm transition ${
              isActive ? "bg-accent/10 text-accent shadow-panel" : "text-muted hover:bg-white/5 hover:text-ink"
            }`
          }
        >
          <KeyRound size={16} />
          Change Password
        </NavLink>
        <button
          onClick={async () => {
            await logout();
            navigate("/login");
          }}
          className="flex w-full items-center gap-3 rounded-2xl px-4 py-3 text-sm text-muted transition hover:bg-white/5 hover:text-ink"
        >
          <LogOut size={16} />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
