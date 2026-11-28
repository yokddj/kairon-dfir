import { Link, useLocation } from "react-router-dom";

import { fileSourcePaths, useFileSources } from "../lib/fileSources";

const TABS = [
  { key: "browse", label: "Browse", hint: "The file system of disk images and collections, deleted entries included." },
  { key: "listing", label: "File listing", hint: "Every file with its four times, from the UAC bodyfile (the MFT's counterpart)." },
  { key: "changes", label: "File changes", hint: "The change journal: created, removed, renamed and modified files (FSEvents, the USN's counterpart)." },
] as const;

/** The Files views of a case, as one set of tabs. Nothing is shown when the case has only one of them. */
export default function FileSourceTabs({ caseId }: { caseId: string }) {
  const { pathname } = useLocation();
  const { sources } = useFileSources(caseId);
  const paths = fileSourcePaths(caseId);
  const available = TABS.filter((tab) => sources[tab.key]);
  if (available.length < 2) return null;
  const browseActive = pathname === paths.browse || /\/evidence\/[^/]+\/files\/?$/.test(pathname);
  return (
    <nav className="flex flex-wrap gap-2" aria-label="Files" data-testid="file-source-tabs">
      {available.map((tab) => {
        const active = tab.key === "browse" ? browseActive : pathname === paths[tab.key];
        return (
          <Link
            key={tab.key}
            to={paths[tab.key]}
            title={tab.hint}
            aria-current={active ? "page" : undefined}
            className={`rounded-full border px-4 py-1.5 text-sm transition ${active ? "border-accent/50 bg-accent/10 text-accent" : "border-line text-muted hover:text-ink"}`}
          >
            {tab.label}
          </Link>
        );
      })}
    </nav>
  );
}
