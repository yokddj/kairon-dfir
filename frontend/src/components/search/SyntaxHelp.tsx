// Only what backend/app/search/query_syntax.py accepts: AND is implied by a space, OR and NOT
// are words, parentheses group, quotes make a phrase, field:value, * and ? wildcards,
// comparisons on numbers and dates, has:field, and up to 20 ORs per query.
const EXAMPLES: Array<[string, string]> = [
  ["powershell encodedcommand", "Both words, anywhere (AND is implied by a space)"],
  ["rclone OR megasync", "Either word"],
  ["certutil NOT verifyctl", "The first without the second"],
  ["(rdp OR anydesk) AND user.name:admin", "Parentheses group alternatives"],
  ['"invoice.docm"', "Exact phrase in quotes"],
  ["process.name:powershell.exe", "A value in one field"],
  ["file.name:*.ps1", "Wildcards: * any text, ? one character"],
  ["windows.event_id>=4624 windows.event_id<=4634", "Ranges on numbers and dates"],
  ["has:url.full", "Records that have the field at all"],
  ["host.name:ws01 AND risk_score>=70", "Combine field filters"],
];

/** Clickable examples of the query language; a click puts the example in the search box. */
export default function SyntaxHelp({ onPick }: { onPick: (query: string) => void }) {
  return (
    <div data-testid="search-syntax-help" className="mt-3 rounded-2xl border border-line bg-abyss/70 p-4 text-sm text-muted">
      <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted">Search syntax · click an example to use it</p>
      <div className="mt-3 grid gap-2 md:grid-cols-2">
        {EXAMPLES.map(([query, hint]) => (
          <button key={query} type="button" onClick={() => onPick(query)} className="rounded-xl border border-line/70 bg-panel/50 px-3 py-2 text-left hover:border-accent/40">
            <code className="block font-mono text-xs text-slate-200">{query}</code>
            <span className="mt-0.5 block text-xs text-muted">{hint}</span>
          </button>
        ))}
      </div>
      <div className="mt-3 space-y-1 text-xs">
        <p>
          <span className="text-ink">Smart</span> (default): the operators above, plus hashes, IPs, domains, paths and command lines recognised by themselves. Flags like -ep and -nop are plain text.
        </p>
        <p>
          <span className="text-ink">Contains</span>: the text as typed, as a substring. <span className="text-ink">Exact</span>: the text as typed, as a whole phrase. In both, AND, OR and quotes are plain text.
        </p>
        <p>Up to 20 ORs per query.</p>
      </div>
    </div>
  );
}
