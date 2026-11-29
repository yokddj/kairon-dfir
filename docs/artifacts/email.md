# Email artifacts

Kairon reads email that sits in the evidence as files. Records appear in Search under **Browsers & downloads**, type *Email*, with their own view (sender, recipients, subject, attachments, authentication results).

| Source | Where | What Kairon does |
| --- | --- | --- |
| `.eml` files | anywhere in a collection | Parsed: headers, sender, recipients, subject, body preview, URLs, attachments, SPF/DKIM/DMARC results. |
| `.mbox` / Thunderbird profiles | `AppData\Roaming\Thunderbird\Profiles\...` | Each message parsed as an `.eml`. |
| Outlook temporary attachments | `Content.Outlook`, `Outlook Secure Temp` | Listed, with a risk mark for risky extensions. |
| `.pst` / `.ost` | `AppData\Local\Microsoft\Outlook\...` | Listed (size, user); contents not parsed. |
| Windows Mail, Unistore | `AppData\Local\Comms\UnistoreDB\store.vol` | Read: messages, recipients, attachments, folders. |
| Windows Mail, Hx | `AppData\Local\Packages\microsoft.windowscommunicationsapps_*\LocalState\HxStore.hxd` | Listed; the format is not parsed. |

Email files from a Velociraptor collection are read by their Windows path (`C:\Users\<user>\...`), so the user is taken from the path.

## Windows Mail (the Mail and Calendar app)

The app kept its mail in two formats over time.

**Unistore `store.vol`** (Windows 8 and early Windows 10) is an ESE database. Kairon reads its `Message`, `Recipient`, `Attachment` and `Folders` tables, whose columns are named by MAPI property tag ([MS-OXPROPS]):

| Field | Tag |
| --- | --- |
| Subject (with its prefix, "RE: ") | `0037001f`, `003d001f` |
| Sender name and address (or the account it was sent for) | `0c1a001f`, `0c1f001f` (`0042001f`, `0065001f`) |
| Delivery, sent and creation times | `0e060040`, `00390040`, `30070040` |
| Folder | `0e090013` (parent folder) → `Folders` names, as a path (`Inbox`, `Sent items`...) |
| Read, unsent and has-attachments flags | `0e070013` |
| Recipients (To, Cc, Bcc) | `Recipient`: `3003001f` address, `3001001f` name, `0c150013` type |
| Attachments | `Attachment`: `3704001f` name, `3703001f` extension, `370e001f` MIME type, `0e200013` size |

Each store also gets one summary record, for example *Windows Mail store: 0 messages, 0 contacts, 0 calendar items, 2 accounts*, so a store without mail says so instead of looking unread. A store that cannot be opened stays listed, with the error.

**Hx `HxStore.hxd`** (Windows 10 and 11 from about 2019 until the app was retired in 2024) uses a proprietary, undocumented format. Kairon lists it as a Windows Mail store (size, user) and says the format is not parsed.

### Limits

- The Unistore reading was checked on a real `store.vol` whose mail tables are empty and on synthetic records; it has not yet seen a store with mail.
- The column linking a recipient or attachment to its message (`20030013`) is not a documented MAPI tag. Kairon uses it only when most of its values match message ids; otherwise recipients and attachments are left unlinked rather than guessed.
- Message bodies are not read from `store.vol`.
- PST and OST contents are not parsed.
