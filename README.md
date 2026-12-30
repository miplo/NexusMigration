# NexusMigration — v2.8.0

**NexusMigration** (by SYNÍR Studio) is a Windows desktop application
(Tauri v2 · Rust · React 19 · TypeScript) dedicated to **auditing SMB file
shares** and **preparing migration to Microsoft SharePoint Online**, following
the "Audit before Transfer" philosophy of the spec (`CDC.md`): no file is
pushed to SharePoint without having been analysed first, verified against
Microsoft 365 technical constraints, and corrected/validated via a
pre-check stage.

**An aid to decision, not an automaton.** The application reads, reports and
suggests. It never copies, renames, moves or deletes an analysed file, and it
leaves sensitive or doubtful cases without a suggested destination.

## Delivered features

- **DLP / GDPR 100% local** (`dlp_scanner.rs`, dependency `regex = "1"`) —
  classification of each file during the scan, with no network call:
  `relative_path` + 64 KB sample for light texts
  (`.txt/.csv/.md/.xml/.json/.log` ≤ 512 KB). Levels
  `public/internal/confidential/restricted` (highest priority wins).
  Whole-word matching, whatever the accents and separators (`arret_maladie`,
  `Arrêt-maladie`); UTF-8, UTF-16 and ANSI texts. PDF, Word, Excel,
  RTF, PowerPoint and OpenDocument contents are read by separate processes; scanned
  PDFs (images) are reported but not read.
  *Restricted*: French NIR (social security number, valid key or explicit context) and health/social keywords (sick leave, RQTH…).
  *Confidential*: IBAN (country length and key checked), BIC/banking, HR/payroll (payslip,
  salary, employment contract…). In the database: `sensitivity_level` +
  `sensitivity_reasons` (categories separated by `;`, never the raw value), red/amber
  badge and counter in the UI, columns in the audit CSV.

- **SMB / local scan** — high-performance recursive traversal of a UNC path
  (`\\serveur\partage\dossier`) or a local folder, with pattern-based
  exclusions (`~$*`, `Thumbs.db`, `.DS_Store`, `*.tmp`); hidden and excluded folders
  are not traversed. Includes real-time tracking
  (files, folders, volume, errors, anomalies) and clean cancellation.
  Files and their anomalies are persisted to SQLite in transactional batches.
- **SharePoint name audit** — the name of each folder and file is checked
  (a badly named folder is reported once, not for every file inside) against the official modern SharePoint Online rules:
  - **9 blocking forbidden characters** : `" * : < > ? / \ |` (sévérité
    `Error` severity, `invalid_chars` status);
  - **`&`, `#`, `%`, `{`, `}` natively allowed**: kept as-is, without error
    (e.g. `Marché & Contrat_2026.pdf` passes the audit with **0 anomalies**);
  - **forbidden control characters**: detected regardless of configuration
    and reported as `U+XXXX` (`Error` severity, `invalid_chars` status);
  - **leading spaces, trailing spaces/dots**: reported as `Warning`
    (`leading_spaces`, `trailing_spaces`, `trailing_dots`), status
    `NameCorrected` (`name_fixed`) — correctable by the remediator, never
    blocking on their own;
  - **extended reserved names**: `CON`, `PRN`, `AUX`, `NUL`, `COM0..9`,
    `LPT0..9` — including the stem before the extension (e.g. `CON.txt`) —,
    `.lock`, `desktop.ini`, names starting with `~$`, `_vti_` anywhere in a
    name, `forms` at the root only (case-insensitive, `reserved_name` status);
  - **relative path > 340 characters** (SharePoint maximum of 400, minus 60
    reserved for the site and library) or **name > 255 characters**
    (`path_too_long`);
  - **empty files** (information) and **files over 250 GB** (error).
  Statuses: `ready`, `name_fixed`, `path_too_long`, `blocked`, `excluded`,
  `empty_file`, `reserved_name`, `invalid_chars`, `max_size_exceeded`.
- **Suggested names** — computed during the analysis, never applied: the 9 forbidden SharePoint Online characters and control
  characters are replaced by `_` (`&`, `#`, `%`, `{`, `}` are kept),
  leading spaces and trailing spaces/dots are trimmed, reserved names are
  prefixed with `_`, truncation to 340 characters preserves the extension and
  the folders, and `_1`, `_2`, … suffixes resolve collisions, including with
  files that are already compliant (case-insensitive comparison). Literal
  `RenameRule` rules applied in `priority, id` order (regex rules are ignored
  for lack of a `regex` dependency in v1).
- **Suggested plan** (`projector.rs`) — for each file, one of six outcomes:
  suggested destination, to arbitrate (health, social or restricted data), to
  classify (no matching rule), to review (unchanged for 5 years), duplicate
  (identical content), empty or temporary. The rule with the most matching
  keywords wins, priority breaks ties. The source tree is kept in full, with
  the suggested names.
- **Unread items** — whatever could not be read during an analysis is stored,
  listed with its reason and flagged on the overview page.
- **CSV exports** — name issues and suggested plan, UTF-8 with BOM, `;`
  separator (opens in columns in French Excel).

## Interface

- Bilingual **FR / EN** (`src/locales/fr.json`, `en.json`), French by default.
- **Side menu**: *New analysis* and *All analyses*, then the pages of the
  displayed analysis: overview, folder structure, names and paths, sensitive
  data, diagnostic, target architecture.
- **Analysis switcher** in the header of every analysis page: previous / next
  arrows and a searchable list. Changing analysis keeps the current page.
- Lists can be searched (case- and accent-insensitive), filtered and paginated.
- Windows dialogs to pick the folder to analyse and the export destinations.
- Long operations are shown in the side menu, whatever the page.
- Each analysis page exports as a landscape A4 PDF in the Downloads folder.
  Long lists are limited to their first 100 rows, which the report states.

Source layout: `src/App.tsx` (state and navigation), `src/views` (one file per
page), `src/components` (shared elements), `src/lib` (formatting, types).

## Installation & development

Prerequisites: Node.js, Rust (MSVC), WebView2 (Windows 10/11) and Perl (e.g.
Strawberry Perl), needed to compile the OpenSSL used by the encrypted database.

```bash
npm install
npm run tauri dev      # desktop application in development
npm run build          # frontend build (typecheck + Vite)
npm run tauri build    # Windows executable / NSIS installer
```

### Windows installer & signed auto-update (v2.0.0)

- **Installer** — `npm run tauri build` produces the Windows bundles in
  `src-tauri/target/release/bundle/`: the **NSIS setup `.exe`**
  (`NexusMigration_2.0.0_x64-setup.exe`, the recommended distribution
  artefact) and the **MSI** (`NexusMigration_2.0.0_x64_en-US.msi`). The NSIS
  installer is obtained automatically by the Tauri CLI on first build (no
  manual NSIS installation required).
- **Signed auto-update** (`tauri-plugin-updater` + `tauri-plugin-process`) —
  `bundle.createUpdaterArtifacts: true` makes the build emit the updater
  artefacts alongside their **minisign signatures** (`.sig` files).
  Artefacts are signed with the TAURI_SIGNING_PRIVATE_KEY[_PASSWORD]
  environment variables; the matching public key is embedded in
  `plugins.updater.pubkey` of `tauri.conf.json` and every downloaded update
  is verified against it before installation (`requireSignedVersion: true`
  also binds each artefact to the version announced by the channel).
  The **private key never lives in this repository** — it is kept outside
  the repo (`%USERPROFILE%\.tauri\nexusmigration.key`) and must be backed up
  together with its password: losing either breaks all future signed updates.
- **Update channel (GitHub Releases)** — `plugins.updater.endpoints` points
  to `https://github.com/miplo/NexusMigration/releases/latest/download/latest.json`.
  The static manifest carries the Windows platform keys
  `windows-x86_64-nsis`, `windows-x86_64-msi` and the `windows-x86_64`
  fallback, each with its download URL and signature; the updater resolves
  the key matching the bundle type the app was installed from.
  `plugins.updater.windows.installMode: "passive"` shows a progress bar
  during installation and restarts the app afterwards.
- **In-app UX** — silent check at startup (no banner when up to date or
  offline), a **"Check for updates"** button in the sticky header, and when
  a newer signed release exists, a banner showing the available version
  (and the release notes shipped in the manifest) with **download & install**
  (live progress), defer or dismiss actions.

To publish a release: bump the version (`node scripts/nouvelle-version.mjs 2.6.0`),
update `releaseBody` in `release.yml`, commit, then push a `v<version>` tag.
`.github/workflows/release.yml` tests, builds, signs and publishes the
installers and `latest.json`. It needs the `TAURI_SIGNING_PRIVATE_KEY` (and
`TAURI_SIGNING_PRIVATE_KEY_PASSWORD`) repository secrets, holding the key
in use since v2.1.1: installed versions reject any other signature.

Quality gates (spec §5):

```bash
npm run build
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

Local database: file `nexus_migrate.db` in the application data directory
(`app_data_dir`), **encrypted** with SQLCipher (AES-256). Its key exists only in
the Windows Credential Manager of the current account: if it is lost, the
unreadable database is set aside and a new one is created. Exported CSV and PDF
reports are **not** encrypted. The database holds tables `sessions`, `scanned_files`,
`audit_issues`, `rename_rules`, `sharepoint_mappings`, `remediation_log`,
`classification_rules`, `session_reports`, `prescan_reports`, `settings`,
`decisions` (choices, owners and comments typed by users).

## License

[GNU AGPL-3.0](LICENSE).

## Release notes

French version, shown in the French interface: [NOTES-DE-VERSION.md](NOTES-DE-VERSION.md).

### v2.8.0 — PDF, Word and Excel contents

- **Contents are read:** PDF, Word (including `.doc`), Excel (including `.xls`), RTF,
  PowerPoint and OpenDocument files are searched for sensitive data.
- Reading happens on the computer. Text is neither stored nor sent: only the
  categories found are kept.
- "Sensitive data" lists what could not be read: scanned PDFs, password-protected,
  damaged or over 50 MB files.
- **Limit:** a scanned PDF is an image. It is reported, but not read (no OCR).
- In a long document, a single word no longer raises an alert. Rules, deliberations
  and guides are flagged only if they hold a personal number. The IBAN of an invoice
  is not flagged.
- A payslip is confidential, and still suggested for the HR site.
- A damaged or malicious file cannot block the application: files are read by separate
  processes (the same executable), with limited time and memory.
- The analysis takes longer. Reading contents can be turned off beforehand.
- **To do:** run your analyses again to read contents. Existing results and decisions
  are kept.

### v2.7.0 — Decisions, renamed duplicates and unsuitable files

- **Decision tracking:** record a choice, a destination, an owner and a comment for
  one or several files of the plan. The application does not touch the files.
- Decisions are kept when the same folder is analysed again, flagged for review if
  the file changed, and included in CSV exports.
- **Renamed duplicates** are recognised by content, whatever the file name. More
  files are read, so the search may take longer; it can be stopped.
- **Unsuitable files:** Access databases, Outlook archives, shortcuts, OneNote
  notebooks and programs are reported with advice under "Compatibility" (formerly
  "Names and paths"). The plan puts them in "Handle separately".
- **Adjustable age threshold**, from 1 to 30 years, for diagnostic and plan.
- **CSV export** of the "Sensitive data" page.
- **Run again:** existing diagnostics and plans are removed. Analyses and rules are kept.

### v2.6.2 — Sensitive data better spotted

- Social care and health files (MDPH, APA, RSA, prescriptions…) now go to
  "To arbitrate", with no destination.
- Bank details, identity documents and password files are flagged.
- Amendments, applications and sanctions about public contracts or planning are no
  longer flagged as HR data, nor is the word "bic" on its own.
- An interrupted analysis keeps what was read and can be run again. It used to be
  erased at the next start.
- Opening the application twice brings the existing window forward instead of
  erasing the analysis in progress.
- A failed save stops the analysis with a message instead of blocking it.
- A message explains why the database cannot be opened. The application used to
  close silently.
- Reasons are spelled out; release notes follow the interface language.
- **Run again:** diagnostics and plans computed with the previous rules are
  removed. Analyses are kept and updated.

### v2.6.1 — Blank window fixed

- v2.6.0 showed a blank window with recent versions of WebView2.
- The taskbar shows the application icon.
- A display error now shows a message and a reload button.
- Each version is opened and browsed on Windows before it is published.

### v2.6.0 — A plan to review, not to apply

- "Apply fixes" is gone, along with the code able to copy or rename files.
- Health, social and restricted data go to "To arbitrate", with no destination.
  They used to be sent to the HR site, whether about staff or users.
- The plan keeps the whole source tree and uses the suggested names.
- The "RH & Paie" rule now applies: it required a level that never reached it.
  It is corrected on existing databases unless it was customised.
- Unread folders and files are listed, and the analysis is marked incomplete.
- A badly named folder counts as one issue. Existing analyses are updated.
- Old files are "to review": no more advice to delete them.
- Volume shares add up to 100 %; both pages use the same catch-all names.
- CSV files open in columns in French Excel; texts follow the chosen language.
- Diagnostics and plans computed before v2.6 are removed: run them again.

### v2.5.0 — Redesigned interface

- New interface: side menu, overview page, and an analysis switcher available on
  every analysis page. There is no need to return to the history any more.
- Folder structure now belongs to each analysis: it is computed from its own
  inventory. The latest pre-scan used to be shown for every analysis.
- Messages can be closed, and disappear by themselves unless they report an
  error or a saved file.
- New application icon, replacing the default Tauri one.
- Folder and file dialogs replace typed paths.
- Names and sensitive files can be searched and filtered.
- A missing folder is reported at once instead of recording a failed analysis.
- PDF export: much faster on long lists, no row cut between two pages, and the
  "Open" button works (it was blocked by the application's permissions).

### v2.1.1 — New signing key

- First published build of the v2.1.0 changes below (v2.1.0 was never released).
- The updater signing key was replaced. **v2.0.0 installations reject this
  update: run the v2.1.1 installer over them once** (data is kept). Automatic
  updates work again from v2.1.1 onwards.

### v2.1.0 — Accurate results & encrypted database

**Run your scans again**: earlier results were inaccurate. Diagnostics and
target projections computed by previous versions are discarded on first launch;
sessions, file lists and classification rules are kept, but sensitivity levels
are only updated by a new scan.

- **Sensitive data** — names using `_` or `-` and ANSI texts are now recognised;
  timestamps, bar codes and words such as "arabic" are no longer flagged. The
  interface states that PDF, Word and Excel contents are not read.
- **Folders are no longer counted as files** in diagnostics and projections.
- **Target architecture** — health data is never routed to accounting; keywords
  match whole words ("rib" no longer matches "contribution"); two different
  files can no longer share the same target path.
- **Duplicates** — only identical contents (SHA-256) are reported as duplicates.
  Unreadable files and files over 100 MB are kept, with a note to check them.
- **SharePoint rules** — names audited relative to the scanned folder; `_vti_`,
  `.lock`, `forms`, leading dots, 255-character names, empty and oversized files
  handled as documented by Microsoft; 60 characters reserved for site and library.
- **Rename simulation** — extensions of accented names are preserved, folders are
  never dropped, conflicts with compliant files are resolved.
- **Security** — encrypted local database (existing data converted on first
  launch), content security policy enabled.
- **Project** — AGPL-3.0 license, automated tests and signed releases.

### v2.0.0 — Windows installer, signed auto-update & GitHub Releases channel

- **Signed auto-update integrated** (`tauri-plugin-updater` +
  `tauri-plugin-process`, FR/EN `updater.*` strings) — the app silently
  checks the update channel at startup (no banner when up to date or
  offline), exposes a **"Check for updates"** button in the sticky header
  and, when a newer signed release is available, shows a banner with the
  available version, the manifest release notes, live download progress
  and **Download & install** / defer / dismiss actions. On Windows the
  installer closes the app during installation and restarts it afterwards
  (`restartAfterInstall`, `installMode: "passive"`). Update artefacts are
  verified against the embedded minisign public key
  (`plugins.updater.pubkey`) and, since `requireSignedVersion: true`, bound
  to the exact version announced by the channel — a tampered or downgraded
  artefact is rejected before installation.
- **Windows installer & updater artefacts generated by the build** —
  `bundle.createUpdaterArtifacts: true`: `npm run tauri build` now emits,
  next to the **NSIS setup `.exe`** (`NexusMigration_2.0.0_x64-setup.exe`)
  and the **MSI**, the signed updater artefacts and their `.sig`
  signatures used by the auto-updater. Signing uses the
  `TAURI_SIGNING_PRIVATE_KEY` / `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`
  environment variables; the private key stays outside the repository
  (`%USERPROFILE%\.tauri\nexus-updater.key` — back it up, losing it breaks
  signed updates).
- **GitHub Releases update channel** — `plugins.updater.endpoints` points
  to `https://github.com/miplo/NexusMigration/releases/latest/download/latest.json`;
  the static manifest published with each GitHub Release carries the
  `windows-x86_64-nsis`, `windows-x86_64-msi` and `windows-x86_64` platform
  keys with their download URLs and signatures. Permissions added in
  `capabilities/default.json`: `updater:default`, `process:allow-restart`.
- **Version bumped to `2.0.0`** (`package.json`, `package-lock.json`,
  `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, `src-tauri/tauri.conf.json`);
  FR/EN locales completed (`updater.*`, release-notes titles,
  `pdf.appVersion`).

### v1.2.8 — Empty-PDF fix & explicit report location (clickable path)

- **Empty PDF reports fixed** — the v1.2.7 landscape exports produced
  visually blank pages: the `html-to-image` `filter` option expects an
  *inclusion* predicate (a node is cloned only when the filter returns
  `true`), but `pdfReport.ts` passed the *exclusion* predicate
  (`isExcluded`) directly — every ordinary element (and its whole subtree,
  text included) was rejected, leaving only the white background and border
  of each block. The filter is now the correct inverse (`isIncluded`), and a
  near-blank guard (`isNearlyBlank`) refuses — with an explicit error — any
  capture that comes out quasi-white despite visible text, so this class of
  regression can never silently produce a blank report again.
- **PDFs saved to a known location, with a clickable path** — the opaque
  WebView2 browser download (`doc.save()`) is replaced by an explicit save:
  `exportNodesToLandscapePdf` now returns the PDF `Blob` + a timestamped file
  name (`nexusmigration-<page>-<AAAA-MM-JJ_HH-mm-ss>.pdf`), the frontend
  sends the bytes (base64) to the new backend command
  `save_pdf_report(file_name, content_base64)`, which writes the file into
  the user's **Downloads** folder (`download_dir()`, falling back to
  `document_dir()` then `app_data_dir()`), sanitises the name, forces the
  `.pdf` extension and adds a ` (2)`, ` (3)`… suffix on collision — an
  earlier report is never overwritten. The success banner shows the **full
  absolute path as a clickable link** (opens the PDF in the default viewer,
  `opener:allow-open-path`) plus a **"Reveal in Explorer"** button
  (`opener:allow-reveal-item-in-dir`); outside Tauri (browser preview) the
  export falls back to a classic download with an explanatory message.
- **Version bumped to `1.2.8`** (`package.json`, `package-lock.json`,
  `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, `src-tauri/tauri.conf.json`);
  FR/EN locales completed (`pdf.savedIn`, `pdf.open`, `pdf.reveal`,
  `pdf.downloaded`, `pdf.appVersion`, release-notes titles). New Rust
  dependency `base64 = "0.23"` (decoding) and 4 unit tests for
  `write_pdf_report` / `sanitize_pdf_file_name`.

### v1.2.7 — Persisted home-page pre-scan & faithful landscape PDF exports

- **Home-page pre-scan now persistent** — the folder-structure pre-scan
  results (previously memory-only) are stored in the new `prescan_reports`
  table (JSON snapshot, cascade-deleted with their session) and restored
  without recomputation: the latest pre-scan at startup, and the one linked
  to the selected session afterwards (a pre-scan is linked to a session when
  its `source_path` matches; otherwise it stays global and is used as
  fallback). New commands `get_latest_prescan` /
  `get_prescan_for_session`.
- **Faithful landscape PDF export per page** — a "PDF report (landscape)"
  button on each of the 4 pages (History, Audit, Diagnostics,
  Architecture) captures the *visible* content exactly as displayed
  (`html-to-image`, pixelRatio 2, interactive controls excluded) and
  paginates it into a landscape A4 `jsPDF` document with header
  (translated title + generation date), footer (app version) and page
  numbers; tall blocks are sliced vertically across pages. New dependencies
  `jspdf` / `html-to-image`.
- **Version bumped to `1.2.7`** (`package.json`, `package-lock.json`,
  `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, `src-tauri/tauri.conf.json`);
  FR/EN locales completed (`prescan.persisted`, `pdf.*`, release-notes titles).

### v1.2.6 — "Apply fixes" disabled & pastel page backgrounds

- **"Apply fixes" button left visible but disabled** — on the Audit page
  the button (`audit.applyRemediation`) now always renders `disabled`
  (greyed, `not-allowed` cursor) with the explanatory tooltip
  "Applying fixes is disabled in v1.2.6." (`audit.applyRemediationDisabled`,
  FR/EN). The backend command, confirmation modal and execution report
  are kept intact and unreachable — re-enabling later only takes removing
  the `disabled` attribute.
- **Pastel colours moved from blocks to page backgrounds** — the `<main>`
  background now follows the active tab (History soft sky blue `bg-sky-100`,
  Audit soft yellow `bg-amber-100`, Diagnostics water green `bg-emerald-100`,
  Architecture lavender violet `bg-violet-100`): the colour sits **behind**
  the content instead of tinting it. Content blocks are white/grey on every
  page: section cards `bg-white` / `border-neutral-200`, section titles
  neutral, KPI tiles `bg-neutral-50`, selected history row grey. The tab
  buttons and primary actions keep their accent colour as the page marker;
  semantic colours are unchanged (DLP/severity badges, charts, success and
  error banners).
- **Version bumped to `1.2.6`** (`package.json`, `package-lock.json`,
  `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, `src-tauri/tauri.conf.json`);
  FR/EN locales completed (`audit.applyRemediationDisabled`, release-notes
  titles).

### v1.2.5 — History-default navigation, locked tabs & pastel pages

- **History is now the default, exclusive tab** — on startup the app opens
  on the **History** page (`activeView` default `"history"`), which hosts
  everything that used to flood the common header: SMB/local scan launch,
  folder-structure pre-analysis (launch + results panel) and scan tracking.
- **One tab = one page** — Audit (SharePoint anomalies + DLP files +
  remediation Dry-Run/CSV/apply), Diagnostics & Recommendations and
  SharePoint target architecture each render **only their own panel**;
  nothing from the other pages is mounted or visible. The only element
  shared by all pages is the collapsible sticky banner (title, FR/EN
  selector, `?` release-notes button, tab bar and chevron).
- **Other tabs greyed out until a row is selected** — without a selected
  history row, the Audit / Diagnostics / Architecture buttons are
  `disabled` (greyed, `not-allowed` cursor, explanatory tooltip
  "Select a row in the history first." — `tabs.selectSessionFirst`); a
  guard effect forces the view back to History if the selection is later
  cleared (session deletion).
- **"Audit anomalies" renamed to "Audit"** (tab + panel title, FR/EN).
- **Pastel colour per page** — History sky blue, Audit soft amber/coral,
  Diagnostics water green, Architecture lavender violet: applied to the
  tab buttons (active/inactive states), section cards, headings, primary
  action buttons and the selected history row. (Since v1.2.6 the colours
  live on the page backgrounds instead, with white/grey blocks.)
- **Auto-switch to Audit after a scan** — a successful scan lands
  directly on the Audit page of the newly created session.
- **Version bumped to `1.2.5`** (`package.json`, `package-lock.json`,
  `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`,
  `src-tauri/tauri.conf.json`); FR/EN locales completed
  (`tabs.history`, `tabs.selectSessionFirst`, release-notes titles).

### v1.2.4 — Per-session report persistence & reload (all 3 tabs)

- **Reports now survive reopening** — the organizational diagnosis
  (`OrgDiagnosticReport`) and the target-projection summary
  (`ProjectionSummary`) were previously kept only in frontend memory, so their
  tabs emptied on restart or session reselect while "Audit anomalies"
  (SQLite-persisted) survived. Both snapshots are now stored per session in
  the new `session_reports` table (JSON + computation timestamp, cascade
  delete) and reloaded without any recomputation via `get_org_report` /
  `get_projection_summary` on session selection, start of scan and session
  deletion reset.
- **Legacy projection rebuild** — sessions projected before v1.2.4 (only
  `projected_*` rows in DB) get their summary rebuilt from those rows on first
  load, then cached as a snapshot. `archive_rot` rows rebuild into the
  `A_CLASSER` bucket; unknown historical actions are ignored.
- **Calculation timestamps shown** — both panels display the persisted
  `generated_at` ("Computed on …", FR/EN) so a reloaded report is never
  mistaken for a fresh computation.
- **No cross-session leak** — the projection summary is now cleared together
  with the diagnosis on session change/deletion, with an anti-race guard so a
  late response from a previous session can never overwrite the current one.
- **Version bumped to `1.2.4`** (`package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/Cargo.lock`, `src-tauri/tauri.conf.json`); FR/EN locales completed
  (`org.generatedAt`, `projection.generatedAt`).

### v1.2.3 — Projection freeze fix, animated progress, editable pole matrix

- **Freeze on second projection run fixed** — the DB lock is no longer held
  during the whole computation: `run_target_projection` now loads the input
  under a brief lock, computes classification and deduplication **outside**
  any lock, then persists in 500-file transactional batches, each under a
  brief lock. The organisational diagnosis received the same treatment
  (`load_org_input` / `analyze_org_input`).
- **Visible progress during projection** — new `projection-progress` events
  relayed from the backend (mpsc channel + forwarder thread) drive a spinner,
  a step label (classifying / deduplicating / persisting / done), an animated
  bar and a file counter in the SharePoint target panel, following the same
  pattern as the organisational diagnosis. Progress is monotonic and reaches
  `done` only on success.
- **Pole matrix editable during computation** — matrix controls are no longer
  disabled while a projection runs; changes made mid-run are applied on the
  next projection run (the projection input is loaded once at start).
- **Faster, lighter deduplication** — two-pass grouping by `(size, folded
  name)`: SHA-256 is streamed in 64 KB chunks and computed only for
  multi-occurrence candidates up to 100 MB; unique candidates never touch
  the disk. Persistence uses one SQLite transaction per 500-file batch
  instead of one autocommit per file.
- **Version bumped to `1.2.3`** (`package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/tauri.conf.json`); FR/EN locales completed (`projectionProgress.*`).

### v1.2.2 — Folder pre-scan, immediate stop, single lock & 3 tabs

- **Structure pre-scan (folders only)** — new "Structure pre-scan (Folders)"
  button next to scan launch (`structure_prescan.rs`, no session created in
  the database): directory-only traversal and immediate summary (total
  folders, dormant ≥ 5 years unmodified, old ≥ 3 years, deep trees
  `depth ≥ 5`, catchall folders by base name — Divers, Vrac, À trier,
  Nouveau dossier, Sauvegarde, Archives, Old — and potential duplicates by
  case/accent-folded name, root included at depth 0). Real modification
  dates (`modified_at`) and direct subfolder count (`direct_dir_count`).
  Dedicated unit tests.
- **Immediate stop of a running scan** — the "Cancel" button in the launch
  form is gone; a red "Stop — Stop the running scan" button appears in
  "Scan tracking" during the SMB scan **and** during the pre-scan
  (cooperative cancellation checked at every entry, shared `cancel_scan`
  flag / `cancel_active_scan` command). Previous session history remains
  intact after a stop.
- **Single lock for heavy operations** — RAII guard (`OperationGuard`) on
  the backend: only one heavy operation at a time (SMB scan, pre-scan, ROT
  diagnosis, target projection, correction application), released on every
  exit path (success, error, cancellation). State reported to the frontend
  by polling `is_any_task_running` (1 s): launch buttons disabled during an
  operation, and **trash disabled** for active sessions (`scanning` /
  `auditing` / `migrating`), with equivalent backend protection in
  `delete_session` (statuses `running` / `in_progress` / `scanning` /
  `auditing` / `remediating`).
- **3-tab navigation** — "Audit anomalies" / "Diagnosis & Recommendations"
  (ROT) / "SharePoint target architecture" (projection, editable
  classification matrix and target CSV export, introduced in v1.2.1 then
  split from the diagnosis tab).
- **Sticky header fixed** — collapsed via the chevron, the title, the FR/EN
  selector and the "?" Release notes button always remain visible; only the
  collapsible content (navigation, launch, tracking) hides.
- **Version bumped to `1.2.2`** (`package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/tauri.conf.json`); FR/EN translations completed
  (`prescan.*`, `scan.stop`, `tabs.projection`, `sessions.deleteActive`).

### v1.2.0 — Resilience, ergonomics, guidance & visualisations

- **Startup resilience** — transactional `recover_interrupted_sessions`
  routine run in the Tauri `setup`: sessions stuck on a running status
  (`running`, `in_progress`, `scanning`, `auditing`, `migrating`,
  `remediating`) — network outage, abrupt shutdown or crash — are **fully
  purged** (`remediation_log`, `audit_issues`, `scanned_files`, then
  `sessions`) to guarantee a healthy SQLite database with no partial data.
  Recovery is logged and reported to the frontend via `get_recovery_info`
  (dismissible banner). Dedicated unit tests (deletion of a `running`
  session, finished sessions kept, idempotence).
- **Session deletion from History** — transactional cascading IPC command
  `delete_session(session_id)`, per-row trash button with confirmation,
  automatic refresh and selection reset if the deleted session was active.
- **Sticky header** — top banner `sticky top-0 z-30 bg-white/95 backdrop-blur`
  grouping the title, **FR / EN** selector, **`?` Release notes** button,
  launch block and "Scan tracking"; content below (History, audit,
  remediation, diagnosis) scrolls cleanly underneath. Command
  `get_release_notes()` reading this `README.md` embedded via `include_str!`;
  the modal displays the release notes in a structured way.
- **Two distinct full-page tabs** — "Compliance audit & Remediation"
  (SharePoint anomalies, sensitive DLP files, Dry-Run simulation, CSV export,
  correction application) and "Diagnosis & Recommendations" (ROT KPIs, depth,
  catchall folders, root branches, recommendations).
- **Real-time activity indicator for the organisational analysis** — Tauri
  `org-analysis-progress` events emitted from `org_analyzer.rs` (current step:
  ROT metrics, SHA-256 duplicate verification, depth, recommendations;
  percentage and file counter); animated progress bar + spinner + dynamic
  label on the frontend.
- **Generalised educational help tooltips** — reusable `HelpTooltip`
  component (tooltip clamped to the viewport) and FR/EN texts on: ROT
  (Redundant / Obsolete / Trivial and recoverable volume), sensitivity
  `R` / `C` (Restricted NIR/health, Confidential IBAN/payroll/HR), useful vs
  raw volume, tree depth (≥ 5 levels), catchall folders, SharePoint audit
  statuses (`Ready`, `NameCorrected`, `PathTooLong`, `Blocked`) and
  remediation modes (sanitised copy vs in-place rename).
- **Enriched "Diagnosis" visualisations** (pure CSS, no dependency): stacked
  volume gauge (useful / duplicates / obsolete > 5 years / trivial),
  horizontal chart of the Top 10 root branches (volume in GB, colour code by
  presence of R/C sensitive data) and GDPR sensitivity breakdown Public /
  Internal / Confidential / Restricted (files and %). The report now exposes
  `public_files` / `internal_files`.
- **Version bumped to `1.2.0`** (`package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/tauri.conf.json`).
- **Validation**: `cargo clippy --manifest-path src-tauri/Cargo.toml
  --all-targets -- -D warnings`, `cargo test` (**44 tests** passing) and
  `npm run build`.

### v1.1.1 — Strict SharePoint Online alignment & UI ergonomics

- **Strict alignment of modern SharePoint Online rules** with the official
  Microsoft list: only the 9 characters `" * : < > ? / \ |` are blocking;
  `&`, `#`, `%`, `{`, `}` are natively allowed and kept by the remediator.
  Detection of control characters (`U+XXXX`), leading/trailing spaces/dots
  (`Warning` / `NameCorrected`) and extended reserved names (`COM0`/`LPT0`
  included, stem before extension taken into account).
- **UI ergonomics**: window maximised by default, independent pagination on
  the audit and DLP tables (50 / 100 / 250 / 500 rows per page), readable
  75-character path truncation (`break-words`, full path on hover).
- **Validation**: `cargo clippy --all-targets -- -D warnings` with no
  warnings and **35 passing unit tests** (`cargo test`), including
  `Marché & Contrat_2026.pdf` accepted without error and blocking of
  `*`, `:`, `<`, `>`, `?`, `|`, `"`.

### v1.1.0 (local DLP/GDPR)

- New offline `dlp_scanner` module (NIR + health = `restricted`;
  IBAN/BIC + HR/payroll = `confidential`), 8 unit tests.
- `sensitivity_level`/`sensitivity_reasons` columns on `scanned_files`
  (safe `ALTER TABLE` migration), `update_file_sensitivity` helper,
  `list_sensitive_files` command, fields surfaced in anomalies and CSV.
- UI: sensitivity badge (red/amber), "sensitive files" counter, per-session
  DLP section; FR/EN translations.
- Version bumped to **`1.1.0`** (`package.json`, `Cargo.toml`, `tauri.conf.json`).

### v1.0.0 (Batch 3 — finalisation)

- CSV export of the audit report / remediation plan
  (`export_audit_csv`, UTF-8+BOM, Excel).
- Secure execution of compliant renames/copies (`apply_remediation`,
  copy / in-place rename modes, `remediation_log` logging, per-file error
  handling, anti-overwrite).
- "Export to CSV" and "Apply corrections" actions (explicit confirmation +
  report) in the interface, translated FR/EN.
- Unit tests: CSV export (BOM, header, escaping, session/write errors) and
  copy/rename application on temporary directories (anti-overwrite, per-file
  error, log).
- Project version bumped to **`1.0.0`** (`package.json`,
  `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`).

### Earlier scope carried over into v1.0.0

- **Batch 1** — Tauri v2 foundation, bilingual UI, SMB scanner, per-segment
  SharePoint audit, SQLite persistence, scan/session/anomaly IPC commands.
- **Batch 2** — remediation engine and Dry-Run simulation
  (`preview_remediation`): sanitisation, 400-character truncation, collision
  resolution.

## Known limitations

- PDF, Word and Excel contents are not read: these files are assessed from their
  name and folder only.
- Access rights are not analysed.
- "Old" only means unchanged for 5 years: retention periods are not managed.
