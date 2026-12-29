# NexusMigration — v2.1.1

**NexusMigration** (by SYNÍR Studio) is a Windows desktop application
(Tauri v2 · Rust · React 19 · TypeScript) dedicated to **auditing SMB file
shares** and **preparing migration to Microsoft SharePoint Online**, following
the "Audit before Transfer" philosophy of the spec (`CDC.md`): no file is
pushed to SharePoint without having been analysed first, verified against
Microsoft 365 technical constraints, and corrected/validated via a
pre-check stage.

> v1.0.0 delivers the scope **SMB/local scan → SharePoint audit → rename
> simulation (Dry-Run) → secure application → CSV export**. The actual
> transfer to SharePoint (Entra ID / Microsoft Graph, later spec batches) is
> voluntarily **not** included in this version.

## Delivered features

- **DLP / GDPR 100% local** (`dlp_scanner.rs`, dependency `regex = "1"`) —
  classification of each file during the scan, with no network call:
  `relative_path` + 64 KB sample for light texts
  (`.txt/.csv/.md/.xml/.json/.log` ≤ 512 KB). Levels
  `public/internal/confidential/restricted` (highest priority wins).
  Whole-word matching, whatever the accents and separators (`arret_maladie`,
  `Arrêt-maladie`); UTF-8, UTF-16 and ANSI texts. **PDF, Word and Excel contents
  are not read**: those files are assessed from their name and folder only.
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
- **SharePoint audit per segment** — each item is checked segment by
  segment (folders + file) against the official modern SharePoint Online rules:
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
- **Rename simulation with collision resolution (Dry-Run)** — automatic
  cleanup: the 9 forbidden SharePoint Online characters and control
  characters are replaced by `_` (`&`, `#`, `%`, `{`, `}` are kept),
  leading spaces and trailing spaces/dots are trimmed, reserved names are
  prefixed with `_`, truncation to 340 characters preserves the extension and
  the folders, and `_1`, `_2`, … suffixes resolve collisions, including with
  files that are already compliant (case-insensitive comparison). Literal
  `RenameRule` rules applied in `priority, id` order (regex rules are ignored
  for lack of a `regex` dependency in v1).
- **Secure application of corrections** (disabled in the interface since v1.2.6) — two modes, always after explicit
  confirmation in the interface:
  - **Sanitised copy** of the items to fix, dates preserved, to a target directory;
  - **In-place rename**, contents first and folders last.

  No silent overwrite: an existing destination (or one already planned in
  the batch) is rejected immediately, missing sources and directory
  traversals (`..`) are rejected, and every attempt — success or failure —
  is **logged in the database** (`remediation_log`) with a per-file report
  (applied / skipped / failed) shown to the user. An error on one file never
  interrupts the batch.
- **CSV export of the audit report and remediation plan** — command
  `export_audit_csv(session_id, output_path)`, columns
  `relative_path,proposed_path,audit_status,issue_type,severity,message`,
  **UTF-8 with BOM** (Excel compatibility) and RFC 4180 field escaping
  (commas, quotes, line breaks).

## Interface

- Bilingual **FR / EN** via `i18next` (`src/locales/fr.json`, `en.json`),
  French by default, no hard-coded strings in components.
- **UI ergonomics (v1.1.1)** — window opened **maximised by default**
  (`maximized: true` in `tauri.conf.json`); **independent pagination** on
  the audit table and DLP table (50 / 100 / 250 / 500 rows per page, 100 by
  default, per-table page and size); long paths **middle-truncated to 75
  characters** (`truncateMiddle`, full path on hover via the `title`
  attribute) with soft wrapping (`break-words`) on affected cells.
- Sections: SMB/local source + scan tracking, session history (SQLite),
  audit anomalies, correction simulation, CSV export and correction
  application with confirmation modal and detailed execution report.
- **4 exclusive tabs = 4 pages (v1.2.5)** — **History** (default page:
  scan launch, folder pre-analysis, scan tracking and session history),
  **Audit** (SharePoint anomalies + DLP sensitive files, correction
  Dry-Run, CSV export and application), **Diagnostics &
  Recommendations** (organisational ROT report) and **SharePoint target
  architecture** (pole projection). Each tab renders only its own page;
  the collapsible sticky banner (title, FR/EN selector, `?` release-notes
  button, tab bar) is the only element common to all pages. The Audit /
  Diagnostics / Architecture tabs stay **greyed out** (`disabled`,
  explanatory `title` tooltip) until a history row is selected — and the
  app falls back to History if the selection disappears (e.g. session
  deletion). A successful scan automatically switches to the Audit page
  of the new session. Since v1.2.6 each page carries its **pastel colour
  as the page background** (History soft sky blue, Audit soft yellow,
  Diagnostics water green, Architecture lavender violet) behind
  **white/grey content blocks**; the tab buttons and primary actions keep
  their matching accent colour. In the Audit page the **"Apply fixes"
  button stays visible but disabled** (v1.2.6). Since v1.2.7 each page can
  be exported as a **faithful landscape A4 PDF report** (`pdf.*` button) and
  the home-page **pre-scan result survives restarts** like the other pages.
  Since v1.2.8 the generated PDF is **saved explicitly in the user's Downloads
  folder** (backend command `save_pdf_report`, timestamped file name) and the
  success banner shows the **full path as a clickable link** (open in the
  default viewer) plus a "Reveal in Explorer" button.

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

To publish a release: bump the version, commit, then push a `v<version>` tag.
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
`classification_rules`, `session_reports`, `prescan_reports`.

## License

[GNU AGPL-3.0](LICENSE).

## Release notes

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

## Known limitations (v1.0.0)

- No SharePoint transfer yet (Entra ID / Graph API): the application
  prepares and sanitises files locally for a later migration.
- Regex `RenameRule` rules are ignored (only literal rules are applied);
  the Source → SharePoint mapping screen is still to come.
- Segment sanitisation does not replace the `?` / `\` characters at the
  Windows filesystem level (impossible to create on disk): they are treated
  as separators/forbidden by the audit and rebuilt segment by segment at
  execution time.
