import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import type {
  ApplyRemediationReport,
  AuditIssue,
  OrgDiagnosticReport,
  RemediationMode,
  ScannedFile,
  SensitivityLevel,
  Session,
} from "./types/migration";

/** Payload de l'événement `scan-progress` (`ScanProgressPayload` Rust, lib.rs). */
interface ScanProgressPayload {
  session_id: number;
  current_path: string;
  files_scanned: number;
  dirs_scanned: number;
  total_size_bytes: number;
  errors: number;
  issues_found: number;
  sensitive_files_found: number;
  finished: boolean;
}

type ScanState = "idle" | "running" | "finished";

function toErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes} B`;
  const units = ["Kio", "Mio", "Gio", "Tio"];
  let value = bytes;
  let unit = "B";
  for (const next of units) {
    value /= 1024;
    unit = next;
    if (value < 1024) break;
  }
  return `${value.toFixed(2)} ${unit}`;
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

/**
 * Tronque un chemin au milieu de chaîne au-delà de 75 caractères :
 * environ 32 caractères au début (dossier racine) + `…` + 42 caractères à la
 * fin (nom complet du fichier et son extension), afin que le document
 * concerné reste toujours identifiable. Le chemin complet reste accessible
 * via l'attribut `title` au survol.
 */
function truncateMiddle(path: string, maxLength = 75): string {
  if (path.length <= maxLength) return path;
  const ellipsis = "…";
  const startLength = 32;
  const endLength = 42;
  return `${path.slice(0, startLength)}${ellipsis}${path.slice(-endLength)}`;
}

const PAGE_SIZE_OPTIONS = [50, 100, 250, 500] as const;

interface PaginationBarProps {
  page: number;
  totalPages: number;
  pageSize: number;
  totalItems: number;
  from: number;
  to: number;
  pageSizeId: string;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
}

function PaginationBar({
  page,
  totalPages,
  pageSize,
  totalItems,
  from,
  to,
  pageSizeId,
  onPageChange,
  onPageSizeChange,
}: PaginationBarProps) {
  const { t } = useTranslation();
  const buttonClass =
    "rounded-lg border border-neutral-300 px-3 py-1.5 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50";
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-neutral-200 px-2 py-3 text-sm text-neutral-600">
      <label htmlFor={pageSizeId} className="flex items-center gap-2">
        {t("pagination.rowsPerPage")}
        <select
          id={pageSizeId}
          value={pageSize}
          onChange={(e) => onPageSizeChange(Number(e.currentTarget.value))}
          className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500"
        >
          {PAGE_SIZE_OPTIONS.map((size) => (
            <option key={size} value={size}>
              {size}
            </option>
          ))}
        </select>
      </label>
      <span>
        {t("pagination.showing", {
          from: from.toLocaleString(),
          to: to.toLocaleString(),
          total: totalItems.toLocaleString(),
        })}
      </span>
      <span>
        {t("pagination.page", {
          current: page.toLocaleString(),
          total: totalPages.toLocaleString(),
        })}
      </span>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => onPageChange(1)}
          disabled={page <= 1}
          className={buttonClass}
        >
          {t("pagination.first")}
        </button>
        <button
          type="button"
          onClick={() => onPageChange(page - 1)}
          disabled={page <= 1}
          className={buttonClass}
        >
          {t("pagination.previous")}
        </button>
        <button
          type="button"
          onClick={() => onPageChange(page + 1)}
          disabled={page >= totalPages}
          className={buttonClass}
        >
          {t("pagination.next")}
        </button>
        <button
          type="button"
          onClick={() => onPageChange(totalPages)}
          disabled={page >= totalPages}
          className={buttonClass}
        >
          {t("pagination.last")}
        </button>
      </div>
    </div>
  );
}

function App() {
  const { t } = useTranslation();
  const [sourcePath, setSourcePath] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [scanState, setScanState] = useState<ScanState>("idle");
  const [progress, setProgress] = useState<ScanProgressPayload | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<number | null>(null);
  const [issues, setIssues] = useState<AuditIssue[]>([]);
  const [sensitiveFiles, setSensitiveFiles] = useState<ScannedFile[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);
  const [loadingIssues, setLoadingIssues] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exportCsvPath, setExportCsvPath] = useState("");
  const [exportSuccess, setExportSuccess] = useState<string | null>(null);
  const [applyMode, setApplyMode] = useState<RemediationMode>("copy");
  const [applyTargetDir, setApplyTargetDir] = useState("");
  const [confirmApplyOpen, setConfirmApplyOpen] = useState(false);
  const [isApplying, setIsApplying] = useState(false);
  const [applyReport, setApplyReport] = useState<ApplyRemediationReport | null>(null);
  const [issuesPage, setIssuesPage] = useState(1);
  const [issuesPageSize, setIssuesPageSize] = useState(100);
  const [dlpPage, setDlpPage] = useState(1);
  const [dlpPageSize, setDlpPageSize] = useState(100);
  const [orgReport, setOrgReport] = useState<OrgDiagnosticReport | null>(null);
  const [orgLoading, setOrgLoading] = useState(false);
  const [orgExportPath, setOrgExportPath] = useState("");
  const [orgExportSuccess, setOrgExportSuccess] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<"audit" | "org">("audit");
  const scanningRef = useRef(false);
  const lastProgressRef = useRef<ScanProgressPayload | null>(null);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      const data = await invoke<Session[]>("list_sessions");
      setSessions(data);
      setError(null);
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  const loadSensitiveFiles = useCallback(async (sessionId: number) => {
    try {
      const data = await invoke<ScannedFile[]>("list_sensitive_files", { sessionId: String(sessionId) });
      setSensitiveFiles(data);
    } catch { setSensitiveFiles([]); }
  }, []);

  const loadAuditIssues = useCallback(async (sessionId: number) => {
    setLoadingIssues(true);
    try {
      const data = await invoke<AuditIssue[]>("get_audit_issues", {
        sessionId: String(sessionId),
      });
      setIssues(data);
    } catch (e) {
      setError(toErrorMessage(e));
      setIssues([]);
    } finally {
      setLoadingIssues(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let cancelled = false;
    listen<ScanProgressPayload>("scan-progress", (event) => {
      const payload = event.payload;
      if (!scanningRef.current && !payload.finished) return;
      if (payload.finished) {
        const last = lastProgressRef.current;
        // Rust émet désormais les compteurs réels dans le payload final ;
        // on ne conserve l’ancien payload que pour `current_path` si besoin.
        setProgress(last ? { ...payload, current_path: last.current_path, finished: true } : payload);
        setScanState("finished");
        void loadSessions();
        return;
      }
      lastProgressRef.current = payload;
      setProgress(payload);
      setScanState("running");
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch((e: unknown) => setError(toErrorMessage(e)));
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [loadSessions]);
  // Réinitialisation à la page 1 dès qu'on change de session.
  useEffect(() => {
    setIssuesPage(1);
    setDlpPage(1);
  }, [selectedSessionId]);

  // Réinitialisation à la page 1 dès qu'on change la taille de page.
  const handleIssuesPageSizeChange = (size: number) => {
    setIssuesPageSize(size);
    setIssuesPage(1);
  };

  const handleDlpPageSizeChange = (size: number) => {
    setDlpPageSize(size);
    setDlpPage(1);
  };

  async function handleStartScan() {
    const path = sourcePath.trim();
    if (!path) {
      setFormError(t("scan.sourceRequired"));
      return;
    }
    setFormError(null);
    setError(null);
    setIssues([]);
    lastProgressRef.current = null;
    setProgress(null);
    setScanState("running");
    setIsScanning(true);
    scanningRef.current = true;
    try {
      const sessionId = await invoke<number>("start_scan", { sourcePath: path });
      setSelectedSessionId(sessionId);
      await loadSessions();
      await loadAuditIssues(sessionId); void loadSensitiveFiles(sessionId);
    } catch (e) {
      setError(toErrorMessage(e));
      setScanState("finished");
      await loadSessions();
    } finally {
      setIsScanning(false);
      scanningRef.current = false;
    }
  }

  async function handleCancelScan() {
    try {
      await invoke("cancel_scan");
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  async function handleSelectSession(sessionId: number) {
    setSelectedSessionId(sessionId);
    setIssues([]);
    await loadAuditIssues(sessionId); void loadSensitiveFiles(sessionId);
  }

  async function handlePreviewRemediation() {
    if (selectedSessionId === null) return;
    setError(null);
    try {
      const data = await invoke<AuditIssue[]>("preview_remediation", {
        sessionId: String(selectedSessionId),
      });
      setIssues(data);
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  async function handleAnalyzeOrganization() {
    if (selectedSessionId === null) return;
    setOrgReport(null); setOrgLoading(true); setOrgExportSuccess(null); setError(null);
    try {
      const data = await invoke<OrgDiagnosticReport>("analyze_organization", { sessionId: String(selectedSessionId) });
      setOrgReport(data);
    } catch (e) { setError(toErrorMessage(e)); }
    finally { setOrgLoading(false); }
  }

  function handleExportOrg() {
    if (!orgReport) return;
    const path = orgExportPath.trim();
    if (!path) { setFormError(t("org.exportPathRequired")); return; }
    const isMd = path.toLowerCase().endsWith(".md") || path.toLowerCase().endsWith(".markdown");
    const content = isMd
      ? [`# ${t("org.title")}`, "", `- ${t("org.kpiUsefulTitle")}: ${formatBytes(orgReport.useful_size_bytes)} / ${formatBytes(orgReport.total_size_bytes)}`, `- ROT: ${formatBytes(orgReport.rot.reclaimable_bytes)} (${orgReport.rot_percent.toFixed(1)} %)`, `- Depth max: ${orgReport.max_depth} · deep ≥5: ${orgReport.deep_files}`, `- DLP: ${orgReport.restricted_files}R / ${orgReport.confidential_files}C`, "", ...orgReport.recommendations.map((r) => `- [${r.priority}] ${r.title} — ${r.finding}`)].join("\n")
      : JSON.stringify(orgReport, null, 2);
    const blob = new Blob([content], { type: isMd ? "text/markdown" : "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = path.split(/[\\/]/).pop() ?? "diagnostic.json"; a.click();
    URL.revokeObjectURL(url);
    setOrgExportSuccess(t("org.exportDone", { path }));
  }

  async function handleExportCsv() {
    if (selectedSessionId === null) return;
    const path = exportCsvPath.trim();
    if (!path) {
      setFormError(t("audit.exportCsvPathRequired"));
      return;
    }
    setExportSuccess(null);
    setError(null);
    try {
      const count = await invoke<number>("export_audit_csv", {
        sessionId: String(selectedSessionId),
        outputPath: path,
      });
      setExportSuccess(t("audit.exportCsvSuccess", { count, path }));
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  async function handleConfirmApply() {
    if (selectedSessionId === null) return;
    setConfirmApplyOpen(false);
    setError(null);
    setIsApplying(true);
    try {
      const report = await invoke<ApplyRemediationReport>("apply_remediation", {
        sessionId: String(selectedSessionId),
        mode: applyMode,
        targetDir: applyMode === "copy" ? applyTargetDir.trim() || null : null,
      });
      setApplyReport(report);
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setIsApplying(false);
    }
  }

  const progressStatusKey =
    scanState === "running"
      ? "progress.running"
      : scanState === "finished"
        ? "progress.finished"
        : "progress.idle";

  const sensitivityClass: Record<SensitivityLevel, string> = {
    public: "bg-emerald-100 text-emerald-800",
    internal: "bg-neutral-100 text-neutral-700",
    confidential: "bg-amber-100 text-amber-800",
    restricted: "bg-red-100 text-red-800",
  };
  const sensitivityBadge = (level: SensitivityLevel) => (
    <span className={`whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${sensitivityClass[level]}`}>
      {t(`dlp.${level}`, { defaultValue: level })}
    </span>
  );

  const severityClass: Record<AuditIssue["severity"], string> = {
    info: "bg-sky-100 text-sky-800",
    warning: "bg-amber-100 text-amber-800",
    error: "bg-orange-100 text-orange-800",
    critical: "bg-red-100 text-red-800",
  };

  const issuesTotalPages = Math.max(1, Math.ceil(issues.length / issuesPageSize));
  const clampedIssuesPage = Math.min(issuesPage, issuesTotalPages);
  const paginatedIssues = issues.slice(
    (clampedIssuesPage - 1) * issuesPageSize,
    clampedIssuesPage * issuesPageSize,
  );

  const dlpTotalPages = Math.max(1, Math.ceil(sensitiveFiles.length / dlpPageSize));
  const clampedDlpPage = Math.min(dlpPage, dlpTotalPages);
  const paginatedSensitiveFiles = sensitiveFiles.slice(
    (clampedDlpPage - 1) * dlpPageSize,
    clampedDlpPage * dlpPageSize,
  );

  return (
    <main className="min-h-screen bg-neutral-50 text-neutral-900">
      <div className="w-full space-y-6 px-6 py-6">
        <header>
          <h1 className="text-2xl font-semibold">{t("app.title")}</h1>
          <p className="mt-1 text-sm text-neutral-500">{t("app.subtitle")}</p>
          <nav className="mt-4 flex gap-2" aria-label={t("org.title")}>
            <button type="button" onClick={() => setActiveView("audit")} className={`rounded-lg px-3 py-1.5 text-sm font-medium ${activeView === "audit" ? "bg-neutral-900 text-white" : "border border-neutral-300 hover:bg-neutral-100"}`}>{t("audit.title")}</button>
            <button type="button" onClick={() => setActiveView("org")} className={`rounded-lg px-3 py-1.5 text-sm font-medium ${activeView === "org" ? "bg-neutral-900 text-white" : "border border-neutral-300 hover:bg-neutral-100"}`}>{t("org.title")}</button>
          </nav>
        </header>
        <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleStartScan();
            }}
          >
            <label htmlFor="source-path" className="mb-2 block text-sm font-medium">
              {t("scan.sourceLabel")}
            </label>
            <div className="flex flex-wrap gap-2">
              <input
                id="source-path"
                type="text"
                value={sourcePath}
                onChange={(e) => setSourcePath(e.currentTarget.value)}
                placeholder={t("scan.sourcePlaceholder")}
                disabled={isScanning}
                className="min-w-64 flex-1 rounded-lg border border-neutral-300 px-3 py-2 text-sm outline-none focus:border-neutral-500 disabled:bg-neutral-100"
              />
              <button
                type="submit"
                disabled={isScanning}
                className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white hover:bg-neutral-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("scan.start")}
              </button>
              <button
                type="button"
                onClick={() => void handleCancelScan()}
                disabled={!isScanning}
                className="rounded-lg border border-neutral-300 px-4 py-2 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("scan.cancel")}
              </button>
            </div>
          </form>
          {formError ? <p className="mt-2 text-sm text-red-600">{formError}</p> : null}
          {error ? (
            <p className="mt-3 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>
          ) : null}
        </section>
        <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <h2 className="text-base font-semibold">{t("progress.title")}</h2>
          <p className="mt-1 text-sm text-neutral-500">{t(progressStatusKey)}</p>
          <dl className="mt-4 grid grid-cols-2 gap-3 text-sm md:grid-cols-6">
            <div>
              <dt className="text-neutral-500">{t("progress.files")}</dt>
              <dd className="mt-0.5 font-semibold">{progress?.files_scanned ?? 0}</dd>
            </div>
            <div>
              <dt className="text-neutral-500">{t("progress.dirs")}</dt>
              <dd className="mt-0.5 font-semibold">{progress?.dirs_scanned ?? 0}</dd>
            </div>
            <div>
              <dt className="text-neutral-500">{t("progress.volume")}</dt>
              <dd className="mt-0.5 font-semibold">{formatBytes(progress?.total_size_bytes ?? 0)}</dd>
            </div>
            <div>
              <dt className="text-neutral-500">{t("progress.errors")}</dt>
              <dd className="mt-0.5 font-semibold">{progress?.errors ?? 0}</dd>
            </div>
            <div>
              <dt className="text-neutral-500">{t("progress.issues")}</dt>
              <dd className="mt-0.5 font-semibold">{progress?.issues_found ?? 0}</dd>
            </div>
            <div>
              <dt className="text-neutral-500">{t("progress.sensitive")}</dt>
              <dd className="mt-0.5 font-semibold text-red-700">{progress?.sensitive_files_found ?? sensitiveFiles.length}</dd>
            </div>
          </dl>
          {progress?.current_path ? (
            <p className="mt-3 truncate text-xs text-neutral-500" title={progress.current_path}>
              {t("progress.currentPath")} : {progress.current_path}
            </p>
          ) : null}
        </section>
        <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold">{t("sessions.title")}</h2>
            <button
              type="button"
              onClick={() => void loadSessions()}
              disabled={loadingSessions}
              className="rounded-lg border border-neutral-300 px-3 py-1.5 text-sm hover:bg-neutral-100 disabled:opacity-50"
            >
              {t("sessions.refresh")}
            </button>
          </div>
          {loadingSessions ? (
            <p className="mt-3 text-sm text-neutral-500">{t("common.loading")}</p>
          ) : sessions.length === 0 ? (
            <p className="mt-3 text-sm text-neutral-500">{t("sessions.empty")}</p>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-neutral-200 text-neutral-500">
                    <th className="px-2 py-2 font-medium">{t("sessions.source")}</th>
                    <th className="px-2 py-2 font-medium">{t("sessions.status")}</th>
                    <th className="px-2 py-2 font-medium">{t("sessions.created")}</th>
                    <th className="px-2 py-2 font-medium">{t("sessions.files")}</th>
                    <th className="px-2 py-2 font-medium">{t("sessions.size")}</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((session) => (
                    <tr
                      key={session.id}
                      onClick={() => void handleSelectSession(session.id)}
                      className={`cursor-pointer border-b border-neutral-100 hover:bg-neutral-50 ${
                        selectedSessionId === session.id ? "bg-neutral-100" : ""
                      }`}
                    >
                      <td className="max-w-72 truncate px-2 py-2" title={session.source_path}>
                        {session.source_path}
                      </td>
                      <td className="px-2 py-2">{t(`status.${session.status}`, { defaultValue: session.status })}</td>
                      <td className="px-2 py-2">{formatDate(session.created_at)}</td>
                      <td className="px-2 py-2">{session.scanned_files}</td>
                      <td className="px-2 py-2">{formatBytes(session.scanned_size_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold">{t("audit.title")}</h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handlePreviewRemediation()}
                disabled={selectedSessionId === null || loadingIssues}
                className="rounded-lg bg-neutral-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-neutral-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("audit.previewRemediation")}
              </button>
              <button
                type="button"
                onClick={() => {
                  setExportSuccess(null);
                  void handleExportCsv();
                }}
                disabled={selectedSessionId === null || isApplying}
                className="rounded-lg border border-neutral-300 bg-white px-4 py-1.5 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("audit.exportCsv")}
              </button>
              <button
                type="button"
                onClick={() => setConfirmApplyOpen(true)}
                disabled={selectedSessionId === null || isApplying}
                className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-1.5 text-sm font-medium text-amber-900 hover:bg-amber-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("audit.applyRemediation")}
              </button>
            </div>
          </div>
          <div className="mt-4 grid gap-3 md:grid-cols-3">
            <div>
              <label htmlFor="export-csv-path" className="mb-1 block text-sm text-neutral-600">
                {t("audit.exportCsvPathLabel")}
              </label>
              <input
                id="export-csv-path"
                type="text"
                value={exportCsvPath}
                onChange={(e) => setExportCsvPath(e.currentTarget.value)}
                placeholder={t("audit.exportCsvPathPlaceholder")}
                disabled={selectedSessionId === null}
                className="w-full rounded-lg border border-neutral-300 px-3 py-1.5 text-sm outline-none focus:border-neutral-500 disabled:bg-neutral-100"
              />
            </div>
            <div>
              <label htmlFor="apply-mode" className="mb-1 block text-sm text-neutral-600">
                {t("audit.applyModeLabel")}
              </label>
              <select
                id="apply-mode"
                value={applyMode}
                onChange={(e) => setApplyMode(e.currentTarget.value as RemediationMode)}
                disabled={selectedSessionId === null || isApplying}
                className="w-full rounded-lg border border-neutral-300 px-3 py-1.5 text-sm outline-none focus:border-neutral-500 disabled:bg-neutral-100"
              >
                <option value="copy">{t("audit.applyModeCopy")}</option>
                <option value="rename_in_place">{t("audit.applyModeRename")}</option>
              </select>
            </div>
            <div>
              <label htmlFor="apply-target" className="mb-1 block text-sm text-neutral-600">
                {t("audit.applyTargetLabel")}
              </label>
              <input
                id="apply-target"
                type="text"
                value={applyTargetDir}
                onChange={(e) => setApplyTargetDir(e.currentTarget.value)}
                placeholder={t("audit.applyTargetPlaceholder")}
                disabled={selectedSessionId === null || applyMode !== "copy" || isApplying}
                className="w-full rounded-lg border border-neutral-300 px-3 py-1.5 text-sm outline-none focus:border-neutral-500 disabled:bg-neutral-100"
              />
            </div>
          </div>
          {exportSuccess ? (
            <p className="mt-3 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700">
              {exportSuccess}
            </p>
          ) : null}
          {applyReport ? (
            <div className="mt-4 rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <h3 className="text-sm font-semibold">{t("audit.applyResultTitle")}</h3>
              <p className="mt-1 text-sm text-neutral-600">
                {t("audit.applyResultApplied")} : {applyReport.applied_count} ·{" "}
                {t("audit.applyResultSkipped")} : {applyReport.skipped_count} ·{" "}
                {t("audit.applyResultFailed")} : {applyReport.failed_count}
              </p>
              {applyReport.outcomes.length > 0 ? (
                <ul className="mt-2 max-h-48 space-y-1 overflow-y-auto text-xs text-neutral-700">
                  {applyReport.outcomes.map((outcome) => (
                    <li key={outcome.file_id} className="flex flex-wrap gap-x-2">
                      <span className="font-medium">
                        {outcome.status === "applied"
                          ? t("audit.applyResultStatusApplied")
                          : outcome.status === "skipped"
                            ? t("audit.applyResultStatusSkipped")
                            : t("audit.applyResultStatusFailed")}
                      </span>
                      <span title={outcome.destination_path ?? outcome.proposed_path ?? outcome.relative_path}>
                        {outcome.relative_path}
                        {outcome.proposed_path && outcome.proposed_path !== outcome.relative_path
                          ? ` → ${outcome.proposed_path}`
                          : ""}
                      </span>
                      {outcome.message ? <span className="text-neutral-500">({outcome.message})</span> : null}
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}
          {selectedSessionId === null ? (
            <p className="mt-3 text-sm text-neutral-500">{t("audit.selectSession")}</p>
          ) : loadingIssues ? (
            <p className="mt-3 text-sm text-neutral-500">{t("common.loading")}</p>
          ) : issues.length === 0 ? (
            <p className="mt-3 text-sm text-neutral-500">{t("audit.empty")}</p>
          ) : (
            <>
              <div className="mt-3">
                <table className="table-fixed w-full text-left text-sm">
                  <colgroup>
                    <col className="w-[38%]" />
                    <col className="w-[10%]" />
                    <col className="w-[13%]" />
                    <col className="w-[9%]" />
                    <col className="w-[16%]" />
                    <col className="w-[14%]" />
                  </colgroup>
                  <thead>
                    <tr className="border-b border-neutral-200 text-neutral-500">
                      <th className="w-[38%] px-2 py-2 font-medium">{t("audit.relativePath")}</th>
                      <th className="w-[10%] px-2 py-2 font-medium">{t("dlp.level")}</th>
                      <th className="w-[13%] px-2 py-2 font-medium">{t("audit.type")}</th>
                      <th className="w-[9%] px-2 py-2 font-medium">{t("audit.severity")}</th>
                      <th className="w-[16%] px-2 py-2 font-medium">{t("audit.message")}</th>
                      <th className="w-[14%] px-2 py-2 font-medium">{t("audit.suggestedFix")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paginatedIssues.map((issue) => (
                      <tr key={issue.id} className="border-b border-neutral-100 align-top">
                        <td className="w-[38%] break-words whitespace-normal px-2 py-2 text-neutral-600" title={issue.relative_path}>
                          {truncateMiddle(issue.relative_path)}
                        </td>
                        <td className="break-words px-2 py-2" title={issue.sensitivity_reasons ?? undefined}>{sensitivityBadge(issue.sensitivity_level)}</td>
                        <td className="break-words px-2 py-2">{t(`issueType.${issue.issue_type}`, { defaultValue: issue.issue_type })}</td>
                        <td className="px-2 py-2">
                          <span className={`whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${severityClass[issue.severity]}`}>
                            {t(`severity.${issue.severity}`, { defaultValue: issue.severity })}
                          </span>
                        </td>
                        <td className="break-words px-2 py-2">{issue.message}</td>
                        <td className="break-words px-2 py-2">{issue.suggested_fix ?? t("audit.none")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                page={clampedIssuesPage}
                totalPages={issuesTotalPages}
                pageSize={issuesPageSize}
                totalItems={issues.length}
                from={issues.length === 0 ? 0 : (clampedIssuesPage - 1) * issuesPageSize + 1}
                to={Math.min(clampedIssuesPage * issuesPageSize, issues.length)}
                pageSizeId="issues-page-size"
                onPageChange={setIssuesPage}
                onPageSizeChange={handleIssuesPageSizeChange}
              />
            </>
          )}
        </section>
        <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <h2 className="text-base font-semibold">{t("dlp.title")}</h2>
          <p className="mt-1 text-sm text-neutral-500">{t("dlp.count", { count: sensitiveFiles.length })} · {t("dlp.note")}</p>
          {selectedSessionId === null ? (
            <p className="mt-3 text-sm text-neutral-500">{t("dlp.selectSession")}</p>
          ) : sensitiveFiles.length === 0 ? (
            <p className="mt-3 text-sm text-neutral-500">{t("dlp.empty")}</p>
          ) : (
            <>
              <div className="mt-3">
                <table className="table-fixed w-full text-left text-sm">
                  <colgroup>
                    <col className="w-[38%]" />
                    <col className="w-[10%]" />
                    <col className="w-[52%]" />
                  </colgroup>
                  <thead>
                    <tr className="border-b border-neutral-200 text-neutral-500">
                      <th className="w-[38%] px-2 py-2 font-medium">{t("dlp.relativePath")}</th>
                      <th className="w-[10%] px-2 py-2 font-medium">{t("dlp.level")}</th>
                      <th className="w-[52%] px-2 py-2 font-medium">{t("dlp.reasons")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paginatedSensitiveFiles.map((f) => (
                      <tr key={f.id} className="border-b border-neutral-100 align-top">
                        <td className="w-[38%] break-words whitespace-normal px-2 py-2" title={f.relative_path}>{truncateMiddle(f.relative_path)}</td>
                        <td className="break-words px-2 py-2">{sensitivityBadge(f.sensitivity_level)}</td>
                        <td className="break-words px-2 py-2 text-neutral-600">{f.sensitivity_reasons ?? t("audit.none")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                page={clampedDlpPage}
                totalPages={dlpTotalPages}
                pageSize={dlpPageSize}
                totalItems={sensitiveFiles.length}
                from={sensitiveFiles.length === 0 ? 0 : (clampedDlpPage - 1) * dlpPageSize + 1}
                to={Math.min(clampedDlpPage * dlpPageSize, sensitiveFiles.length)}
                pageSizeId="dlp-page-size"
                onPageChange={setDlpPage}
                onPageSizeChange={handleDlpPageSizeChange}
              />
            </>
          )}
        </section>
      </div>

      {activeView === "org" ? (
        <OrgDiagnosticPanel t={t} selectedSessionId={selectedSessionId} orgReport={orgReport} orgLoading={orgLoading} orgExportPath={orgExportPath} setOrgExportPath={setOrgExportPath} orgExportSuccess={orgExportSuccess} onAnalyze={() => void handleAnalyzeOrganization()} onExport={handleExportOrg} />
      ) : null}
      {confirmApplyOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="apply-confirm-title"
        >
          <div className="w-full max-w-md rounded-xl bg-white p-5 shadow-lg">
            <h2 id="apply-confirm-title" className="text-base font-semibold">
              {t("audit.applyConfirmTitle")}
            </h2>
            <p className="mt-2 text-sm text-neutral-600">
              {t("audit.applyConfirmMessage", {
                mode:
                  applyMode === "copy"
                    ? t("audit.applyModeCopy")
                    : t("audit.applyModeRename"),
              })}
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmApplyOpen(false)}
                disabled={isApplying}
                className="rounded-lg border border-neutral-300 px-4 py-2 text-sm font-medium hover:bg-neutral-100 disabled:opacity-50"
              >
                {t("audit.applyCancel")}
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmApply()}
                disabled={isApplying}
                className="rounded-lg bg-amber-600 px-4 py-2 text-sm font-medium text-white hover:bg-amber-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("audit.applyConfirm")}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </main>
  );
}

interface OrgDiagnosticPanelProps {
  t: TFunction;
  selectedSessionId: number | null;
  orgReport: OrgDiagnosticReport | null;
  orgLoading: boolean;
  orgExportPath: string;
  setOrgExportPath: (v: string) => void;
  orgExportSuccess: string | null;
  onAnalyze: () => void;
  onExport: () => void;
}

function OrgDiagnosticPanel({ t, selectedSessionId, orgReport, orgLoading, orgExportPath, setOrgExportPath, orgExportSuccess, onAnalyze, onExport }: OrgDiagnosticPanelProps) {
  if (selectedSessionId === null) return <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm"><h2 className="text-base font-semibold">{t("org.title")}</h2><p className="mt-3 text-sm text-neutral-500">{t("org.selectSession")}</p></section>;
  return (
    <section className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div><h2 className="text-base font-semibold">{t("org.title")}</h2><p className="mt-1 text-sm text-neutral-500">{t("org.subtitle")}</p></div>
        <button type="button" onClick={onAnalyze} disabled={orgLoading} className="rounded-lg bg-neutral-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-neutral-700 disabled:opacity-50">{t("org.analyze")}</button>
      </div>
      {orgLoading ? <p className="mt-3 text-sm text-neutral-500">{t("org.loading")}</p>
        : !orgReport ? <p className="mt-3 text-sm text-neutral-500">{t("org.empty")}</p> : (
        <>
          <div className="mt-4 grid gap-3 md:grid-cols-4">
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3"><p className="text-xs text-neutral-500">{t("org.kpiUsefulTitle")}</p><p className="mt-1 text-lg font-semibold">{formatBytes(orgReport.useful_size_bytes)}</p><p className="text-xs text-neutral-500">{t("org.kpiUsefulSub", { total: formatBytes(orgReport.total_size_bytes), files: orgReport.total_files.toLocaleString() })}</p></div>
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3"><p className="text-xs text-neutral-500">{t("org.kpiRotTitle")}</p><p className="mt-1 text-lg font-semibold">{formatBytes(orgReport.rot.reclaimable_bytes)} ({orgReport.rot_percent.toFixed(1)} %)</p><p className="text-xs text-neutral-600">{t("org.kpiRotSub", { dup: formatBytes(orgReport.rot.duplicate_wasted_bytes), obs: formatBytes(orgReport.rot.obsolete_bytes), triv: formatBytes(orgReport.rot.trivial_bytes) })}</p></div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3"><p className="text-xs text-neutral-500">{t("org.kpiDepthTitle")}</p><p className="mt-1 text-lg font-semibold">{orgReport.max_depth}</p><p className="text-xs text-neutral-500">{t("org.kpiDepthSub", { deep: orgReport.deep_files.toLocaleString(), avg: orgReport.average_depth.toFixed(1) })}</p></div>
            <div className="rounded-lg border border-red-200 bg-red-50 p-3"><p className="text-xs text-neutral-500">{t("org.kpiDlpTitle")}</p><p className="mt-1 text-lg font-semibold">{orgReport.restricted_files + orgReport.confidential_files}</p><p className="text-xs text-neutral-600">{t("org.kpiDlpSub", { r: orgReport.restricted_files, c: orgReport.confidential_files })}</p></div>
          </div>
          <h3 className="mt-6 text-sm font-semibold">{t("org.recommendations")}</h3>
          {orgReport.recommendations.length === 0 ? <p className="mt-2 text-sm text-neutral-500">{t("org.noRecommendation")}</p> : (
            <div className="mt-2 grid gap-2 md:grid-cols-2">{orgReport.recommendations.map((r) => (
              <article key={r.kind} className="rounded-lg border border-neutral-200 p-3">
                <div className="flex items-center justify-between gap-2"><h4 className="text-sm font-semibold">{r.title}</h4><span className="whitespace-nowrap rounded-full bg-neutral-100 px-2 py-0.5 text-xs">{t(`org.priority${r.priority === "high" ? "High" : r.priority === "medium" ? "Medium" : "Low"}`)}</span></div>
                <p className="mt-1 text-xs text-neutral-500">{t("org.impact", { bytes: formatBytes(r.impact_bytes), files: r.impact_files.toLocaleString() })}</p>
                <p className="mt-2 text-sm text-neutral-700">{r.finding}</p>
                <p className="mt-1 text-sm font-medium">{r.action}</p>
                {r.details.length > 0 ? <ul className="mt-2 list-inside list-disc text-xs text-neutral-600">{r.details.map((d) => <li key={d}>{d}</li>)}</ul> : null}
              </article>))}
            </div>)}
          <h3 className="mt-6 text-sm font-semibold">{t("org.radiography")}</h3>
          <div className="mt-2 space-y-1">
            {[
              { label: t("org.depth02"), files: orgReport.depth_histogram.level_0_2_files, bytes: orgReport.depth_histogram.level_0_2_bytes, cls: "bg-emerald-500" },
              { label: t("org.depth34"), files: orgReport.depth_histogram.level_3_4_files, bytes: orgReport.depth_histogram.level_3_4_bytes, cls: "bg-amber-500" },
              { label: t("org.depth5"), files: orgReport.depth_histogram.level_5_plus_files, bytes: orgReport.depth_histogram.level_5_plus_bytes, cls: "bg-red-500" },
            ].map((b) => (
              <div key={b.label} className="flex items-center gap-2 text-sm">
                <span className="w-44 shrink-0 text-neutral-600">{b.label}</span>
                <div className="h-3 flex-1 rounded bg-neutral-100"><div className={`h-3 rounded ${b.cls}`} style={{ width: `${orgReport.total_files > 0 ? Math.round((b.files / orgReport.total_files) * 100) : 0}%` }} /></div>
                <span className="w-40 shrink-0 text-right text-neutral-600">{b.files.toLocaleString()} · {formatBytes(b.bytes)}</span>
              </div>))}
          </div>
          <h4 className="mt-4 text-sm font-semibold">{t("org.topBranches")}</h4>
          <div className="mt-2 overflow-x-auto"><table className="w-full text-left text-sm">
            <thead><tr className="border-b border-neutral-200 text-neutral-500">{[t("org.branch"), t("org.files"), t("org.volume"), t("org.lastModified"), t("org.sensitivity")].map((h) => <th key={h} className="px-2 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>{orgReport.top_branches.map((b) => (
              <tr key={b.path} className="border-b border-neutral-100"><td className="max-w-64 truncate px-2 py-2" title={b.path}>{b.path}</td><td className="px-2 py-2">{b.file_count.toLocaleString()}</td><td className="px-2 py-2">{formatBytes(b.total_bytes)}</td><td className="px-2 py-2">{b.last_modified_at ? formatDate(b.last_modified_at) : t("audit.none")}</td><td className="px-2 py-2">{b.restricted_files}R / {b.confidential_files}C</td></tr>))}</tbody>
          </table></div>
          <h4 className="mt-4 text-sm font-semibold">{t("org.catchall")}</h4>
          {orgReport.catchall_folders.length === 0 ? <p className="mt-1 text-sm text-neutral-500">{t("org.none")}</p> : <ul className="mt-1 list-inside list-disc text-sm text-neutral-700">{orgReport.catchall_folders.map((c) => <li key={c.path}>{c.path} — {c.file_count} · {formatBytes(c.total_bytes)}</li>)}</ul>}
          <div className="mt-6 border-t border-neutral-100 pt-4">
            <label htmlFor="org-export-path" className="mb-1 block text-sm text-neutral-600">{t("org.exportPathLabel")}</label>
            <div className="flex flex-wrap gap-2">
              <input id="org-export-path" type="text" value={orgExportPath} onChange={(e) => setOrgExportPath(e.currentTarget.value)} placeholder={t("org.exportPathPlaceholder")} className="min-w-64 flex-1 rounded-lg border border-neutral-300 px-3 py-1.5 text-sm outline-none focus:border-neutral-500" />
              <button type="button" onClick={onExport} className="rounded-lg border border-neutral-300 px-4 py-1.5 text-sm font-medium hover:bg-neutral-100">{t("org.export")}</button>
            </div>
            <p className="mt-1 text-xs text-neutral-500">{t("org.note")}</p>
            {orgExportSuccess ? <p className="mt-2 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700">{orgExportSuccess}</p> : null}
          </div>
        </>)}
    </section>
  );
}

export default App;
