import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useTranslation } from "react-i18next";
import type { AuditIssue, Session } from "./types/migration";

/** Payload de l'événement `scan-progress` (`ScanProgressPayload` Rust, lib.rs). */
interface ScanProgressPayload {
  session_id: number;
  current_path: string;
  files_scanned: number;
  dirs_scanned: number;
  total_size_bytes: number;
  errors: number;
  issues_found: number;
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

function App() {
  const { t } = useTranslation();
  const [sourcePath, setSourcePath] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [scanState, setScanState] = useState<ScanState>("idle");
  const [progress, setProgress] = useState<ScanProgressPayload | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<number | null>(null);
  const [issues, setIssues] = useState<AuditIssue[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);
  const [loadingIssues, setLoadingIssues] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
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
      await loadAuditIssues(sessionId);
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
    await loadAuditIssues(sessionId);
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

  const progressStatusKey =
    scanState === "running"
      ? "progress.running"
      : scanState === "finished"
        ? "progress.finished"
        : "progress.idle";

  const severityClass: Record<AuditIssue["severity"], string> = {
    info: "bg-sky-100 text-sky-800",
    warning: "bg-amber-100 text-amber-800",
    error: "bg-orange-100 text-orange-800",
    critical: "bg-red-100 text-red-800",
  };

  return (
    <main className="min-h-screen bg-neutral-50 text-neutral-900">
      <div className="mx-auto max-w-6xl space-y-6 p-6">
        <header>
          <h1 className="text-2xl font-semibold">{t("app.title")}</h1>
          <p className="mt-1 text-sm text-neutral-500">{t("app.subtitle")}</p>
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
          <dl className="mt-4 grid grid-cols-2 gap-3 text-sm md:grid-cols-5">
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
            <button
              type="button"
              onClick={() => void handlePreviewRemediation()}
              disabled={selectedSessionId === null || loadingIssues}
              className="rounded-lg bg-neutral-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-neutral-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {t("audit.previewRemediation")}
            </button>
          </div>
          {selectedSessionId === null ? (
            <p className="mt-3 text-sm text-neutral-500">{t("audit.selectSession")}</p>
          ) : loadingIssues ? (
            <p className="mt-3 text-sm text-neutral-500">{t("common.loading")}</p>
          ) : issues.length === 0 ? (
            <p className="mt-3 text-sm text-neutral-500">{t("audit.empty")}</p>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-neutral-200 text-neutral-500">
                    <th className="px-2 py-2 font-medium">{t("audit.relativePath")}</th>
                    <th className="px-2 py-2 font-medium">{t("audit.type")}</th>
                    <th className="px-2 py-2 font-medium">{t("audit.severity")}</th>
                    <th className="px-2 py-2 font-medium">{t("audit.message")}</th>
                    <th className="px-2 py-2 font-medium">{t("audit.suggestedFix")}</th>
                  </tr>
                </thead>
                <tbody>
                  {issues.map((issue) => (
                    <tr key={issue.id} className="border-b border-neutral-100 align-top">
                      <td className="px-2 py-2 text-neutral-600" title={issue.relative_path}>
                        {issue.relative_path}
                      </td>
                      <td className="px-2 py-2">{t(`issueType.${issue.issue_type}`, { defaultValue: issue.issue_type })}</td>
                      <td className="px-2 py-2">
                        <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${severityClass[issue.severity]}`}>
                          {t(`severity.${issue.severity}`, { defaultValue: issue.severity })}
                        </span>
                      </td>
                      <td className="px-2 py-2">{issue.message}</td>
                      <td className="px-2 py-2">{issue.suggested_fix ?? t("audit.none")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </main>
  );
}

export default App;
