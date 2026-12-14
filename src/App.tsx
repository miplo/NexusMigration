import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { openPath, revealItemInDir } from "@tauri-apps/plugin-opener";
import { check as checkForUpdate, type Update } from "@tauri-apps/plugin-updater";
import { relaunch } from "@tauri-apps/plugin-process";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import HelpTooltip from "./components/HelpTooltip";
import { exportNodesToLandscapePdf } from "./utils/pdfReport";
import type {
  ApplyRemediationReport,
  AuditIssue,
  ClassificationRule,
  OrgAnalysisProgressPayload,
  OrgDiagnosticReport,
  PrescanEntry,
  PrescanResults,
  ProjectionProgressPayload,
  ProjectionSummary,
  RecoveryInfo,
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

/** V1.2.8 — encode un `Blob` en base64 (transfert au backend Tauri, `save_pdf_report`). */
async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binary = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

/** V1.2.8 — repli navigateur (hors Tauri) : téléchargement classique du `Blob`. */
function downloadBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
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

/**
 * Rendu Markdown minimal et structuré pour la modale « Notes de version »
 * (README.md embarqué via `get_release_notes`) : titres `#`/`##`/`###`,
 * listes `-`, gras `**…**`, code inline `` `…` `` et paragraphes. Aucune
 * dépendance externe ; le texte est d'abord échappé (`&`, `<`, `>`).
 */
function renderInlineMarkdown(text: string): string {
  const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return escaped
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, '<code class="rounded bg-neutral-100 px-1 py-0.5 text-xs">$1</code>');
}

function ReleaseNotesContent({ markdown }: { markdown: string }) {
  const blocks: ReactNode[] = [];
  const lines = markdown.split(/\r?\n/);
  let listItems: string[] = [];
  const flushList = () => {
    if (listItems.length > 0) {
      const items = listItems;
      listItems = [];
      blocks.push(
        <ul key={`list-${blocks.length}`} className="list-inside list-disc space-y-1 pl-2">
          {items.map((item, i) => (
            <li
              key={i}
              // Contenu 100 % local et échappé (renderInlineMarkdown) : sûr.
              dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(item) }}
            />
          ))}
        </ul>,
      );
    }
  };
  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (/^\s*-\s+/.test(line)) {
      listItems.push(line.replace(/^\s*-\s+/, ""));
      continue;
    }
    flushList();
    if (line.startsWith("### ")) {
      blocks.push(
        <h3
          key={blocks.length}
          className="mt-4 text-sm font-semibold text-neutral-900 first:mt-0"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line.slice(4)) }}
        />,
      );
    } else if (line.startsWith("## ")) {
      blocks.push(
        <h2
          key={blocks.length}
          className="mt-4 text-base font-semibold text-neutral-900 first:mt-0"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line.slice(3)) }}
        />,
      );
    } else if (line.startsWith("# ")) {
      blocks.push(
        <h1
          key={blocks.length}
          className="mt-4 text-lg font-bold text-neutral-900 first:mt-0"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line.slice(2)) }}
        />,
      );
    } else if (line.trim() === "") {
      continue;
    } else {
      blocks.push(
        <p
          key={blocks.length}
          className="mt-2 leading-relaxed"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line) }}
        />,
      );
    }
  }
  flushList();
  return <div className="space-y-1 text-sm text-neutral-700">{blocks}</div>;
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
  const { t, i18n } = useTranslation();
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
  const [orgProgress, setOrgProgress] = useState<OrgAnalysisProgressPayload | null>(null);
  const [orgExportPath, setOrgExportPath] = useState("");
  const [orgExportSuccess, setOrgExportSuccess] = useState<string | null>(null);
  // V1.2.5 — 4 pages exclusives (1 onglet = 1 page) : « Historique » par
  // défaut ; Audit / Diagnostic / Architecture ne sont accessibles qu'après
  // sélection d'une ligne d'historique (boutons grisés sinon).
  const [activeView, setActiveView] = useState<"history" | "audit" | "org" | "projection">("history");
  // V1.2.5 — sans ligne sélectionnée, seule la page Historique est accessible.
  useEffect(() => {
    if (selectedSessionId === null && activeView !== "history") setActiveView("history");
  }, [activeView, selectedSessionId]);
  // V1.2.2 — verrou d'opération unique côté UI : polling `is_any_task_running`
  // (backend RAII) et désactivation des boutons de lancement tant qu'une
  // opération lourde tourne (scan SMB, pré-analyse, ROT, projection, remédiation).
  const [isAnyTaskRunning, setIsAnyTaskRunning] = useState(false);
  // V1.2.2 — pré-analyse structurelle des dossiers uniquement (pas de session DB).
  const [prescanResults, setPrescanResults] = useState<PrescanResults | null>(null);
  const [prescanLoading, setPrescanLoading] = useState(false);
  const [prescanDone, setPrescanDone] = useState<string | null>(null);
  // V1.2.7 — export PDF paysage fidèle de la page active (capture DOM réelle).
  const [pdfGeneratingView, setPdfGeneratingView] = useState<string | null>(null);
  // V1.2.8 — chemin absolu du dernier PDF enregistré (affiché cliquable).
  const [pdfFeedback, setPdfFeedback] = useState<string | null>(null);
  const [pdfSavedPath, setPdfSavedPath] = useState<string | null>(null);
  const [pdfError, setPdfError] = useState<string | null>(null);
  // V1.2.1 — chevron de glissement : replier le bandeau figé vers le haut
  // pour dégager l'espace vertical (glisser = basculer, voir handleStickyDrag).
  const [headerCollapsed, setHeaderCollapsed] = useState(false);
  const stickyDragStartY = useRef<number | null>(null);
  const stickyClickHandled = useRef(false);
  // V1.2.1 — projection cible SharePoint (matrice de classification par pôles).
  const [projection, setProjection] = useState<ProjectionSummary | null>(null);
  const [projectionLoading, setProjectionLoading] = useState(false);
  // V1.2.3 — indicateur d'activité temps réel de la projection cible :
  // événements `projection-progress` relayés depuis `projector.rs` (barre
  // animée + spinner + étape + compteur dans le panneau projection).
  const [projectionProgress, setProjectionProgress] = useState<ProjectionProgressPayload | null>(null);
  const [projectionExportPath, setProjectionExportPath] = useState("");
  const [projectionExportSuccess, setProjectionExportSuccess] = useState<string | null>(null);
  const [rules, setRules] = useState<ClassificationRule[]>([]);
  const [rulesOpen, setRulesOpen] = useState(false);
  const [rulesLoading, setRulesLoading] = useState(false);
  const [recoveryInfo, setRecoveryInfo] = useState<RecoveryInfo | null>(null);
  const [recoveryDismissed, setRecoveryDismissed] = useState(false);
  const [releaseNotesOpen, setReleaseNotesOpen] = useState(false);
  const [releaseNotes, setReleaseNotes] = useState<string | null>(null);
  // V2.0.0 — mise à jour automatique signée (plugin updater) : `updateAvailable`
  // détient la ressource `Update` retournée par `check()` (à garder en vie tant
  // que la bannière est affichée), les autres états pilotent le bouton du
  // bandeau et la progression du téléchargement.
  const [updateAvailable, setUpdateAvailable] = useState<Update | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateInstalling, setUpdateInstalling] = useState(false);
  const [updateProgressPercent, setUpdateProgressPercent] = useState<number | null>(null);
  const [updateMessage, setUpdateMessage] = useState<string | null>(null);
  const [sessionToDelete, setSessionToDelete] = useState<Session | null>(null);
  const [isDeletingSession, setIsDeletingSession] = useState(false);
  const selectedSessionIdRef = useRef<number | null>(null);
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

  // V1.2.4 — rechargement des rapports persistés par session (table
  // `session_reports`) : diagnostic (onglet « Diagnostic & Préconisations »)
  // et résumé de projection (onglet « Architecture cible SharePoint »),
  // exactement comme les anomalies d'audit (`get_audit_issues`) et les
  // fichiers DLP (`list_sensitive_files`). Sans recalcul : les calculs
  // lourds ne sont relancés que sur action explicite de l'utilisateur.
  // Garde anti-course : un résultat n'est appliqué que si la session est
  // toujours la sélection courante au moment de la réponse.
  const loadOrgReport = useCallback(async (sessionId: number) => {
    try {
      const data = await invoke<OrgDiagnosticReport | null>("get_org_report", {
        sessionId: String(sessionId),
      });
      if (selectedSessionIdRef.current !== sessionId) return;
      setOrgReport((prev) => {
        if (prev && prev.session_id !== sessionId) return prev;
        return data;
      });
    } catch {
      if (selectedSessionIdRef.current !== sessionId) return;
      setOrgReport((prev) => (prev && prev.session_id !== sessionId ? prev : null));
    }
  }, []);

  // V1.2.7 — rechargement de la pré-analyse persistée (table `prescan_reports`),
  // au même titre que le diagnostic et la projection (v1.2.4) : à la sélection
  // d'une session, la pré-analyse liée à cette session est restaurée ; sans
  // lien explicite, on retombe sur la dernière pré-analyse globale calculée.
  // Sans recalcul : la pré-analyse n'est relancée que sur action explicite.
  // Garde anti-course : résultat appliqué seulement si la sélection courante
  // est toujours celle demandée au moment de la réponse.
  const loadPrescanReport = useCallback(async (sessionId: number | null) => {
    try {
      const forSession =
        sessionId === null
          ? null
          : await invoke<PrescanResults | null>("get_prescan_for_session", {
              sessionId: String(sessionId),
            });
      if (selectedSessionIdRef.current !== sessionId) return;
      if (forSession) {
        setPrescanResults(forSession);
        return;
      }
      const latest = await invoke<PrescanResults | null>("get_latest_prescan");
      if (selectedSessionIdRef.current !== sessionId) return;
      setPrescanResults(latest);
    } catch {
      /* backend indisponible / aucun snapshot : la pré-analyse reste en mémoire */
    }
  }, []);

  const loadProjectionSummary = useCallback(async (sessionId: number) => {
    try {
      const data = await invoke<ProjectionSummary | null>("get_projection_summary", {
        sessionId: String(sessionId),
      });
      if (selectedSessionIdRef.current !== sessionId) return;
      setProjection((prev) => {
        if (prev && prev.session_id !== sessionId) return prev;
        return data;
      });
    } catch {
      if (selectedSessionIdRef.current !== sessionId) return;
      setProjection((prev) => (prev && prev.session_id !== sessionId ? prev : null));
    }
  }, []);

  useEffect(() => {
    void loadSessions();
    // V1.2.7 — restauration de la dernière pré-analyse persistée (page
    // d'accueil) au démarrage, comme les autres rapports (aucun recalcul).
    void loadPrescanReport(null);
    // Résilience v1.2.0 : informe l'utilisateur si des sessions interrompues
    // ont été nettoyées au démarrage (backend `setup` + `get_recovery_info`).
    invoke<RecoveryInfo>("get_recovery_info")
      .then((info) => {
        if (info.recovered_count > 0) setRecoveryInfo(info);
      })
      .catch(() => {
        /* ancienne base / backend sans la commande : silencieux */
      });
    // V2.0.0 — recherche silencieuse d'une mise à jour signée au démarrage
    // (aucune bannière si l'application est à jour ou hors ligne).
    if (isTauri()) {
      void handleCheckForUpdates(true);
    }
  }, [loadSessions, loadPrescanReport]);

  // Indicateur d'activité temps réel de l'analyse organisationnelle (v1.2.0) :
  // événements `org-analysis-progress` émis depuis `org_analyzer.rs` (relais
  // Tauri dans `lib.rs`). Filtrés par session et ignorés hors analyse active.
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let cancelled = false;
    listen<OrgAnalysisProgressPayload>("org-analysis-progress", (event) => {
      if (selectedSessionId !== null && event.payload.session_id !== selectedSessionId) return;
      setOrgProgress((prev) => {
        if (!prev && !orgLoading) return prev;
        return event.payload;
      });
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {
        /* écoute non disponible : le spinner local prend le relais */
      });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [orgLoading, selectedSessionId]);

  // V1.2.3 — indicateur d'activité temps réel de la projection cible :
  // événements `projection-progress` émis depuis `projector.rs` (relais
  // Tauri dans `lib.rs`). Filtrés par session et ignorés hors projection active.
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let cancelled = false;
    listen<ProjectionProgressPayload>("projection-progress", (event) => {
      if (selectedSessionId !== null && event.payload.session_id !== selectedSessionId) return;
      setProjectionProgress((prev) => {
        if (!prev && !projectionLoading) return prev;
        return event.payload;
      });
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {
        /* écoute non disponible : le spinner local prend le relais */
      });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [projectionLoading, selectedSessionId]);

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
  // V1.2.2 — polling du verrou d'opération unique backend
  // (`is_any_task_running`, lecture seule) : désactive les lancements
  // concurrents (scan, pré-analyse, diagnostic, projection, remédiation).
  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const running = await invoke<boolean>("is_any_task_running");
        if (!cancelled) setIsAnyTaskRunning(running);
      } catch {
        /* backend indisponible : les états locaux (isScanning/isApplying…) prennent le relais */
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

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
      selectedSessionIdRef.current = sessionId;
      // V1.2.4 — vidage des rapports d'une éventuelle session précédente,
      // puis même chargement complet que pour une sélection dans
      // l'historique (diagnostic + projection persistés).
      setOrgReport(null);
      setProjection(null);
      await loadSessions();
      await loadAuditIssues(sessionId);
      void loadSensitiveFiles(sessionId);
      void loadOrgReport(sessionId);
      void loadProjectionSummary(sessionId);
      // V1.2.7 — restauration de la pré-analyse persistée de la session.
      void loadPrescanReport(sessionId);
      // V1.2.5 — après un scan réussi, bascule automatiquement sur la page
      // Audit de la nouvelle session (les onglets sont déverrouillés dès que
      // `selectedSessionId` est positionné ci-dessus).
      setActiveView("audit");
    } catch (e) {
      setError(toErrorMessage(e));
      setScanState("finished");
      await loadSessions();
    } finally {
      setIsScanning(false);
      scanningRef.current = false;
    }
  }

  /** V1.2.2 — arrêt immédiat de l'opération en cours via le drapeau
   * partagé backend (`cancel_active_scan` : scan SMB ou pré-analyse). */
  async function handleCancelScan() {
    try {
      await invoke("cancel_active_scan");
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  /** V1.2.2 — pré-analyse structurelle : dossiers uniquement, sans session DB.
   * Retour direct des `PrescanResults` (aucun événement de progression). */
  async function handlePrescan() {
    const path = sourcePath.trim();
    if (!path) {
      setFormError(t("prescan.rootRequired"));
      return;
    }
    if (isAnyTaskRunning || prescanLoading) {
      setFormError(t("prescan.locked"));
      return;
    }
    setFormError(null);
    setError(null);
    setPrescanDone(null);
    setPrescanResults(null);
    setPrescanLoading(true);
    try {
      const data = await invoke<PrescanResults>("prescan_folder_structure", { rootPath: path });
      setPrescanResults(data);
      setPrescanDone(t("prescan.done", { count: data.total_dirs.toLocaleString() }));
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setPrescanLoading(false);
    }
  }

  async function handleSelectSession(sessionId: number) {
    setSelectedSessionId(sessionId);
    selectedSessionIdRef.current = sessionId;
    setIssues([]);
    setOrgReport(null);
    // V1.2.4 — vide aussi le résumé de projection et recharge les rapports
    // persistés de la session sélectionnée (diagnostic + projection), sans
    // recalcul : les trois onglets reflètent dynamiquement la ligne
    // d'historique choisie, y compris après réouverture du logiciel.
    setProjection(null);
    await loadAuditIssues(sessionId);
    void loadSensitiveFiles(sessionId);
    void loadOrgReport(sessionId);
    void loadProjectionSummary(sessionId);
    // V1.2.7 — restauration de la pré-analyse persistée de la session.
    void loadPrescanReport(sessionId);
  }

  /** Suppression d'une session (v1.2.0) : cascade backend transactionnelle,
   * rafraîchissement de l'historique et réinitialisation de la sélection
   * si la session supprimée était active. */
  async function handleConfirmDeleteSession() {
    if (!sessionToDelete) return;
    const deletedId = sessionToDelete.id;
    setIsDeletingSession(true);
    setError(null);
    try {
      await invoke<boolean>("delete_session", { sessionId: String(deletedId) });
      setSessionToDelete(null);
      if (selectedSessionId === deletedId) {
        setSelectedSessionId(null);
        selectedSessionIdRef.current = null;
        setIssues([]);
        setSensitiveFiles([]);
        setOrgReport(null);
        // V1.2.4 — le résumé de projection de la session supprimée doit
        // disparaître avec elle (ainsi que son snapshot en base).
        setProjection(null);
        // V1.2.7 — de même pour la pré-analyse liée à cette session.
        setPrescanResults(null);
        setPrescanDone(null);
        setApplyReport(null);
      }
      await loadSessions();
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setIsDeletingSession(false);
    }
  }

  /** Ouvre la modale « ? » (v1.2.0) : charge les notes de version embarquées
   * côté backend (`get_release_notes`, README.md via `include_str!`). */
  async function handleOpenReleaseNotes() {
    setReleaseNotesOpen(true);
    if (releaseNotes !== null) return;
    try {
      const notes = await invoke<string>("get_release_notes");
      setReleaseNotes(notes);
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  /** V2.0.0 — vérifie les mises à jour signées (plugin updater, canal GitHub
   * Releases `latest.json`). Silencieux au démarrage (`silent = true`) :
   * aucun message si rien de nouveau ; explicite depuis le bouton du bandeau
   * sinon (« à jour » confirmé). La ressource `Update` est conservée pour
   * permettre l'installation différée depuis la bannière. */
  async function handleCheckForUpdates(silent: boolean) {
    if (!isTauri() || updateChecking || updateInstalling) return;
    setUpdateChecking(true);
    try {
      const update = await checkForUpdate();
      if (update && update.version !== update.currentVersion) {
        const previous = updateAvailable;
        setUpdateAvailable(update);
        setUpdateMessage(null);
        if (previous && previous !== update) {
          try {
            await previous.close();
          } catch {
            /* ressource déjà libérée */
          }
        }
      } else {
        // `null` = à jour (le plugin ne retourne une mise à jour que si la
        // version distante est plus récente) ; comparaison en garde-fou.
        if (!silent) setUpdateMessage(t("updater.upToDate"));
      }
    } catch {
      // Réseau indisponible, endpoint injoignable ou signature invalide :
      // au démarrage on reste silencieux, le bouton manuel signale l'échec.
      if (!silent) setUpdateMessage(t("updater.checkFailed"));
    } finally {
      setUpdateChecking(false);
    }
  }

  /** V2.0.0 — télécharge puis installe la mise à jour disponible (artefact
   * vérifié contre la clé publique embarquée) ; sous Windows, l'installateur
   * referme l'application pendant l'installation puis la relance
   * (`restartAfterInstall`), sinon redémarrage explicite via le plugin
   * process. */
  async function handleInstallUpdate() {
    const update = updateAvailable;
    if (!update || updateInstalling) return;
    setUpdateInstalling(true);
    setUpdateMessage(null);
    setUpdateProgressPercent(null);
    let contentLength: number | undefined;
    let downloaded = 0;
    try {
      await update.downloadAndInstall(
        (event) => {
          if (event.event === "Started") {
            contentLength = event.data.contentLength;
            downloaded = 0;
            setUpdateProgressPercent(contentLength ? 0 : null);
          } else if (event.event === "Progress") {
            downloaded += event.data.chunkLength;
            if (contentLength) {
              setUpdateProgressPercent(Math.min(100, Math.round((downloaded / contentLength) * 100)));
            }
          } else if (event.event === "Finished") {
            setUpdateProgressPercent(100);
          }
        },
        { restartAfterInstall: true },
      );
      setUpdateAvailable(null);
      setUpdateInstalling(false);
      setUpdateProgressPercent(null);
      try {
        await relaunch();
      } catch {
        /* Windows : l'installateur a déjà fermé (et relancé) l'application. */
      }
      setUpdateMessage(t("updater.installed"));
    } catch {
      setUpdateMessage(t("updater.installFailed"));
      setUpdateInstalling(false);
      setUpdateProgressPercent(null);
    }
  }

  /** V2.0.0 — masque la proposition de mise à jour (libère la ressource). */
  async function handleDismissUpdate() {
    const update = updateAvailable;
    setUpdateAvailable(null);
    setUpdateMessage(null);
    if (update) {
      try {
        await update.close();
      } catch {
        /* ressource déjà libérée */
      }
    }
  }

  function handleChangeLanguage(lang: "fr" | "en") {
    void i18n.changeLanguage(lang);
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

  /** V1.2.1 — charge la matrice de classification éditée par l'utilisateur. */
  const loadRules = useCallback(async () => {
    setRulesLoading(true);
    try {
      const data = await invoke<ClassificationRule[]>("list_classification_rules");
      setRules(data);
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setRulesLoading(false);
    }
  }, []);

  useEffect(() => {
    if (rulesOpen) void loadRules();
  }, [rulesOpen, loadRules]);

  /** V1.2.1 — calcule la projection cible SharePoint de la session courante. */
  async function handleRunProjection() {
    if (selectedSessionId === null) return;
    setProjectionLoading(true);
    // V1.2.3 — amorce l'indicateur d'activité (même patron que le ROT) :
    // le listener `projection-progress` prend ensuite le relais dès la
    // première étape backend (classification).
    setProjectionProgress({
      session_id: selectedSessionId,
      step: "classifying",
      percent: 0,
      files_processed: 0,
      total_files: 0,
      finished: false,
    });
    setProjectionExportSuccess(null);
    setError(null);
    try {
      const data = await invoke<ProjectionSummary>("run_target_projection", {
        sessionId: String(selectedSessionId),
      });
      setProjection(data);
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setProjectionLoading(false);
    }
  }

  /** V1.2.1 — export CSV du plan de migration cible (backend). */
  async function handleExportProjectionCsv() {
    if (selectedSessionId === null) return;
    const path = projectionExportPath.trim();
    if (!path) {
      setFormError(t("projection.exportPathRequired"));
      return;
    }
    setProjectionExportSuccess(null);
    setError(null);
    try {
      const count = await invoke<number>("export_target_migration_csv", {
        sessionId: String(selectedSessionId),
        outputPath: path,
      });
      setProjectionExportSuccess(t("projection.exportDone", { count, path }));
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  /** V1.2.1 — sauvegarde une règle de la matrice (id <= 0 = création). */
  async function handleSaveRule(rule: ClassificationRule) {
    setError(null);
    try {
      await invoke<number>("save_classification_rule", { rule });
      await loadRules();
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  /** V1.2.1 — supprime une règle de la matrice. */
  async function handleDeleteRule(ruleId: number) {
    setError(null);
    try {
      await invoke<boolean>("delete_classification_rule", { ruleId });
      await loadRules();
    } catch (e) {
      setError(toErrorMessage(e));
    }
  }

  /** V1.2.1 — glissement du chevron : pointerdown mémorise Y, pointerup bascule
   * le bandeau figé si le déplacement vertical dépasse le seuil (sinon clic). */
  function handleStickyDragStart(e: React.PointerEvent<HTMLButtonElement>) {
    stickyDragStartY.current = e.clientY;
    e.currentTarget.setPointerCapture(e.pointerId);
  }

  function handleStickyDragEnd(e: React.PointerEvent<HTMLButtonElement>) {
    const startY = stickyDragStartY.current;
    stickyDragStartY.current = null;
    if (startY === null) return;
    // Le pointerup consomme ce geste : on empêche le déclenchement du `click`
    // natif qui suivrait (double bascule). Le basculement a lieu ici-même :
    // glisser vers le haut replie, vers le bas déplie, tap/clic bascule.
    stickyClickHandled.current = true;
    const delta = e.clientY - startY;
    if (Math.abs(delta) > 24) {
      setHeaderCollapsed(delta < 0);
    } else {
      setHeaderCollapsed((prev) => !prev);
    }
  }

  function handleStickyClick(e: React.MouseEvent<HTMLButtonElement>) {
    if (stickyClickHandled.current) {
      stickyClickHandled.current = false;
      e.preventDefault();
      return;
    }
    setHeaderCollapsed((prev) => !prev);
  }

  async function handleAnalyzeOrganization() {
    if (selectedSessionId === null) return;
    setOrgReport(null); setOrgLoading(true); setOrgExportSuccess(null); setError(null);
    setOrgProgress({
      session_id: selectedSessionId,
      step: "metrics",
      percent: 0,
      files_processed: 0,
      total_files: 0,
      finished: false,
    });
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

  async function handleExportPdf(view: "history" | "audit" | "org" | "projection") {
    if (pdfGeneratingView) return;
    const nodes = Array.from(document.querySelectorAll<HTMLElement>(`[data-pdf-root="${view}"]`));
    if (nodes.length === 0) { setPdfError(t("pdf.error")); return; }
    setPdfGeneratingView(view); setPdfFeedback(null); setPdfError(null); setPdfSavedPath(null);
    try {
      const { blob, fileName } = await exportNodesToLandscapePdf(nodes, {
        title: t(`pdf.${view}Title`),
        fileName: `nexusmigration-${view}`,
        footerText: t("pdf.appVersion"),
        pageLabel: t("pdf.page"),
        generatedAtLabel: t("pdf.generatedAt"),
      });
      // V1.2.8 — enregistrement explicite dans le dossier Téléchargements via
      // le backend (remplace le `doc.save()` opaque de la WebView2) : le
      // chemin absolu retourné est affiché avec lien d'ouverture.
      if (isTauri()) {
        const contentBase64 = await blobToBase64(blob);
        const savedPath = await invoke<string>("save_pdf_report", {
          fileName,
          contentBase64,
        });
        setPdfSavedPath(savedPath);
        setPdfFeedback(t("pdf.done"));
      } else {
        // Hors Tauri (aperçu navigateur) : téléchargement classique.
        downloadBlob(blob, fileName);
        setPdfFeedback(t("pdf.downloaded", { path: fileName }));
      }
    } catch { setPdfError(t("pdf.error")); }
    finally { setPdfGeneratingView(null); }
  }

  /** V1.2.8 — ouvre le dernier PDF enregistré (application par défaut). */
  async function handleOpenPdf() {
    if (!pdfSavedPath) return;
    try {
      await openPath(pdfSavedPath);
    } catch (e) {
      setPdfError(toErrorMessage(e));
    }
  }

  /** V1.2.8 — révèle le dernier PDF dans l'Explorateur Windows. */
  async function handleRevealPdf() {
    if (!pdfSavedPath) return;
    try {
      await revealItemInDir(pdfSavedPath);
    } catch (e) {
      setPdfError(toErrorMessage(e));
    }
  }

  const pdfButton = (view: "history" | "audit" | "org" | "projection") => (
    <button type="button" data-pdf-exclude onClick={() => void handleExportPdf(view)} disabled={pdfGeneratingView !== null} className="rounded-lg border border-neutral-300 bg-white px-4 py-1.5 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50">{pdfGeneratingView === view ? t("pdf.generating") : t("pdf.button")}</button>
  );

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

  const currentLang = i18n.language?.startsWith("en") ? "en" : "fr";
  const showRecoveryBanner = recoveryInfo !== null && !recoveryDismissed && recoveryInfo.recovered_count > 0;

  // V1.2.2 — session active (scan/audit/migration) ou session sélectionnée
  // pendant une opération lourde : corbeille désactivée (protection historique).
  const isSessionActive = (session: Session) =>
    session.status === "scanning" ||
    session.status === "auditing" ||
    session.status === "migrating" ||
    (isAnyTaskRunning && session.id === selectedSessionId);

  // V1.2.6 — la couleur pastel de la page vit sur le fond de page (derrière
  // les blocs), plus sur les blocs eux-mêmes (blanc/gris) : Historique bleu
  // pastel, Audit jaune doux, Diagnostic vert d'eau, Architecture lavande.
  const pageBackgroundClass =
    activeView === "history"
      ? "bg-sky-100"
      : activeView === "audit"
        ? "bg-amber-100"
        : activeView === "org"
          ? "bg-emerald-100"
          : "bg-violet-100";

  return (
    <main className={`min-h-screen ${pageBackgroundClass} text-neutral-900`}>
      {/* En-tête figé (v1.2.0 « Figer les volets ») : barre d'application
          (titre, sélecteur FR/EN, bouton ? Notes de version), bloc de
          lancement et Suivi du scan restent visibles pendant le scroll ;
          tout le contenu situé en dessous défile proprement en dessous. */}
      <div className="sticky top-0 z-30 border-b border-neutral-200 bg-white/95 backdrop-blur">
        <div className="w-full space-y-4 px-6 py-4">
          {/* V1.2.2 — titre, sélecteur FR/EN et bouton « ? » restent TOUJOURS
              visibles, même quand le bandeau est replié via le chevron. */}
          <header className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h1 className="text-2xl font-semibold">{t("app.title")}</h1>
              <p className="mt-1 text-sm text-neutral-500">{t("app.subtitle")}</p>
            </div>
            <div className="flex items-center gap-2">
              <div className="flex overflow-hidden rounded-lg border border-neutral-300" role="group" aria-label="Language / Langue">
                <button type="button" onClick={() => handleChangeLanguage("fr")} aria-pressed={currentLang === "fr"} className={`px-3 py-1.5 text-sm font-medium ${currentLang === "fr" ? "bg-neutral-900 text-white" : "bg-white hover:bg-neutral-100"}`}>FR</button>
                <button type="button" onClick={() => handleChangeLanguage("en")} aria-pressed={currentLang === "en"} className={`px-3 py-1.5 text-sm font-medium ${currentLang === "en" ? "bg-neutral-900 text-white" : "bg-white hover:bg-neutral-100"}`}>EN</button>
              </div>
              {/* V2.0.0 — vérification manuelle des mises à jour signées
                  (le contrôle silencieux a lieu au démarrage). */}
              <button type="button" onClick={() => void handleCheckForUpdates(false)} disabled={updateChecking || updateInstalling} title={t("updater.check")} className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50">{updateChecking ? t("updater.checking") : t("updater.check")}</button>
              <button type="button" onClick={() => void handleOpenReleaseNotes()} title={t("releaseNotes.button")} aria-label={t("releaseNotes.button")} className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-neutral-300 bg-white text-sm font-bold text-neutral-700 hover:border-neutral-500 hover:text-neutral-900">?</button>
            </div>
          </header>
          {/* V2.0.0 — bannière de mise à jour disponible / en cours (plugin
              updater) : toujours visible, bandeau replié ou non. */}
          {updateAvailable || updateInstalling || updateMessage ? (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-sky-300 bg-sky-50 px-3 py-2 text-sm text-sky-900" role="status">
              {updateInstalling ? (
                <>
                  <span>{t("updater.installing")}{updateProgressPercent !== null ? ` — ${t("updater.progress", { percent: updateProgressPercent })}` : ""}</span>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-sky-100" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={updateProgressPercent ?? 0}>
                    <div className="h-full rounded-full bg-sky-600 transition-[width] duration-300" style={{ width: `${updateProgressPercent ?? 0}%` }} />
                  </div>
                </>
              ) : updateAvailable ? (
                <>
                  <span><strong>{t("updater.availableTitle", { version: updateAvailable.version })}</strong> · {t("updater.availableBody", { current: updateAvailable.currentVersion })}</span>
                  {updateAvailable.body ? <p className="w-full whitespace-pre-wrap text-xs text-sky-800">{updateAvailable.body}</p> : null}
                  <button type="button" onClick={() => void handleInstallUpdate()} className="rounded-lg bg-sky-600 px-3 py-1 text-sm font-medium text-white hover:bg-sky-700">{t("updater.install")}</button>
                  <button type="button" onClick={() => void handleDismissUpdate()} className="rounded-lg border border-sky-300 bg-white px-3 py-1 text-sm font-medium text-sky-900 hover:bg-sky-100">{t("updater.dismiss")}</button>
                </>
              ) : (
                <span>{updateMessage}</span>
              )}
            </div>
          ) : null}
          {headerCollapsed ? null : (
          <>
          {/* V1.2.5 — 4 onglets = 4 pages exclusives, couleurs pastel :
              Historique (bleu ciel), Audit (ambre doux), Diagnostic (vert
              d'eau), Architecture (violet lavande). V1.2.6 — les couleurs
              pastel passent sur le fond des pages (<main>), les blocs restent
              blanc/gris ; seuls les boutons d'onglet gardent leur couleur
              d'accent. Sans ligne d'historique sélectionnée, les 3 derniers
              boutons sont grisés/désactivés. */}
          <nav className="flex flex-wrap gap-2" aria-label={t("tabs.history")}>
            <button type="button" onClick={() => setActiveView("history")} aria-pressed={activeView === "history"} className={`rounded-lg px-3 py-1.5 text-sm font-medium ${activeView === "history" ? "bg-sky-200 text-sky-950 ring-1 ring-sky-300" : "border border-sky-200 bg-sky-50 text-sky-900 hover:bg-sky-100"}`}>{t("tabs.history")}</button>
            <button type="button" onClick={() => setActiveView("audit")} disabled={selectedSessionId === null} title={selectedSessionId === null ? t("tabs.selectSessionFirst") : undefined} aria-pressed={activeView === "audit"} className={`rounded-lg px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50 ${activeView === "audit" ? "bg-amber-200 text-amber-950 ring-1 ring-amber-300" : "border border-amber-200 bg-amber-50 text-amber-900 hover:bg-amber-100"}`}>{t("tabs.audit")}</button>
            <button type="button" onClick={() => setActiveView("org")} disabled={selectedSessionId === null} title={selectedSessionId === null ? t("tabs.selectSessionFirst") : undefined} aria-pressed={activeView === "org"} className={`rounded-lg px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50 ${activeView === "org" ? "bg-emerald-200 text-emerald-950 ring-1 ring-emerald-300" : "border border-emerald-200 bg-emerald-50 text-emerald-900 hover:bg-emerald-100"}`}>{t("tabs.org")}</button>
            <button type="button" onClick={() => setActiveView("projection")} disabled={selectedSessionId === null} title={selectedSessionId === null ? t("tabs.selectSessionFirst") : undefined} aria-pressed={activeView === "projection"} className={`rounded-lg px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50 ${activeView === "projection" ? "bg-violet-200 text-violet-950 ring-1 ring-violet-300" : "border border-violet-200 bg-violet-50 text-violet-900 hover:bg-violet-100"}`}>{t("tabs.projection")}</button>
          </nav>
          {pdfGeneratingView ? (
            <p className="rounded-lg bg-neutral-50 px-3 py-2 text-sm text-neutral-700" role="status">{t("pdf.generating")}</p>
          ) : pdfFeedback ? (
            <div className="flex flex-wrap items-center gap-2 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700" role="status">
              <span>{pdfFeedback}</span>
              {pdfSavedPath ? (
                <>
                  <span>{t("pdf.savedIn")}</span>
                  <button
                    type="button"
                    onClick={() => void handleOpenPdf()}
                    title={pdfSavedPath}
                    className="max-w-full break-all font-medium text-emerald-900 underline decoration-dotted underline-offset-2 hover:text-emerald-700"
                  >
                    {pdfSavedPath}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRevealPdf()}
                    className="rounded-lg border border-emerald-300 bg-white px-2 py-1 text-xs font-medium text-emerald-900 hover:bg-emerald-100"
                  >
                    {t("pdf.reveal")}
                  </button>
                </>
              ) : null}
            </div>
          ) : pdfError ? (
            <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{pdfError}</p>
          ) : null}
        {showRecoveryBanner ? (
          <p className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-900" role="status">
            <span><strong>{t("recovery.title")} :</strong> {t("recovery.message", { count: recoveryInfo?.recovered_count ?? 0 })}</span>
            <button type="button" onClick={() => setRecoveryDismissed(true)} className="rounded-lg border border-amber-300 bg-white px-2 py-1 text-xs font-medium hover:bg-amber-100">{t("recovery.dismiss")}</button>
          </p>
        ) : null}
        {/* V1.2.5 — lancement + suivi ne vivent que sur la page Historique ;
            seul le bandeau rétractable (ci-dessus) est commun à toutes les pages. */}
        {activeView === "history" ? (
        <>
        <section data-pdf-root="history" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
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
                disabled={isScanning || prescanLoading || isAnyTaskRunning}
                className="min-w-64 flex-1 rounded-lg border border-neutral-300 px-3 py-2 text-sm outline-none focus:border-neutral-500 disabled:bg-neutral-100"
              />
              <button
                type="submit"
                disabled={isScanning || prescanLoading || isAnyTaskRunning}
                className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white hover:bg-neutral-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("scan.start")}
              </button>
              <button
                type="button"
                onClick={() => void handlePrescan()}
                disabled={isAnyTaskRunning || prescanLoading}
                className="rounded-lg border border-neutral-300 px-4 py-2 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {prescanLoading ? t("prescan.running") : t("prescan.button")}
              </button>
            </div>
          </form>
          {formError ? <p className="mt-2 text-sm text-red-600">{formError}</p> : null}
          {error ? (
            <p className="mt-3 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>
          ) : null}
        </section>
        <section data-pdf-root="history" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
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
          {(isScanning || prescanLoading) ? (
            <button
              type="button"
              onClick={() => void handleCancelScan()}
              className="mt-3 rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700"
            >
              {t("scan.stop")}
            </button>
          ) : null}
        </section>
        </>
        ) : null}
          </>
          )}
        </div>
        {/* V1.2.1 — chevron entouré d'un rond sur la bordure basse des lignes
            figées : glisser vers le haut replie le bandeau (vue dégagée),
            glisser vers le bas le déplie ; un simple clic bascule aussi. */}
        <button
          type="button"
          aria-expanded={!headerCollapsed}
          aria-label={headerCollapsed ? t("stickyHeader.expand") : t("stickyHeader.collapse")}
          title={headerCollapsed ? t("stickyHeader.expand") : t("stickyHeader.collapse")}
          onPointerDown={handleStickyDragStart}
          onPointerUp={handleStickyDragEnd}
          onClick={handleStickyClick}
          className="absolute -bottom-4 left-1/2 z-40 flex h-8 w-8 -translate-x-1/2 cursor-grab touch-none items-center justify-center rounded-full border border-neutral-300 bg-white text-neutral-700 shadow-md hover:border-neutral-500 hover:text-neutral-900 active:cursor-grabbing"
        >
          <svg
            viewBox="0 0 24 24"
            className={`h-4 w-4 transition-transform duration-200 ${headerCollapsed ? "" : "rotate-180"}`}
            fill="none"
            stroke="currentColor"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M6 9l6 6 6-6" />
          </svg>
        </button>
      </div>
      {/* Contenu défilant situé sous le bandeau figé : Historique, page
          Audit & Remédiation ou page Diagnostic selon l'onglet actif. */}
      {activeView === "history" ? (
      <div className="w-full space-y-6 px-6 py-6">
        <section data-pdf-root="history" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-neutral-900">{t("sessions.title")}</h2>
            <div className="flex flex-wrap gap-2">
              {pdfButton("history")}
              <button
                type="button"
                onClick={() => void loadSessions()}
                disabled={loadingSessions}
                className="rounded-lg border border-neutral-300 px-3 py-1.5 text-sm hover:bg-neutral-100 disabled:opacity-50"
              >
                {t("sessions.refresh")}
              </button>
            </div>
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
                    <th className="px-2 py-2 font-medium">{t("sessionsActions.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((session) => (
                    <tr
                      key={session.id}
                      onClick={() => void handleSelectSession(session.id)}
                      className={`cursor-pointer border-b border-neutral-100 hover:bg-neutral-100 ${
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
                      <td className="px-2 py-2">
                        <button
                          type="button"
                          disabled={isSessionActive(session)}
                          title={isSessionActive(session) ? t("sessionsActions.deleteActive") : t("sessionsActions.delete")}
                          aria-label={isSessionActive(session) ? t("sessionsActions.deleteActive") : t("sessionsActions.delete")}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSessionToDelete(session);
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-red-300 bg-red-50 px-2 py-1 text-xs font-medium text-red-700 hover:bg-red-100 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <svg viewBox="0 0 24 24" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M3 6h18" />
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" />
                            <path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                            <line x1="10" y1="11" x2="10" y2="17" />
                            <line x1="14" y1="11" x2="14" y2="17" />
                          </svg>
                          {t("sessionsActions.delete")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
      ) : null}
      {/* V1.2.5 — contenu défilant des autres pages (Audit / Diagnostic /
          Architecture) : chacune ne rend que son propre panneau. */}
      <div className="w-full space-y-6 px-6 py-6">
        {activeView === "history" ? <PrescanPanel t={t} results={prescanResults} loading={prescanLoading} doneMessage={prescanDone} pdfButton={pdfButton("history")} /> : null}
        {activeView === "audit" ? (
        <>
        <section data-pdf-root="audit" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-base font-semibold text-neutral-900">{t("audit.title")} <HelpTooltip text={t("help.auditStatuses")} /></h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handlePreviewRemediation()}
                disabled={selectedSessionId === null || loadingIssues || isAnyTaskRunning}
                className="rounded-lg bg-amber-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-amber-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("audit.previewRemediation")}
              </button>
              <button
                type="button"
                onClick={() => {
                  setExportSuccess(null);
                  void handleExportCsv();
                }}
                disabled={selectedSessionId === null || isApplying || isAnyTaskRunning}
                className="rounded-lg border border-neutral-300 bg-white px-4 py-1.5 text-sm font-medium hover:bg-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("audit.exportCsv")}
              </button>
              {pdfButton("audit")}
              {/* V1.2.6 — bouton laissé apparent mais désactivé en
                  permanence : l'application des corrections est suspendue
                  (backend et modale de confirmation conservés intacts,
                  réactivation = retirer `disabled`). */}
              <button
                type="button"
                onClick={() => setConfirmApplyOpen(true)}
                disabled
                title={t("audit.applyRemediationDisabled")}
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
              <label htmlFor="apply-mode" className="mb-1 flex items-center gap-2 text-sm text-neutral-600">
                {t("audit.applyModeLabel")} <HelpTooltip text={t("help.remediationModes")} />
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
                      <th className="w-[10%] px-2 py-2 font-medium"><span className="flex items-center gap-1">{t("dlp.level")} <HelpTooltip text={t("help.sensitivityRC")} /></span></th>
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
        <section data-pdf-root="audit" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
          <h2 className="flex items-center gap-2 text-base font-semibold text-neutral-900">{t("dlp.title")} <HelpTooltip text={t("help.sensitivityRC")} /></h2>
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
        </>
        ) : null}
      </div>

      {activeView === "org" ? (
        <div className="w-full px-6 pb-6">
          <OrgDiagnosticPanel t={t} selectedSessionId={selectedSessionId} orgReport={orgReport} orgLoading={orgLoading} orgProgress={orgProgress} orgExportPath={orgExportPath} setOrgExportPath={setOrgExportPath} orgExportSuccess={orgExportSuccess} onAnalyze={() => void handleAnalyzeOrganization()} onExport={handleExportOrg} disabled={isAnyTaskRunning || prescanLoading} pdfButton={pdfButton("org")} />
        </div>
      ) : null}
      {activeView === "projection" ? (
        <div className="w-full px-6 pb-6">
          <TargetProjectionPanel
            t={t}
            selectedSessionId={selectedSessionId}
            projection={projection}
            projectionLoading={projectionLoading}
            projectionProgress={projectionProgress}
            onRun={() => void handleRunProjection()}
            rules={rules}
            rulesOpen={rulesOpen}
            setRulesOpen={setRulesOpen}
            rulesLoading={rulesLoading}
            onSaveRule={(rule) => void handleSaveRule(rule)}
            onDeleteRule={(id) => void handleDeleteRule(id)}
            projectionExportPath={projectionExportPath}
            setProjectionExportPath={setProjectionExportPath}
            projectionExportSuccess={projectionExportSuccess}
            onExport={() => void handleExportProjectionCsv()}
            disabled={isAnyTaskRunning || prescanLoading}
            pdfButton={pdfButton("projection")}
          />
        </div>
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
      {releaseNotesOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="release-notes-title"
          onClick={() => setReleaseNotesOpen(false)}
        >
          <div
            className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-xl bg-white shadow-lg"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-neutral-200 px-5 py-3">
              <h2 id="release-notes-title" className="text-base font-semibold">
                {t("releaseNotes.title")}
              </h2>
              <button
                type="button"
                onClick={() => setReleaseNotesOpen(false)}
                aria-label={t("releaseNotes.close")}
                className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-neutral-300 text-neutral-700 hover:bg-neutral-100"
              >
                ×
              </button>
            </div>
            <div className="overflow-y-auto px-5 py-4">
              {releaseNotes === null ? (
                <p className="text-sm text-neutral-500">{t("releaseNotes.loading")}</p>
              ) : (
                <ReleaseNotesContent markdown={releaseNotes} />
              )}
            </div>
            <div className="flex justify-end border-t border-neutral-200 px-5 py-3">
              <button
                type="button"
                onClick={() => setReleaseNotesOpen(false)}
                className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white hover:bg-neutral-700"
              >
                {t("releaseNotes.close")}
              </button>
            </div>
          </div>
        </div>
      ) : null}
      {sessionToDelete ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-session-title"
        >
          <div className="w-full max-w-md rounded-xl bg-white p-5 shadow-lg">
            <h2 id="delete-session-title" className="text-base font-semibold">
              {t("sessionsActions.deleteConfirmTitle")}
            </h2>
            <p className="mt-2 text-sm text-neutral-600">
              {t("sessionsActions.deleteConfirmMessage")}
            </p>
            <p className="mt-2 truncate text-sm font-medium" title={sessionToDelete.source_path}>
              {sessionToDelete.source_path}
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setSessionToDelete(null)}
                disabled={isDeletingSession}
                className="rounded-lg border border-neutral-300 px-4 py-2 text-sm font-medium hover:bg-neutral-100 disabled:opacity-50"
              >
                {t("sessionsActions.deleteCancel")}
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmDeleteSession()}
                disabled={isDeletingSession}
                className="rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {t("sessionsActions.deleteConfirm")}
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
  orgProgress: OrgAnalysisProgressPayload | null;
  orgExportPath: string;
  setOrgExportPath: (v: string) => void;
  orgExportSuccess: string | null;
  onAnalyze: () => void;
  onExport: () => void;
  /** V1.2.2 — verrou d'opération unique : désactive le lancement du diagnostic. */
  disabled?: boolean;
  /** V1.2.7 — bouton d'export PDF paysage de la page. */
  pdfButton?: ReactNode;
}

function OrgDiagnosticPanel({ t, selectedSessionId, orgReport, orgLoading, orgProgress, orgExportPath, setOrgExportPath, orgExportSuccess, onAnalyze, onExport, disabled, pdfButton }: OrgDiagnosticPanelProps) {
  if (selectedSessionId === null) return <section data-pdf-root="org" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm"><h2 className="text-base font-semibold text-neutral-900">{t("org.title")}</h2><p className="mt-3 text-sm text-neutral-500">{t("org.selectSession")}</p></section>;
  return (
    <section data-pdf-root="org" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div><h2 className="text-base font-semibold text-neutral-900">{t("org.title")}</h2><p className="mt-1 text-sm text-neutral-500">{t("org.subtitle")}</p></div>
        <div className="flex flex-wrap gap-2">{pdfButton}<button type="button" onClick={onAnalyze} disabled={orgLoading || disabled} className="rounded-lg bg-emerald-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-emerald-700 disabled:opacity-50">{t("org.analyze")}</button></div>
      </div>
      {orgLoading ? (
        <div className="mt-4 rounded-lg border border-neutral-200 bg-neutral-50 p-4" role="status" aria-live="polite">
          <div className="flex items-center gap-3">
            <span className="inline-block h-5 w-5 animate-spin rounded-full border-2 border-neutral-300 border-t-neutral-900" aria-hidden="true" />
            <p className="text-sm font-medium">{t("orgProgress.title")}</p>
          </div>
          <p className="mt-2 text-sm text-neutral-600">{orgProgress ? t(`orgProgress.${orgProgress.step}`, { defaultValue: t("org.loading") }) : t("org.loading")}</p>
          <div className="mt-3 h-2 overflow-hidden rounded-full bg-neutral-200" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(orgProgress?.percent ?? 0)}>
            <div className="h-full rounded-full bg-neutral-900 transition-[width] duration-300" style={{ width: `${Math.max(0, Math.min(100, orgProgress?.percent ?? 0))}%` }} />
          </div>
          <p className="mt-2 text-xs text-neutral-500">
            {orgProgress ? `${Math.round(orgProgress.percent)} %` : ""}
            {orgProgress && orgProgress.total_files > 0 ? ` · ${t("orgProgress.filesProcessed", { processed: orgProgress.files_processed.toLocaleString(), total: orgProgress.total_files.toLocaleString() })}` : ""}
          </p>
        </div>
      )
        : !orgReport ? <p className="mt-3 text-sm text-neutral-500">{t("org.empty")}</p> : (
        <>
          <p className="mt-3 text-xs text-neutral-500">{t("org.generatedAt", { date: formatDate(orgReport.generated_at) })}</p>
          <div className="mt-4 grid gap-3 md:grid-cols-4">
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3"><p className="flex items-center gap-2 text-xs text-neutral-500">{t("org.kpiUsefulTitle")} <HelpTooltip text={t("help.usefulVsGross")} /></p><p className="mt-1 text-lg font-semibold">{formatBytes(orgReport.useful_size_bytes)}</p><p className="text-xs text-neutral-500">{t("org.kpiUsefulSub", { total: formatBytes(orgReport.total_size_bytes), files: orgReport.total_files.toLocaleString() })}</p></div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3"><p className="flex items-center gap-2 text-xs text-neutral-500">{t("org.kpiRotTitle")} <HelpTooltip text={t("help.rot")} /></p><p className="mt-1 text-lg font-semibold">{formatBytes(orgReport.rot.reclaimable_bytes)} ({orgReport.rot_percent.toFixed(1)} %)</p><p className="text-xs text-neutral-600">{t("org.kpiRotSub", { dup: formatBytes(orgReport.rot.duplicate_wasted_bytes), obs: formatBytes(orgReport.rot.obsolete_bytes), triv: formatBytes(orgReport.rot.trivial_bytes) })}</p></div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3"><p className="flex items-center gap-2 text-xs text-neutral-500">{t("org.kpiDepthTitle")} <HelpTooltip text={t("help.depth")} /></p><p className="mt-1 text-lg font-semibold">{orgReport.max_depth}</p><p className="text-xs text-neutral-500">{t("org.kpiDepthSub", { deep: orgReport.deep_files.toLocaleString(), avg: orgReport.average_depth.toFixed(1) })}</p></div>
            <div className="rounded-lg border border-red-200 bg-red-50 p-3"><p className="flex items-center gap-2 text-xs text-neutral-500">{t("org.kpiDlpTitle")} <HelpTooltip text={t("help.sensitivityRC")} /></p><p className="mt-1 text-lg font-semibold">{orgReport.restricted_files + orgReport.confidential_files}</p><p className="text-xs text-neutral-600">{t("org.kpiDlpSub", { r: orgReport.restricted_files, c: orgReport.confidential_files })}</p></div>
          </div>
          <OrgVolumeCharts t={t} orgReport={orgReport} />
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
          <h3 className="mt-6 flex items-center gap-2 text-sm font-semibold">{t("org.radiography")} <HelpTooltip text={t("help.depth")} /></h3>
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
          <h4 className="mt-4 flex items-center gap-2 text-sm font-semibold">{t("org.catchall")} <HelpTooltip text={t("help.catchall")} /></h4>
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

/** V1.2.2 — panneau de synthèse de la pré-analyse structurelle (dossiers uniquement). */
interface PrescanPanelProps {
  t: TFunction;
  results: PrescanResults | null;
  loading: boolean;
  doneMessage: string | null;
  /** V1.2.7 — bouton d'export PDF paysage de la page Historique. */
  pdfButton?: ReactNode;
}

const PRESCAN_PREVIEW_LIMIT = 10;

function PrescanPanel({ t, results, loading, doneMessage, pdfButton }: PrescanPanelProps) {
  const pathLabel = (relPath: string) => (relPath === "" ? t("prescan.root") : relPath);
  const entryRow = (entry: PrescanEntry) => (
    <tr key={entry.rel_path || entry.modified_at || ""} className="border-b border-neutral-100 align-top">
      <td className="break-words px-2 py-2" title={entry.rel_path}>{truncateMiddle(pathLabel(entry.rel_path))}</td>
      <td className="px-2 py-2">{entry.depth}</td>
      <td className="px-2 py-2">{entry.direct_dir_count}</td>
      <td className="break-words px-2 py-2">{entry.modified_at ? formatDate(entry.modified_at) : t("audit.none")}</td>
    </tr>
  );
  const entriesTable = (rows: PrescanEntry[], emptyKey: string) =>
    rows.length === 0 ? (
      <p className="mt-2 text-sm text-neutral-500">{t(emptyKey)}</p>
    ) : (
      <div className="mt-2 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-neutral-200 text-neutral-500">
              <th className="px-2 py-2 font-medium">{t("prescan.relPath")}</th>
              <th className="px-2 py-2 font-medium">{t("prescan.depth")}</th>
              <th className="px-2 py-2 font-medium">{t("prescan.directDirs")}</th>
              <th className="px-2 py-2 font-medium">{t("prescan.modified")}</th>
            </tr>
          </thead>
          <tbody>{rows.slice(0, PRESCAN_PREVIEW_LIMIT).map(entryRow)}</tbody>
        </table>
        {rows.length > PRESCAN_PREVIEW_LIMIT ? (
          <p className="mt-1 text-xs text-neutral-500">{t("prescan.andMore", { count: (rows.length - PRESCAN_PREVIEW_LIMIT).toLocaleString() })}</p>
        ) : null}
      </div>
    );
  return (
    <section data-pdf-root="history" className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-neutral-900">{t("prescan.title")}</h2>
          <p className="mt-1 text-sm text-neutral-500">{t("prescan.subtitle")}</p>
        </div>
        {results ? pdfButton : null}
      </div>
      {loading ? (
        <p className="mt-3 flex items-center gap-3 text-sm text-neutral-600" role="status" aria-live="polite">
          <span className="inline-block h-5 w-5 animate-spin rounded-full border-2 border-neutral-300 border-t-neutral-900" aria-hidden="true" />
          {t("prescan.running")}
        </p>
      ) : !results ? null : (
        <>
          <div className="mt-4 grid gap-3 md:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-500">{t("prescan.totalDirs")}</p>
              <p className="mt-1 text-lg font-semibold">{results.total_dirs.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-red-200 bg-red-50 p-3">
              <p className="text-xs text-red-700">{t("prescan.dormant")}</p>
              <p className="mt-1 text-lg font-semibold text-red-700">{results.dormant_folders.length.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-600">{t("prescan.old")}</p>
              <p className="mt-1 text-lg font-semibold">{results.old_folders.length.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-600">{t("prescan.deep")}</p>
              <p className="mt-1 text-lg font-semibold">{results.deep_trees.length.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-600">{t("prescan.catchall")}</p>
              <p className="mt-1 text-lg font-semibold">{results.fourre_tout_folders.length.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-500">{t("prescan.duplicates")}</p>
              <p className="mt-1 text-lg font-semibold">{results.potential_duplicates.length.toLocaleString()}</p>
              <p className="text-xs text-neutral-500">{t("prescan.duplicateGroups", { count: results.potential_duplicates.length })}</p>
            </div>
          </div>
          <h3 className="mt-6 text-sm font-semibold">{t("prescan.dormant")}</h3>
          {entriesTable(results.dormant_folders, "prescan.noDormant")}
          <h3 className="mt-6 text-sm font-semibold">{t("prescan.old")}</h3>
          {entriesTable(results.old_folders, "prescan.noOld")}
          <h3 className="mt-6 text-sm font-semibold">{t("prescan.deep")}</h3>
          {entriesTable(results.deep_trees, "prescan.noDeep")}
          <h3 className="mt-6 text-sm font-semibold">{t("prescan.catchall")}</h3>
          {results.fourre_tout_folders.length === 0 ? (
            <p className="mt-2 text-sm text-neutral-500">{t("prescan.noCatchall")}</p>
          ) : (
            <div className="mt-2 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-neutral-200 text-neutral-500">
                    <th className="px-2 py-2 font-medium">{t("prescan.relPath")}</th>
                    <th className="px-2 py-2 font-medium">{t("prescan.category")}</th>
                    <th className="px-2 py-2 font-medium">{t("prescan.depth")}</th>
                    <th className="px-2 py-2 font-medium">{t("prescan.directDirs")}</th>
                    <th className="px-2 py-2 font-medium">{t("prescan.modified")}</th>
                  </tr>
                </thead>
                <tbody>
                  {results.fourre_tout_folders.slice(0, PRESCAN_PREVIEW_LIMIT).map(([entry, category]) => (
                    <tr key={entry.rel_path} className="border-b border-neutral-100 align-top">
                      <td className="break-words px-2 py-2" title={entry.rel_path}>{truncateMiddle(pathLabel(entry.rel_path))}</td>
                      <td className="px-2 py-2"><span className="whitespace-nowrap rounded-full bg-violet-100 px-2 py-0.5 text-xs font-medium text-violet-800">{category}</span></td>
                      <td className="px-2 py-2">{entry.depth}</td>
                      <td className="px-2 py-2">{entry.direct_dir_count}</td>
                      <td className="break-words px-2 py-2">{entry.modified_at ? formatDate(entry.modified_at) : t("audit.none")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {results.fourre_tout_folders.length > PRESCAN_PREVIEW_LIMIT ? (
                <p className="mt-1 text-xs text-neutral-500">{t("prescan.andMore", { count: (results.fourre_tout_folders.length - PRESCAN_PREVIEW_LIMIT).toLocaleString() })}</p>
              ) : null}
            </div>
          )}
          <h3 className="mt-6 text-sm font-semibold">{t("prescan.duplicates")}</h3>
          {results.potential_duplicates.length === 0 ? (
            <p className="mt-2 text-sm text-neutral-500">{t("prescan.noDuplicates")}</p>
          ) : (
            <div className="mt-2 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-neutral-200 text-neutral-500">
                    <th className="px-2 py-2 font-medium">{t("prescan.name")}</th>
                    <th className="px-2 py-2 font-medium">{t("prescan.paths")}</th>
                  </tr>
                </thead>
                <tbody>
                  {results.potential_duplicates.slice(0, PRESCAN_PREVIEW_LIMIT).map(([name, paths]) => (
                    <tr key={name} className="border-b border-neutral-100 align-top">
                      <td className="break-words px-2 py-2 font-medium">{name}</td>
                      <td className="break-words px-2 py-2 text-neutral-600" title={paths.join("\n")}>{paths.map(pathLabel).join(" · ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {results.potential_duplicates.length > PRESCAN_PREVIEW_LIMIT ? (
                <p className="mt-1 text-xs text-neutral-500">{t("prescan.andMore", { count: (results.potential_duplicates.length - PRESCAN_PREVIEW_LIMIT).toLocaleString() })}</p>
              ) : null}
            </div>
          )}
          {doneMessage ? (
            <p className="mt-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700">{doneMessage}</p>
          ) : null}
        </>
      )}
    </section>
  );
}


interface OrgChartSegment {
  label: string;
  value: number;
  cls: string;
}

function OrgStackedBar({ segments, total, ariaLabel }: { segments: OrgChartSegment[]; total: number; ariaLabel: string }) {
  return (
    <div className="flex h-6 w-full overflow-hidden rounded-lg border border-neutral-200" role="img" aria-label={ariaLabel}>
      {segments.map((s) => (
        <div
          key={s.label}
          className={`${s.cls} h-full transition-[width] duration-300`}
          style={{ width: `${total > 0 ? Math.max(0, Math.min(100, (s.value / total) * 100)) : 0}%` }}
          title={s.label}
        />
      ))}
    </div>
  );
}

function OrgVolumeCharts({ t, orgReport }: { t: TFunction; orgReport: OrgDiagnosticReport }) {
  const totalBytes = Math.max(0, orgReport.total_size_bytes);
  const pctText = (v: number) => (totalBytes > 0 ? ((v / totalBytes) * 100).toFixed(1) : "0.0");
  const volumeSegments: OrgChartSegment[] = [
    { label: t("orgCharts.useful"), value: orgReport.useful_size_bytes, cls: "bg-emerald-500" },
    { label: t("orgCharts.duplicates"), value: orgReport.rot.duplicate_wasted_bytes, cls: "bg-violet-500" },
    { label: t("orgCharts.obsolete"), value: orgReport.rot.obsolete_bytes, cls: "bg-amber-500" },
    { label: t("orgCharts.trivial"), value: orgReport.rot.trivial_bytes, cls: "bg-neutral-400" },
  ];
  const totalFiles = Math.max(0, orgReport.total_files);
  const filePct = (c: number) => (totalFiles > 0 ? ((c / totalFiles) * 100).toFixed(1) : "0.0");
  const sensitivitySegments: (OrgChartSegment & { badgeCls: string })[] = [
    { label: t("dlp.public"), value: orgReport.public_files, cls: "bg-sky-500", badgeCls: "bg-sky-100 text-sky-800" },
    { label: t("dlp.internal"), value: orgReport.internal_files, cls: "bg-neutral-400", badgeCls: "bg-neutral-100 text-neutral-700" },
    { label: t("dlp.confidential"), value: orgReport.confidential_files, cls: "bg-amber-500", badgeCls: "bg-amber-100 text-amber-800" },
    { label: t("dlp.restricted"), value: orgReport.restricted_files, cls: "bg-red-500", badgeCls: "bg-red-100 text-red-800" },
  ];
  const maxBranchBytes = orgReport.top_branches.reduce((m, b) => Math.max(m, b.total_bytes), 0);
  return (
    <div className="mt-6 grid gap-6 lg:grid-cols-2">
      <div>
        <h3 className="flex items-center gap-2 text-sm font-semibold">{t("orgCharts.volumeDistribution")} <HelpTooltip text={t("help.rot")} /></h3>
        <div className="mt-2"><OrgStackedBar segments={volumeSegments} total={totalBytes} ariaLabel={t("orgCharts.volumeDistribution")} /></div>
        <ul className="mt-2 space-y-1 text-xs text-neutral-600">
          {volumeSegments.map((s) => (
            <li key={s.label} className="flex flex-wrap items-center gap-2">
              <span className={`inline-block h-2.5 w-2.5 rounded-sm ${s.cls}`} aria-hidden="true" />
              <span>{s.label}</span>
              <span className="font-medium text-neutral-800">{formatBytes(s.value)}</span>
              <span>({pctText(s.value)} %)</span>
            </li>
          ))}
        </ul>
      </div>
      <div>
        <h3 className="flex items-center gap-2 text-sm font-semibold">{t("orgCharts.sensitivityDistribution")} <HelpTooltip text={t("help.sensitivityRC")} /></h3>
        <div className="mt-2"><OrgStackedBar segments={sensitivitySegments} total={totalFiles} ariaLabel={t("orgCharts.sensitivityDistribution")} /></div>
        <ul className="mt-2 space-y-1 text-xs text-neutral-600">
          {sensitivitySegments.map((s) => (
            <li key={s.label} className="flex flex-wrap items-center gap-2">
              <span className={`inline-block h-2.5 w-2.5 rounded-sm ${s.cls}`} aria-hidden="true" />
              <span>{s.label}</span>
              <span className="font-medium text-neutral-800">{s.value.toLocaleString()}</span>
              <span>({filePct(s.value)} %)</span>
              <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${s.badgeCls}`}>{t("orgCharts.files", { count: s.value.toLocaleString(), percent: filePct(s.value) })}</span>
            </li>
          ))}
        </ul>
      </div>
      <div className="lg:col-span-2">
        <h3 className="text-sm font-semibold">{t("orgCharts.topBranchesChart")}</h3>
        {orgReport.top_branches.length === 0 ? (
          <p className="mt-2 text-sm text-neutral-500">{t("org.empty")}</p>
        ) : (
          <ul className="mt-2 space-y-1.5">
            {orgReport.top_branches.map((b) => {
              const widthPct = maxBranchBytes > 0 ? Math.max(1, Math.round((b.total_bytes / maxBranchBytes) * 100)) : 0;
              const barCls = b.restricted_files > 0 ? "bg-red-500" : b.confidential_files > 0 ? "bg-amber-500" : "bg-sky-500";
              const sensitiveLabel = b.restricted_files > 0 ? t("orgCharts.branchSensitiveRestricted") : b.confidential_files > 0 ? t("orgCharts.branchSensitiveConfidential") : t("orgCharts.branchNormal");
              return (
                <li key={b.path} className="flex items-center gap-2 text-xs">
                  <span className="w-64 shrink-0 truncate font-medium text-neutral-700" title={b.path}>{b.path}</span>
                  <div className="h-4 flex-1 overflow-hidden rounded bg-neutral-100">
                    <div className={`h-full ${barCls}`} style={{ width: `${widthPct}%` }} title={`${b.path} — ${formatBytes(b.total_bytes)} (${sensitiveLabel})`} />
                  </div>
                  <span className="w-40 shrink-0 text-right text-neutral-600">{formatBytes(b.total_bytes)} · {b.file_count.toLocaleString()}</span>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}

/** V1.2.1 — panneau « Architecture cible SharePoint (Projection par pôles) ». */
interface TargetProjectionPanelProps {
  t: TFunction;
  selectedSessionId: number | null;
  projection: ProjectionSummary | null;
  projectionLoading: boolean;
  /** V1.2.3 — dernière progression reçue via `projection-progress` (indicateur d'activité). */
  projectionProgress: ProjectionProgressPayload | null;
  onRun: () => void;
  rules: ClassificationRule[];
  rulesOpen: boolean;
  setRulesOpen: React.Dispatch<React.SetStateAction<boolean>>;
  rulesLoading: boolean;
  onSaveRule: (rule: ClassificationRule) => void;
  onDeleteRule: (id: number) => void;
  projectionExportPath: string;
  setProjectionExportPath: React.Dispatch<React.SetStateAction<string>>;
  projectionExportSuccess: string | null;
  onExport: () => void;
  /**
   * V1.2.2 — verrou d'opération unique : désactive le lancement de la
   * projection. V1.2.3 — n'empêche **pas** l'édition de la matrice des
   * pôles pendant le calcul (le backend ne tient plus le verrou DB pendant
   * le calcul/dédoublonnage) : les changements s'appliquent au prochain
   * lancement, l'entrée de projection étant chargée une fois au départ.
   */
  disabled?: boolean;
  /** V1.2.7 — bouton d'export PDF paysage de la page Architecture. */
  pdfButton?: ReactNode;
}

const PROJECTION_SITES = [
  "SITE-RH", "SITE-COMPTA", "SITE-SERVICES-PERSONNE", "SITE-POLE-TECHNIQUE",
  "SITE-COMMUNICATION", "SITE-ENFANCE-JEUNESSE-CULTURE",
  "SITE-PLANIFICATION-TRANSITION", "SITE-TOURISME", "SITE-URBANISME", "SITE-DIRECTION",
] as const;

function TargetProjectionPanel(props: TargetProjectionPanelProps) {
  const { t, selectedSessionId, projection } = props;
  const maxBytes = projection ? Math.max(1, ...projection.sites.map((s) => s.total_bytes)) : 1;
  const blankRule: ClassificationRule = {
    id: 0, name: "", priority: 100, keywords: "", required_sensitivity: null,
    target_site: "", target_library: "Documents", target_subfolder: null, enabled: true,
  };
  const [drafts, setDrafts] = useState<Record<number, ClassificationRule>>({});
  const [newRule, setNewRule] = useState<ClassificationRule>(blankRule);

  function draftOf(rule: ClassificationRule): ClassificationRule {
    return drafts[rule.id] ?? { ...rule };
  }
  function patchDraft(rule: ClassificationRule, patch: Partial<ClassificationRule>) {
    setDrafts((prev) => ({ ...prev, [rule.id]: { ...(prev[rule.id] ?? rule), ...patch } }));
  }
  function patchNew(patch: Partial<ClassificationRule>) {
    setNewRule((prev) => ({ ...prev, ...patch }));
  }

  if (selectedSessionId === null) {
    return (
      <section data-pdf-root="projection" className="mt-4 rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
        <h2 className="text-base font-semibold text-neutral-900">{t("projection.title")}</h2>
        <p className="mt-3 text-sm text-neutral-500">{t("projection.selectSession")}</p>
      </section>
    );
  }

  return (
    <section data-pdf-root="projection" className="mt-4 rounded-xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-neutral-900">{t("projection.title")}</h2>
          <p className="mt-1 max-w-3xl text-sm text-neutral-500">{t("projection.subtitle")}</p>
        </div>
        <div className="flex flex-wrap gap-2">{props.pdfButton}<button
          type="button"
          onClick={props.onRun}
          disabled={props.projectionLoading || props.disabled}
          className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-white hover:bg-violet-700 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {props.projectionLoading ? t("projection.running") : t("projection.run")}
        </button></div>
      </div>

      {/* V1.2.3 — indicateur d'activité temps réel de la projection : spinner,
          étape courante (classification / dédoublonnage / persistance),
          barre animée et compteur de fichiers. Même patron visuel que le
          diagnostic organisationnel (orgProgress). */}
      {props.projectionLoading ? (
        <div className="mt-4 rounded-lg border border-neutral-200 bg-neutral-50 p-4" role="status" aria-live="polite">
          <div className="flex items-center gap-3">
            <span className="inline-block h-5 w-5 animate-spin rounded-full border-2 border-neutral-300 border-t-neutral-900" aria-hidden="true" />
            <p className="text-sm font-medium">{t("projectionProgress.title")}</p>
          </div>
          <p className="mt-2 text-sm text-neutral-600">{props.projectionProgress ? t(`projectionProgress.${props.projectionProgress.step}`, { defaultValue: t("projection.running") }) : t("projection.running")}</p>
          <div className="mt-3 h-2 overflow-hidden rounded-full bg-neutral-200" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(props.projectionProgress?.percent ?? 0)}>
            <div className="h-full rounded-full bg-neutral-900 transition-[width] duration-300" style={{ width: `${Math.max(0, Math.min(100, props.projectionProgress?.percent ?? 0))}%` }} />
          </div>
          <p className="mt-2 text-xs text-neutral-500">
            {props.projectionProgress ? `${Math.round(props.projectionProgress.percent)} %` : ""}
            {props.projectionProgress && props.projectionProgress.total_files > 0 ? ` · ${t("projectionProgress.filesProcessed", { processed: props.projectionProgress.files_processed.toLocaleString(), total: props.projectionProgress.total_files.toLocaleString() })}` : ""}
          </p>
          <p className="mt-2 text-xs text-neutral-500">{t("projectionProgress.matrixHint")}</p>
        </div>
      ) : null}

      <button
        type="button"
        onClick={() => props.setRulesOpen((prev) => !prev)}
        aria-expanded={props.rulesOpen}
        className="mt-3 text-sm font-medium text-neutral-700 underline-offset-2 hover:underline"
      >
        {props.rulesOpen ? "▾" : "▸"} {t("projection.configureToggle")}
      </button>


      {props.rulesOpen ? (
        <div data-pdf-exclude className="mt-3 rounded-lg border border-neutral-200 bg-neutral-50 p-3">
          <p className="text-xs text-neutral-500">{t("projection.configureHint")}</p>
          {/* V1.2.3 — la matrice reste éditable pendant le calcul de la
              projection (backend sans verrou DB prolongé) ; les changements
              sont pris en compte au prochain lancement. */}
          <p className="mt-1 text-xs text-neutral-500">{t("projectionProgress.matrixHint")}</p>
          {props.rulesLoading ? (
            <p className="mt-2 text-sm text-neutral-500">{t("common.loading")}</p>
          ) : (
            <div className="mt-3 space-y-3">
              {props.rules.map((rule) => {
                const draft = draftOf(rule);
                return (
                  <div key={rule.id} className="grid gap-2 rounded-lg border border-neutral-200 bg-white p-3 md:grid-cols-6">
                    <input aria-label={t("projection.ruleName")} value={draft.name} onChange={(e) => patchDraft(rule, { name: e.currentTarget.value })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
                    <input aria-label={t("projection.rulePriority")} type="number" value={draft.priority} onChange={(e) => patchDraft(rule, { priority: Number(e.currentTarget.value) })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
                    <input aria-label={t("projection.ruleKeywords")} value={draft.keywords} onChange={(e) => patchDraft(rule, { keywords: e.currentTarget.value })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500 md:col-span-2" />
                    <select aria-label={t("projection.ruleTargetSite")} value={draft.target_site} onChange={(e) => patchDraft(rule, { target_site: e.currentTarget.value })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500">
                      {PROJECTION_SITES.map((site) => (
                        <option key={site} value={site}>{site}</option>
                      ))}
                    </select>
                    <div className="flex flex-wrap items-center gap-2">
                      <input aria-label={t("projection.ruleTargetSubfolder")} placeholder="{sub_pole}" value={draft.target_subfolder ?? ""} onChange={(e) => patchDraft(rule, { target_subfolder: e.currentTarget.value || null })} className="min-w-0 flex-1 rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
                      <label className="flex items-center gap-1 text-xs text-neutral-600">
                        <input type="checkbox" checked={draft.enabled} onChange={(e) => patchDraft(rule, { enabled: e.currentTarget.checked })} />
                        {t("projection.ruleEnabled")}
                      </label>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 md:col-span-6">
                      <select aria-label={t("projection.ruleRequiredSensitivity")} value={draft.required_sensitivity ?? ""} onChange={(e) => patchDraft(rule, { required_sensitivity: e.currentTarget.value || null })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500">
                        <option value="">{t("projection.ruleNone")}</option>
                        <option value="restricted">{t("dlp.restricted")}</option>
                        <option value="confidential">{t("dlp.confidential")}</option>
                      </select>
                      <input aria-label={t("projection.ruleTargetLibrary")} value={draft.target_library} onChange={(e) => patchDraft(rule, { target_library: e.currentTarget.value })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
                      <button type="button" onClick={() => props.onSaveRule(draft)} className="rounded-lg bg-neutral-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-neutral-700">{t("projection.ruleSave")}</button>
                      <button type="button" onClick={() => props.onDeleteRule(rule.id)} className="rounded-lg border border-red-300 bg-red-50 px-3 py-1.5 text-sm font-medium text-red-700 hover:bg-red-100">{t("projection.ruleDelete")}</button>
                    </div>
                  </div>
                );
              })}
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    props.onSaveRule(newRule);
                    setNewRule(blankRule);
                  }}
                  className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-sm font-medium hover:bg-neutral-100"
                >
                  {t("projection.ruleAdd")}
                </button>
                <input aria-label={t("projection.ruleName")} placeholder={t("projection.ruleName")} value={newRule.name} onChange={(e) => patchNew({ name: e.currentTarget.value })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
                <input aria-label={t("projection.ruleTargetSite")} placeholder="SITE-…" value={newRule.target_site} onChange={(e) => patchNew({ target_site: e.currentTarget.value })} className="rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
                <input aria-label={t("projection.ruleKeywords")} placeholder={t("projection.ruleKeywords")} value={newRule.keywords} onChange={(e) => patchNew({ keywords: e.currentTarget.value })} className="min-w-64 flex-1 rounded-lg border border-neutral-300 px-2 py-1.5 text-sm outline-none focus:border-neutral-500" />
              </div>
            </div>
          )}
        </div>
      ) : null}

      {projection === null ? (
        props.projectionLoading ? null : (
          <p className="mt-3 text-sm text-neutral-500">{t("projection.empty")}</p>
        )
      ) : (
        <>
          <p className="mt-3 text-xs text-neutral-500">{t("projection.generatedAt", { date: formatDate(projection.generated_at) })}</p>
          <div className="mt-4 grid gap-3 md:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-500">{t("projection.totalToMigrate")}</p>
              <p className="mt-1 text-lg font-semibold">{projection.total_files.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-500">{t("projection.totalVolume")}</p>
              <p className="mt-1 text-lg font-semibold">{formatBytes(projection.total_bytes)}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-600">{t("projection.dedupGain")}</p>
              <p className="mt-1 text-lg font-semibold">{formatBytes(projection.deduplicated_bytes)}</p>
              <p className="text-xs text-neutral-600">×{projection.deduplicated_count.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-600">{t("projection.rotArchived")}</p>
              <p className="mt-1 text-lg font-semibold">{formatBytes(projection.rot_bytes)}</p>
              <p className="text-xs text-neutral-600">×{projection.rot_archived_count.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-red-200 bg-red-50 p-3">
              <p className="text-xs text-red-700">{t("projection.restrictedRouted")}</p>
              <p className="mt-1 text-lg font-semibold text-red-700">{projection.restricted_count.toLocaleString()}</p>
            </div>
            <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-3">
              <p className="text-xs text-neutral-500">{t("projection.unclassified")}</p>
              <p className="mt-1 text-lg font-semibold">{projection.unclassified_count.toLocaleString()}</p>
            </div>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-neutral-200 text-neutral-500">
                  <th className="px-2 py-2 font-medium">{t("projection.site")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.volume")}</th>
                  <th className="px-2 py-2 font-medium">{t("sessions.files")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.filesWork")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.filesToolbox")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.filesOther")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.dedupCount")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.rotCount")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.restrictedCount")}</th>
                  <th className="px-2 py-2 font-medium">{t("projection.unclassified")}</th>
                </tr>
              </thead>
              <tbody>
                {projection.sites.map((site) => (
                  <tr key={site.target_site} className="border-b border-neutral-100 align-top">
                    <td className="px-2 py-2 font-medium">{site.target_site}</td>
                    <td className="min-w-44 px-2 py-2">
                      <div className="flex items-center gap-2">
                        <div className="h-2.5 flex-1 rounded-full bg-neutral-100">
                          <div className="h-2.5 rounded-full bg-neutral-900" style={{ width: `${Math.max(0, (site.total_bytes / maxBytes) * 100).toFixed(1)}%` }} />
                        </div>
                        <span className="whitespace-nowrap text-xs text-neutral-600">{formatBytes(site.total_bytes)}</span>
                      </div>
                    </td>
                    <td className="px-2 py-2">{site.total_files.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.work_files_count.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.toolbox_files_count.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.other_files_count.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.deduplicated_count.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.rot_archived_count.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.restricted_count.toLocaleString()}</td>
                    <td className="px-2 py-2">{site.unclassified_count.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <p className="mt-3 text-xs text-neutral-500">{t("projection.note")}</p>

          <div className="mt-4 grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
            <div>
              <label htmlFor="projection-export-path" className="mb-1 block text-sm text-neutral-600">
                {t("projection.exportPathLabel")}
              </label>
              <input
                id="projection-export-path"
                type="text"
                value={props.projectionExportPath}
                onChange={(e) => props.setProjectionExportPath(e.currentTarget.value)}
                placeholder={t("projection.exportPathPlaceholder")}
                className="w-full rounded-lg border border-neutral-300 px-3 py-1.5 text-sm outline-none focus:border-neutral-500"
              />
            </div>
            <button
              type="button"
              onClick={props.onExport}
              className="rounded-lg border border-neutral-300 bg-white px-4 py-2 text-sm font-medium hover:bg-neutral-100"
            >
              {t("projection.exportPlan")}
            </button>
          </div>
          {props.projectionExportSuccess ? (
            <p className="mt-3 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-700">{props.projectionExportSuccess}</p>
          ) : null}
        </>
      )}
    </section>
  );
}
