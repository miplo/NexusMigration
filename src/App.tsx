import { useCallback, useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useTranslation } from "react-i18next";
import { getVersion } from "@tauri-apps/api/app";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { relaunch } from "@tauri-apps/plugin-process";
import { check as checkForUpdate, type Update } from "@tauri-apps/plugin-updater";
import AnalysisSwitcher from "./components/AnalysisSwitcher";
import Icon, { type IconName } from "./components/Icon";
import ReleaseNotes from "./components/ReleaseNotes";
import RulesDialog from "./components/RulesDialog";
import { Button, Loading, Modal, PdfModeContext, Toasts, type Toast } from "./components/ui";
import { ANALYSIS_VIEWS, type AnalysisData, type Task, type View } from "./lib/analysis";
import { diagnosticMarkdown } from "./lib/export";
import { errorText, folderName, formatDate, formatNumber } from "./lib/format";
import { exportNodesToLandscapePdf } from "./utils/pdfReport";
import type { AuditIssue, ClassificationRule, ContentCount, DecisionProgress, LatestPrescan, OrgAnalysisProgressPayload, OrgDiagnosticReport, PrescanResults, ProjectionProgressPayload, ProjectionSummary, RecoveryInfo, ScannedFile, ScanProgressPayload, Session } from "./types/migration";
import Analyses from "./views/Analyses";
import Diagnostic from "./views/Diagnostic";
import Names from "./views/Names";
import NewAnalysis from "./views/NewAnalysis";
import Overview from "./views/Overview";
import Sensitive from "./views/Sensitive";
import Structure from "./views/Structure";
import Target from "./views/Target";

const VIEW_ICONS: Record<View, IconName> = { new: "plus", list: "list", overview: "overview", structure: "structure", names: "names", sensitive: "shield", diagnostic: "diagnostic", target: "target" };

async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binary = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  return btoa(binary);
}

function App() {
  const { t, i18n } = useTranslation();
  const [view, setView] = useState<View>("overview");
  const [sessions, setSessions] = useState<Session[] | null>(null);
  const [data, setData] = useState<AnalysisData | null>(null);
  const [task, setTask] = useState<Task | null>(null);
  const [stopping, setStopping] = useState(false);
  const [path, setPath] = useState("");
  const [prescan, setPrescan] = useState<LatestPrescan | null>(null);
  const [toDelete, setToDelete] = useState<Session | null>(null);
  const [rules, setRules] = useState<ClassificationRule[] | null>(null);
  const [notes, setNotes] = useState<string | null>(null);
  const [pdfMode, setPdfMode] = useState(false);
  const [version, setVersion] = useState("");
  const [years, setYears] = useState(5);
  const [readContents, setReadContents] = useState(() => { try { return localStorage.getItem("readContents") !== "no"; } catch { return true; } });
  const [update, setUpdate] = useState<Update | null>(null);
  const [updateState, setUpdateState] = useState<"idle" | "checking" | "installing">("idle");
  const [updatePercent, setUpdatePercent] = useState<number | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastId = useRef(0);
  const selectedRef = useRef<number | null>(null);
  const started = useRef(false);

  const selectedId = data?.sessionId ?? null;
  const session = sessions?.find((s) => s.id === selectedId) ?? null;
  const busy = task !== null;

  const notify = useCallback((tone: Toast["tone"], message: string, file?: string) => {
    toastId.current += 1;
    const toast = { id: toastId.current, tone, message, file };
    // Un même message n'est jamais empilé deux fois.
    setToasts((all) => [...all.filter((x) => x.message !== message), toast].slice(-4));
  }, []);
  const fail = useCallback((e: unknown) => notify("bad", errorText(e)), [notify]);

  const loadSessions = useCallback(async () => {
    const list = await invoke<Session[]>("list_sessions");
    list.sort((a, b) => b.id - a.id);
    setSessions(list);
    return list;
  }, []);

  /** Affiche une analyse sans changer de page, et lit toutes ses données. */
  const select = useCallback((id: number | null) => {
    selectedRef.current = id;
    if (id === null) {
      setData(null);
      return;
    }
    setData({ sessionId: id });
    // Une réponse arrivée après un changement d'analyse est ignorée.
    const patch = (values: Partial<AnalysisData>) => {
      if (selectedRef.current === id) setData((d) => (d && d.sessionId === id ? { ...d, ...values } : d));
    };
    const read = async <T,>(command: string, apply: (value: T) => Partial<AnalysisData>, fallback: Partial<AnalysisData>) => {
      try {
        patch(apply(await invoke<T>(command, { sessionId: String(id) })));
      } catch (e) {
        if (selectedRef.current !== id) return;
        patch(fallback);
        fail(e);
      }
    };
    void read<PrescanResults>("get_session_structure", (structure) => ({ structure }), {});
    void read<AuditIssue[]>("get_audit_issues", (issues) => ({ issues }), {});
    void read<ScannedFile[]>("list_sensitive_files", (sensitive) => ({ sensitive }), {});
    void read<OrgDiagnosticReport | null>("get_org_report", (org) => ({ org }), { org: null });
    void read<ProjectionSummary | null>("get_projection_summary", (projection) => ({ projection }), { projection: null });
    void read<DecisionProgress[]>("get_decision_progress", (progress) => ({ progress }), {});
    void read<ContentCount[]>("get_content_counts", (content) => ({ content }), {});
  }, [fail]);

  const patchCurrent = (id: number, values: Partial<AnalysisData>) => setData((d) => (d && d.sessionId === id ? { ...d, ...values } : d));

  const searchUpdate = useCallback(async (silent: boolean) => {
    if (!isTauri()) return;
    setUpdateState("checking");
    try {
      const found = await checkForUpdate();
      if (found) setUpdate(found);
      else if (!silent) notify("good", t("update.upToDate"));
    } catch (e) {
      // Au démarrage, une recherche impossible ne mérite pas d'interrompre.
      if (!silent) {
        const reason = errorText(e);
        notify("bad", /valid release JSON|404|not found/i.test(reason) ? t("update.unavailable") : t("update.failed", { reason }));
      }
    } finally {
      setUpdateState("idle");
    }
  }, [notify, t]);

  useEffect(() => {
    // StrictMode monte deux fois en développement.
    if (started.current) return;
    started.current = true;
    loadSessions()
      .then((list) => {
        if (list.length > 0) select(list[0].id);
        else setView("new");
      })
      .catch((e) => { setSessions([]); fail(e); });
    invoke<LatestPrescan | null>("get_latest_prescan").then(setPrescan).catch(() => undefined);
    invoke<number>("get_obsolete_years").then(setYears).catch(() => undefined);
    invoke<RecoveryInfo>("get_recovery_info")
      .then((info) => { if (info.recovered_count > 0) notify("info", t("recovery", { count: info.recovered_count })); })
      .catch(() => undefined);
    if (isTauri()) void getVersion().then(setVersion).catch(() => undefined);
    void searchUpdate(true);
  }, [fail, loadSessions, notify, searchUpdate, select, t]);

  useEffect(() => {
    document.documentElement.lang = i18n.language?.startsWith("en") ? "en" : "fr";
  }, [i18n.language]);

  // Avancement des opérations longues, émis par le moteur.
  useEffect(() => {
    const stops = [
      listen<ScanProgressPayload>("scan-progress", ({ payload }) => {
        if (payload.finished) return;
        const scan = { files: payload.files_scanned, dirs: payload.dirs_scanned, bytes: payload.total_size_bytes, errors: payload.errors, issues: payload.issues_found, sensitive: payload.sensitive_files_found };
        setTask((cur) => (cur?.kind === "scan" ? { ...cur, scan, detail: payload.current_path } : cur));
      }),
      ...(["org", "projection"] as const).map((kind) =>
        listen<OrgAnalysisProgressPayload | ProjectionProgressPayload>(kind === "org" ? "org-analysis-progress" : "projection-progress", ({ payload }) => {
          setTask((cur) => (cur?.kind === kind ? { ...cur, percent: payload.percent, step: payload.step } : cur));
        }),
      ),
    ];
    return () => stops.forEach((stop) => void stop.then((off) => off()).catch(() => undefined));
  }, []);

  /** Une seule opération longue à la fois ; le moteur la refuse aussi de son côté. */
  async function run(next: Task, work: () => Promise<void>) {
    if (task) return;
    setStopping(false);
    setTask(next);
    try {
      await work();
    } catch (e) {
      if (errorText(e) === "operation_stopped") notify("info", t("task.stopped"));
      else fail(e);
    } finally {
      setTask(null);
    }
  }

  const changeReadContents = (on: boolean) => {
    setReadContents(on);
    try { localStorage.setItem("readContents", on ? "yes" : "no"); } catch { /* stockage indisponible */ }
  };
  const startScan = (source: string, contents = readContents) => {
    const sourcePath = source.trim();
    if (!sourcePath) return;
    setPath(sourcePath);
    void run({ kind: "scan", folder: sourcePath, scan: { files: 0, dirs: 0, bytes: 0, errors: 0, issues: 0, sensitive: 0 } }, async () => {
      try {
        const id = await invoke<number>("start_scan", { sourcePath, readContents: contents });
        const list = await loadSessions();
        select(id);
        setView("overview");
        const cancelled = list.find((s) => s.id === id)?.status === "cancelled";
        notify(cancelled ? "info" : "good", t(cancelled ? "task.scanStopped" : "task.scanDone", { name: folderName(sourcePath) }));
      } catch (e) {
        await loadSessions();
        throw e;
      }
    });
  };

  const startPrescan = () => {
    const rootPath = path.trim();
    if (!rootPath) return;
    void run({ kind: "prescan", folder: rootPath }, async () => {
      const results = await invoke<PrescanResults>("prescan_folder_structure", { rootPath });
      setPrescan({ root_path: rootPath, generated_at: new Date().toISOString(), results });
    });
  };

  const startDiagnostic = () => {
    if (!session) return;
    const { id, source_path } = session;
    setView("diagnostic");
    void run({ kind: "org", folder: source_path }, async () => {
      patchCurrent(id, { org: await invoke<OrgDiagnosticReport>("analyze_organization", { sessionId: String(id) }) });
    });
  };

  const startProjection = () => {
    if (!session) return;
    const { id, source_path } = session;
    setView("target");
    void run({ kind: "projection", folder: source_path }, async () => {
      patchCurrent(id, { projection: await invoke<ProjectionSummary>("run_target_projection", { sessionId: String(id) }) });
      await refreshDecisions(id);
    });
  };
  const refreshDecisions = async (id: number) => {
    try {
      patchCurrent(id, { progress: await invoke<DecisionProgress[]>("get_decision_progress", { sessionId: String(id) }) });
    } catch (e) {
      fail(e);
    }
  };
  const changeYears = async (value: number) => {
    try {
      await invoke("set_obsolete_years", { years: value });
      setYears(value);
    } catch (e) {
      fail(e);
    }
  };

  const stopTask = () => {
    setStopping(true);
    invoke("cancel_active_scan").catch(fail);
  };

  async function browse() {
    try {
      const picked = await openDialog({ directory: true, defaultPath: path.trim() || undefined, title: t("new.browseTitle") });
      if (typeof picked === "string") setPath(picked);
    } catch (e) {
      fail(e);
    }
  }

  /** Demande où enregistrer, puis écrit ; ne fait rien si l'on annule. */
  async function exportTo(baseName: string, filters: { name: string; extensions: string[] }[], write: (target: string) => Promise<unknown>) {
    try {
      const name = `${baseName}-${folderName(session?.source_path ?? "").replace(/[\\/:*?"<>|]/g, "-")}`;
      const target = await saveDialog({ defaultPath: `${name}.${filters[0].extensions[0]}`, filters });
      if (!target) return;
      await write(target);
      notify("good", t("toast.saved"), target);
    } catch (e) {
      fail(e);
    }
  }
  const CSV = [{ name: "CSV (Excel)", extensions: ["csv"] }];
  const exportCsv = (command: string, baseName: string) => () => {
    if (session) void exportTo(baseName, CSV, (outputPath) => invoke(command, { sessionId: String(session.id), outputPath }));
  };
  const exportDiagnostic = () => {
    const org = data?.org;
    if (!org) return;
    void exportTo("diagnostic", [{ name: "Markdown", extensions: ["md"] }, { name: "JSON", extensions: ["json"] }], (outputPath) =>
      invoke("save_text_report", { outputPath, content: outputPath.toLowerCase().endsWith(".json") ? JSON.stringify(org, null, 2) : diagnosticMarkdown(org, t) }));
  };

  async function exportPdf() {
    if (!session || pdfMode) return;
    // Le mode PDF doit être rendu avant la capture.
    flushSync(() => setPdfMode(true));
    try {
      const nodes = Array.from(document.querySelectorAll<HTMLElement>("main [data-pdf-root]"));
      const { blob, fileName } = await exportNodesToLandscapePdf(nodes, {
        title: `${t(`nav.${view}`)} – ${folderName(session.source_path)}`,
        fileName: `nexusmigration-${t(`pdf.${view}`)}`,
        footerText: `NexusMigration ${version ? `v${version}` : ""} – ${t("pdf.analysisOf", { date: formatDate(session.created_at) })}`,
        pageLabel: "Page",
        generatedAtLabel: t("pdf.generatedAt"),
      });
      const saved = await invoke<string>("save_pdf_report", { fileName, contentBase64: await blobToBase64(blob) });
      notify("good", t("toast.saved"), saved);
    } catch (e) {
      notify("bad", t("pdf.failed", { reason: errorText(e) }));
    } finally {
      setPdfMode(false);
    }
  }

  async function confirmDelete() {
    if (!toDelete) return;
    const { id } = toDelete;
    setToDelete(null);
    try {
      await invoke("delete_session", { sessionId: String(id) });
      const list = await loadSessions();
      if (selectedRef.current === id) select(list[0]?.id ?? null);
    } catch (e) {
      fail(e);
    }
  }

  const openRules = () => void invoke<ClassificationRule[]>("list_classification_rules").then(setRules).catch(fail);
  const saveRule = async (rule: ClassificationRule) => {
    try {
      await invoke("save_classification_rule", { rule });
      setRules(await invoke<ClassificationRule[]>("list_classification_rules"));
      notify("good", t("rules.saved"));
      return true;
    } catch (e) {
      fail(e);
      return false;
    }
  };
  const deleteRule = async (ruleId: number) => {
    try {
      await invoke("delete_classification_rule", { ruleId });
      setRules(await invoke<ClassificationRule[]>("list_classification_rules"));
    } catch (e) {
      fail(e);
    }
  };

  async function installUpdate() {
    if (!update) return;
    setUpdateState("installing");
    setUpdatePercent(null);
    let total = 0;
    let received = 0;
    try {
      await update.downloadAndInstall((event) => {
        if (event.event === "Started") total = event.data.contentLength ?? 0;
        else if (event.event === "Progress") {
          received += event.data.chunkLength;
          if (total > 0) setUpdatePercent(Math.min(100, Math.round((received / total) * 100)));
        }
      }, { restartAfterInstall: true });
      await relaunch();
    } catch (e) {
      notify("bad", t("update.installFailed", { reason: errorText(e) }));
    } finally {
      setUpdateState("idle");
    }
  }
  const dismissUpdate = () => {
    void update?.close().catch(() => undefined);
    setUpdate(null);
  };

  const changeLanguage = (lang: string) => {
    void i18n.changeLanguage(lang);
    try { localStorage.setItem("lang", lang); } catch { /* stockage indisponible */ }
  };

  const counts: Partial<Record<View, number>> = { names: data?.issues?.length, sensitive: data?.sensitive?.length };
  const isAnalysisView = (ANALYSIS_VIEWS as readonly View[]).includes(view);
  const shown: View = isAnalysisView && !session ? "list" : view;

  const navItem = (item: View, disabled = false) => (
    <button key={item} type="button" disabled={disabled} aria-current={shown === item ? "page" : undefined} onClick={() => setView(item)} className={`flex h-10 w-full items-center gap-3 rounded-l-lg px-3 text-left font-medium disabled:cursor-not-allowed disabled:opacity-45 ${shown === item ? "folder-tab" : "text-white/85 hover:bg-binder-soft hover:text-white"}`}>
      <Icon name={VIEW_ICONS[item]} className={`h-[18px] w-[18px] ${shown === item ? "text-action" : "text-manila"}`} />
      <span className="flex-1">{t(`nav.${item}`)}</span>
      {counts[item] ? <span className={`tabular-nums text-xs ${shown === item ? "text-muted" : "text-white/70"}`}>{formatNumber(counts[item])}</span> : null}
    </button>
  );
  // Une nouvelle page s'ouvre en haut ; changer d'analyse garde la position.
  const mainRef = useRef<HTMLElement>(null);
  useEffect(() => {
    // Accolades nécessaires : `scrollTo` renvoie une promesse dans les WebView
    // récentes, que React prendrait pour une fonction de nettoyage.
    void mainRef.current?.scrollTo(0, 0);
  }, [shown]);
  const props = session && data ? { session, data, busy, task } : null;

  return (
    <PdfModeContext.Provider value={pdfMode}>
      <div className="flex h-screen overflow-hidden">
        <aside className="on-binder flex w-60 shrink-0 flex-col overflow-y-auto bg-binder pl-3 text-white">
          <div className="flex items-center gap-2.5 px-2 pb-4 pt-5">
            <svg viewBox="176 262 676 484" className="h-7 w-8 shrink-0" aria-hidden="true">
              <path d="M176 318a56 56 0 0 1 56-56h196a56 56 0 0 1 42 19l50 57h272a56 56 0 0 1 56 56v312a56 56 0 0 1-56 56H232a56 56 0 0 1-56-56z" fill="#f2c14e" />
              <path d="M330 550h300M552 432l124 118-124 118" fill="none" stroke="#17354f" strokeWidth="84" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span className="text-[17px] font-semibold">NexusMigration</span>
          </div>
          <nav aria-label={t("nav.label")} className="space-y-0.5">
            {navItem("new")}
            {navItem("list")}
            <p className="px-3 pb-1.5 pt-5 text-[13px] text-white/70">{t("nav.current")}</p>
            {ANALYSIS_VIEWS.map((item) => navItem(item, !session))}
          </nav>
          <div className="mt-auto space-y-3 py-4 pr-3">
            {task ? (
              <div className="rounded-md bg-binder-soft p-3" role="status">
                <p className="font-semibold">{t(`task.${task.kind}`)}</p>
                <p className="truncate text-white/80" title={task.folder}>{folderName(task.folder)}</p>
                <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-binder" role="progressbar" aria-label={t(`task.${task.kind}`)} aria-valuemin={0} aria-valuemax={100} aria-valuenow={task.percent === undefined ? undefined : Math.round(task.percent)}>
                  <div className={`h-full rounded-full bg-manila ${task.percent === undefined ? "w-1/3 animate-pulse" : "transition-[width]"}`} style={task.percent === undefined ? undefined : { width: `${task.percent}%` }} />
                </div>
                {task.step ? <p className="mt-1.5 text-xs text-white/80">{t(`step.${task.step}`)}</p> : task.scan ? <p className="mt-1.5 text-xs text-white/80">{t("common.files", { count: task.scan.files, files: formatNumber(task.scan.files) })}</p> : null}
                <button type="button" onClick={stopTask} disabled={stopping} className="mt-2 w-full rounded border border-white/40 py-1 text-sm font-medium hover:bg-binder disabled:opacity-60">{stopping ? t("task.stopping") : t("task.stop")}</button>
              </div>
            ) : null}
            <button type="button" onClick={() => void searchUpdate(false)} disabled={updateState !== "idle"} className="flex w-full items-center gap-3 rounded-md px-3 py-1.5 text-left text-white/85 hover:bg-binder-soft hover:text-white disabled:opacity-60"><Icon name="refresh" />{updateState === "checking" ? t("update.checking") : t("update.check")}</button>
            <button type="button" onClick={() => void invoke<string>("get_release_notes", { lang: i18n.language }).then(setNotes).catch(fail)} className="flex w-full items-center gap-3 rounded-md px-3 py-1.5 text-left text-white/85 hover:bg-binder-soft hover:text-white"><Icon name="help" />{t("notes.open")}</button>
            <div className="flex items-center justify-between px-3 text-xs text-white/70">
              <span>{version ? `Version ${version}` : ""}</span>
              <span className="flex gap-1" role="group" aria-label={t("nav.language")}>
                {(["fr", "en"] as const).map((lang) => (
                  <button key={lang} type="button" aria-pressed={i18n.language.startsWith(lang)} onClick={() => changeLanguage(lang)} className={`rounded px-1.5 py-0.5 ${i18n.language.startsWith(lang) ? "bg-white/20 font-semibold text-white" : "hover:bg-binder-soft"}`}>{lang.toUpperCase()}</button>
                ))}
              </span>
            </div>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          {update ? (
            <div className="flex flex-wrap items-center gap-3 border-b border-manila bg-manila/25 px-7 py-2.5" role="status">
              <span className="mr-auto"><strong>{t("update.available", { version: update.version })}</strong> {updateState === "installing" ? t("update.installing", { percent: updatePercent ?? 0 }) : t("update.current", { version: update.currentVersion })}</span>
              <Button variant="primary" onClick={() => void installUpdate()} disabled={updateState === "installing" || busy}>{t("update.install")}</Button>
              <Button onClick={dismissUpdate} disabled={updateState === "installing"}>{t("update.later")}</Button>
            </div>
          ) : null}
          <main ref={mainRef} className="flex-1 overflow-y-auto">
            <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-b border-line bg-surface px-7 py-3.5">
              <h1 className="text-2xl font-semibold">{t(`nav.${shown}`)}</h1>
              {props && isAnalysisView && sessions ? (
                <div className="flex items-center gap-3">
                  <AnalysisSwitcher sessions={sessions} selected={props.session} onSelect={select} />
                  <Button icon="file" className="h-11" onClick={() => void exportPdf()} disabled={pdfMode}>{pdfMode ? t("pdf.running") : t("pdf.export")}</Button>
                </div>
              ) : null}
            </header>
            <div className="mx-auto max-w-[1500px] px-7 py-6">
              {sessions === null ? <Loading /> : null}
              {shown === "new" ? <NewAnalysis path={path} onPathChange={setPath} readContents={readContents} onReadContents={changeReadContents} onBrowse={() => void browse()} onScan={(source) => startScan(source)} onPrescan={startPrescan} task={task} prescan={prescan} /> : null}
              {shown === "list" && sessions ? <Analyses sessions={sessions} selectedId={selectedId} busy={busy} onOpen={(id) => { if (id !== selectedId) select(id); setView("overview"); }} onDelete={setToDelete} onNew={() => setView("new")} /> : null}
              {props && shown === "overview" ? <Overview {...props} years={years} onOpen={setView} onDiagnose={startDiagnostic} onProject={startProjection} onRescan={() => { setView("new"); startScan(props.session.source_path); }} /> : null}
              {props && shown === "structure" ? <Structure {...props} /> : null}
              {props && shown === "names" ? <Names {...props} onExport={exportCsv("export_audit_csv", "compatibilite")} /> : null}
              {props && shown === "sensitive" ? <Sensitive {...props} onExport={exportCsv("export_sensitive_csv", "donnees-sensibles")} onRescan={() => { setView("new"); startScan(props.session.source_path, true); }} /> : null}
              {props && shown === "diagnostic" ? <Diagnostic {...props} years={years} onYears={(value) => void changeYears(value)} onRun={startDiagnostic} onExport={exportDiagnostic} /> : null}
              {props && shown === "target" ? <Target {...props} years={years} onYears={(value) => void changeYears(value)} onDecided={() => void refreshDecisions(props.session.id)} onRun={startProjection} onExport={exportCsv("export_target_migration_csv", "plan-de-migration")} onEditRules={openRules} /> : null}
            </div>
          </main>
        </div>
      </div>

      {rules ? <RulesDialog rules={rules} onSave={saveRule} onDelete={deleteRule} onClose={() => setRules(null)} /> : null}
      {notes !== null ? <Modal wide title={t("notes.title")} onClose={() => setNotes(null)}><ReleaseNotes markdown={notes} /></Modal> : null}
      {toDelete ? (
        <Modal title={t("delete.title")} onClose={() => setToDelete(null)} footer={<><Button onClick={() => setToDelete(null)}>{t("common.cancel")}</Button><Button variant="danger" onClick={() => void confirmDelete()}>{t("delete.confirm")}</Button></>}>
          <p className="font-semibold [overflow-wrap:anywhere]">{toDelete.source_path}</p>
          <p className="text-muted">{formatDate(toDelete.created_at)}</p>
          <p className="mt-3">{t("delete.body")}</p>
        </Modal>
      ) : null}
      <Toasts toasts={toasts} onClose={(id) => setToasts((all) => all.filter((x) => x.id !== id))} onOpen={(file) => void invoke("open_report", { path: file }).catch(fail)} onReveal={(file) => void revealItemInDir(file).catch(fail)} />
    </PdfModeContext.Provider>
  );
}

export default App;
