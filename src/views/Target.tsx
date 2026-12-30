import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { invoke } from "@tauri-apps/api/core";
import DecisionDialog from "../components/DecisionDialog";
import ObsoleteYears from "../components/ObsoleteYears";
import { Badge, Button, DataTable, Empty, LevelBadge, Loading, Meter, Panel, PathText, Segments, type Column, type Tone } from "../components/ui";
import { thresholdYears, TO_DECIDE, type ViewProps } from "../lib/analysis";
import { errorText, formatBytes, formatDate, formatNumber, formatPercent } from "../lib/format";
import { reasonText } from "../lib/reasons";
import type { DecisionChoice, FileDecision, PlanFile, ProjectionAction, ProjectionSummary } from "../types/migration";

const ACTIONS: ProjectionAction[] = ["migrate", "arbitrate", "separate", "classify", "examine", "duplicate", "empty"];

const CHOICE_TONE: Record<DecisionChoice, Tone> = { migrate: "good", keep: "info", archive: "info", delete: "bad", waiting: "warning" };
type DecisionFilter = "all" | "open" | "done";
/** Une décision en attente, ou antérieure à une modification du fichier, reste à prendre. */
const isDone = (f: PlanFile) => f.decision !== null && f.decision.choice !== "waiting" && !f.decision.outdated;

function DecisionCell({ decision, onEdit }: { decision: FileDecision | null; onEdit: () => void }) {
  const { t } = useTranslation();
  if (!decision) return <Button variant="ghost" className="-my-1 px-2" onClick={onEdit}>{t("decision.decide")}</Button>;
  const who = [decision.target, decision.owner].filter(Boolean).join(" ; ");
  return (
    <button type="button" onClick={onEdit} title={t("decision.edit")} className="rounded text-left hover:underline">
      <Badge tone={CHOICE_TONE[decision.choice]}>{t(`decision.${decision.choice}`)}</Badge>
      {who ? <span className="mt-1 block [overflow-wrap:anywhere]">{who}</span> : null}
      {decision.comment ? <span className="mt-1 line-clamp-2 block text-muted [overflow-wrap:anywhere]">{decision.comment}</span> : null}
      {decision.outdated ? <span className="mt-1 block font-medium text-amber-900">{t("decision.outdated")}</span> : null}
    </button>
  );
}

/** Fichiers d'une catégorie du plan, lus à la demande. */
function PlanFiles({ projection, action, onDecided }: { projection: ProjectionSummary; action: ProjectionAction; onDecided: () => void }) {
  const { t } = useTranslation();
  const [files, setFiles] = useState<PlanFile[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<DecisionFilter>("all");
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [editing, setEditing] = useState<PlanFile[] | null>(null);
  const done = useMemo(() => (files ?? []).filter(isDone).length, [files]);
  const rows = useMemo(() => (files ?? []).filter((f) => filter === "all" || isDone(f) === (filter === "done")), [files, filter]);
  const owners = useMemo(() => [...new Set((files ?? []).flatMap((f) => (f.decision?.owner ? [f.decision.owner] : [])))].sort(), [files]);
  useEffect(() => {
    let current = true;
    invoke<PlanFile[]>("list_plan_files", { sessionId: String(projection.session_id), action })
      .then((rows) => { if (current) setFiles(rows); })
      .catch((e) => { if (current) setError(errorText(e)); });
    return () => { current = false; };
  }, [projection, action]);
  if (error) return <p role="alert" className="py-4 text-red-800">{error}</p>;
  if (!files) return <Loading />;

  const reason = (f: PlanFile) => {
    const value = f.projection_reason ?? "";
    if (action === "examine") return formatDate(value, false);
    if (action === "duplicate") return <PathText path={value} />;
    if (action === "arbitrate") return reasonText(value, t);
    if (action === "separate") return <><span className="block font-medium">{t(`issueType.${value}`)}</span><span className="text-muted">{t(`issueAdvice.${value}`)}</span></>;
    return value;
  };
  const columns: Column<PlanFile>[] = [
    { key: "path", label: t("fields.path"), className: action === "migrate" ? "w-[30%]" : "w-2/5", render: (f) => <PathText path={f.relative_path} /> },
    ...(action === "migrate" ? [{ key: "target", label: t("target.proposal"), className: "w-[30%]", render: (f: PlanFile) => <><span className="block font-medium">{f.projected_site}</span><PathText path={`${f.projected_library}/${f.projected_path}`} /></> }] : []),
    ...(action === "classify" || action === "empty" ? [] : [{
      key: "reason", label: t(`target.reason.${action}`), className: action === "migrate" ? "" : "min-w-56",
      render: (f: PlanFile) => <>{reason(f)}{f.projection_note ? <span className="mt-1 block text-muted">{t(`target.note.${f.projection_note}`)}</span> : null}</>,
    }]),
    ...(action === "arbitrate" || action === "empty" ? [] : [{ key: "level", label: t("fields.level"), render: (f: PlanFile) => (f.sensitivity_level === "restricted" || f.sensitivity_level === "confidential" ? <LevelBadge level={f.sensitivity_level} /> : "—") }]),
    ...(action === "empty" ? [] : [{ key: "decision", label: t("decision.label"), className: "min-w-44", render: (f: PlanFile) => <DecisionCell decision={f.decision} onEdit={() => setEditing([f])} /> }]),
    { key: "size", label: t("fields.volume"), numeric: true, className: "whitespace-nowrap", render: (f) => formatBytes(f.size_bytes) },
  ];
  const searchText = (f: PlanFile) => [
    f.relative_path, f.projected_site, action === "arbitrate" ? reasonText(f.projection_reason, t) : f.projection_reason,
    f.decision ? t(`decision.${f.decision.choice}`) : "", f.decision?.target, f.decision?.owner, f.decision?.comment,
  ].filter(Boolean).join(" ");
  const applied = (decision: FileDecision | null) => {
    const changed = new Set(editing?.map((f) => f.relative_path));
    setFiles(files.map((f) => (changed.has(f.relative_path) ? { ...f, decision } : f)));
    setEditing(null);
    setSelected(new Set());
    onDecided();
  };
  if (action === "empty") return <DataTable rows={files} columns={columns} rowKey={(f) => f.relative_path} searchText={searchText} empty={t("target.noFile")} />;
  return (
    <>
      <DataTable
        rows={rows}
        columns={columns}
        rowKey={(f) => f.relative_path}
        searchText={searchText}
        empty={files.length === 0 ? t("target.noFile") : t("table.noMatch")}
        toolbar={files.length === 0 ? null : (
          <Segments
            label={t("decision.label")}
            value={filter}
            onChange={(value) => { setFilter(value); setSelected(new Set()); }}
            options={[{ value: "all", label: t("decision.all"), count: files.length }, { value: "open", label: t("decision.open"), count: files.length - done }, { value: "done", label: t("decision.done"), count: done }]}
          />
        )}
        selection={{
          keys: selected,
          onChange: setSelected,
          actions: <Button variant="primary" disabled={selected.size === 0} onClick={() => setEditing(files.filter((f) => selected.has(f.relative_path)))}>{t("decision.record")}</Button>,
        }}
      />
      {editing ? <DecisionDialog sessionId={projection.session_id} files={editing} owners={owners} onSaved={applied} onClose={() => setEditing(null)} /> : null}
    </>
  );
}

export default function Target({ data, busy, task, years, onYears, onRun, onExport, onEditRules, onDecided }: ViewProps & { years: number; onYears: (years: number) => void; onRun: () => void; onExport: () => void; onEditRules: () => void; onDecided: () => void }) {
  const { t } = useTranslation();
  const [action, setAction] = useState<ProjectionAction>("migrate");
  const { projection } = data;
  const rules = <Button icon="settings" onClick={onEditRules}>{t("target.rules")}</Button>;
  if (projection === undefined) return <Panel><Loading /></Panel>;
  if (projection === null) {
    return <Panel>{task?.kind === "projection" ? <Loading /> : <Empty title={t("target.emptyTitle")} body={t("target.emptyBody")} action={<><div className="flex gap-2"><Button variant="primary" onClick={onRun} disabled={busy}>{t("target.run")}</Button>{rules}</div><ObsoleteYears years={years} busy={busy} onChange={onYears} /></>} />}</Panel>;
  }
  const biggest = Math.max(0, ...projection.sites.map((s) => s.bytes));
  const used = thresholdYears(projection.obsolete_threshold_days);
  const help = (a: ProjectionAction) => t(`plan.${a}Help`, a === "examine" ? { count: used } : {});
  const decided = (a: ProjectionAction) => {
    const progress = data.progress?.find((p) => p.action === a);
    if (!progress || !(TO_DECIDE as readonly ProjectionAction[]).includes(a)) return "";
    return t("decision.progress", { decided: formatNumber(progress.decided), total: formatNumber(progress.files) });
  };
  const total = ACTIONS.reduce((sum, a) => sum + projection[a].files, 0);
  return (
    <div className="space-y-5">
      <Panel
        title={t("target.summary")}
        actions={<>{rules}<Button icon="file" onClick={onExport}>{t("target.export")}</Button><Button icon="refresh" onClick={onRun} disabled={busy}>{t("target.rerun")}</Button></>}
      >
        <p className="-mt-1 max-w-[90ch]">{t("target.intro")}</p>
        <dl className="mt-5 divide-y divide-line border-y border-line">
          {ACTIONS.map((a) => (
            <div key={a} className="grid grid-cols-[11rem_1fr_7rem_6rem_4rem] items-baseline gap-4 py-2.5">
              <dt className="font-semibold">{t(`plan.${a}`)}{decided(a) ? <span className="block font-normal tabular-nums">{decided(a)}</span> : null}</dt>
              <dd className="text-muted">{help(a)}</dd>
              <dd className="text-right tabular-nums">{t("common.files", { count: projection[a].files, files: formatNumber(projection[a].files) })}</dd>
              <dd className="text-right tabular-nums text-muted">{formatBytes(projection[a].bytes)}</dd>
              <dd className="text-right tabular-nums text-muted">{formatPercent(projection[a].files, total)}</dd>
            </div>
          ))}
        </dl>
        {projection.unverified_duplicates > 0 ? <p className="mt-4 max-w-[90ch]">{t("target.unverified", { count: projection.unverified_duplicates, files: formatNumber(projection.unverified_duplicates) })}</p> : null}
        <p className="mt-4 text-muted">{t("common.computedAt", { date: formatDate(projection.generated_at) })}</p>
        <ObsoleteYears years={years} used={used} busy={busy} onChange={onYears} />
      </Panel>

      <Panel title={t("target.sites")}>
        <DataTable
          rows={projection.sites}
          rowKey={(s) => s.target_site}
          empty={t("target.noSite")}
          columns={[
            { key: "site", label: t("target.site"), className: "whitespace-nowrap font-medium", render: (s) => s.target_site },
            { key: "volume", label: t("fields.volume"), className: "w-2/5", render: (s) => <span className="flex items-center gap-3"><Meter value={s.bytes} max={biggest} /><span className="w-20 shrink-0 text-right">{formatBytes(s.bytes)}</span></span> },
            { key: "files", label: t("fields.files"), numeric: true, render: (s) => formatNumber(s.files) },
            { key: "confidential", label: t("target.confidential"), numeric: true, render: (s) => (s.confidential > 0 ? <Badge tone="warning">{formatNumber(s.confidential)}</Badge> : "0") },
            ...(projection.sites.some((s) => s.restricted > 0) ? [{ key: "restricted", label: t("target.restricted"), numeric: true, render: (s: ProjectionSummary["sites"][number]) => (s.restricted > 0 ? <Badge tone="bad">{formatNumber(s.restricted)}</Badge> : "0") }] : []),
          ]}
        />
      </Panel>

      <Panel title={t("target.files")}>
        <Segments label={t("target.files")} value={action} onChange={setAction} options={ACTIONS.map((value) => ({ value, label: t(`plan.${value}`), count: projection[value].files }))} />
        <p className="my-4 max-w-prose text-muted">{help(action)}</p>
        <PlanFiles key={`${projection.session_id}-${projection.generated_at}-${action}`} projection={projection} action={action} onDecided={onDecided} />
      </Panel>
    </div>
  );
}
