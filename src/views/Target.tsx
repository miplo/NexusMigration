import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { invoke } from "@tauri-apps/api/core";
import { Badge, Button, DataTable, Empty, LevelBadge, Loading, Meter, Panel, PathText, Segments, type Column } from "../components/ui";
import type { ViewProps } from "../lib/analysis";
import { errorText, formatBytes, formatDate, formatNumber, formatPercent } from "../lib/format";
import { reasonText } from "../lib/reasons";
import type { PlanFile, ProjectionAction, ProjectionSummary } from "../types/migration";

const ACTIONS: ProjectionAction[] = ["migrate", "arbitrate", "classify", "examine", "duplicate", "empty"];

/** Fichiers d'une catégorie du plan, lus à la demande. */
function PlanFiles({ projection, action }: { projection: ProjectionSummary; action: ProjectionAction }) {
  const { t } = useTranslation();
  const [files, setFiles] = useState<PlanFile[] | null>(null);
  const [error, setError] = useState<string | null>(null);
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
    return value;
  };
  const columns: Column<PlanFile>[] = [
    { key: "path", label: t("fields.path"), className: action === "migrate" ? "w-[34%]" : "w-1/2", render: (f) => <PathText path={f.relative_path} /> },
    ...(action === "migrate" ? [{ key: "target", label: t("target.proposal"), className: "w-[34%]", render: (f: PlanFile) => <><span className="block font-medium">{f.projected_site}</span><PathText path={`${f.projected_library}/${f.projected_path}`} /></> }] : []),
    ...(action === "classify" || action === "empty" ? [] : [{
      key: "reason", label: t(`target.reason.${action}`),
      render: (f: PlanFile) => <>{reason(f)}{f.projection_note ? <span className="mt-1 block text-muted">{t(`target.note.${f.projection_note}`)}</span> : null}</>,
    }]),
    ...(action === "arbitrate" || action === "empty" ? [] : [{ key: "level", label: t("fields.level"), render: (f: PlanFile) => (f.sensitivity_level === "restricted" || f.sensitivity_level === "confidential" ? <LevelBadge level={f.sensitivity_level} /> : "—") }]),
    { key: "size", label: t("fields.volume"), numeric: true, className: "whitespace-nowrap", render: (f) => formatBytes(f.size_bytes) },
  ];
  return <DataTable rows={files} columns={columns} rowKey={(f) => f.relative_path} searchText={(f) => `${f.relative_path} ${f.projected_site ?? ""} ${action === "arbitrate" ? reasonText(f.projection_reason, t) : f.projection_reason ?? ""}`} empty={t("target.noFile")} />;
}

export default function Target({ data, busy, task, onRun, onExport, onEditRules }: ViewProps & { onRun: () => void; onExport: () => void; onEditRules: () => void }) {
  const { t } = useTranslation();
  const [action, setAction] = useState<ProjectionAction>("migrate");
  const { projection } = data;
  const rules = <Button icon="settings" onClick={onEditRules}>{t("target.rules")}</Button>;
  if (projection === undefined) return <Panel><Loading /></Panel>;
  if (projection === null) {
    return <Panel>{task?.kind === "projection" ? <Loading /> : <Empty title={t("target.emptyTitle")} body={t("target.emptyBody")} action={<div className="flex gap-2"><Button variant="primary" onClick={onRun} disabled={busy}>{t("target.run")}</Button>{rules}</div>} />}</Panel>;
  }
  const biggest = Math.max(0, ...projection.sites.map((s) => s.bytes));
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
              <dt className="font-semibold">{t(`plan.${a}`)}</dt>
              <dd className="text-muted">{t(`plan.${a}Help`)}</dd>
              <dd className="text-right tabular-nums">{t("common.files", { count: projection[a].files, files: formatNumber(projection[a].files) })}</dd>
              <dd className="text-right tabular-nums text-muted">{formatBytes(projection[a].bytes)}</dd>
              <dd className="text-right tabular-nums text-muted">{formatPercent(projection[a].files, total)}</dd>
            </div>
          ))}
        </dl>
        {projection.unverified_duplicates > 0 ? <p className="mt-4 max-w-[90ch]">{t("target.unverified", { count: projection.unverified_duplicates, files: formatNumber(projection.unverified_duplicates) })}</p> : null}
        <p className="mt-4 text-muted">{t("common.computedAt", { date: formatDate(projection.generated_at) })}</p>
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
        <p className="my-4 max-w-prose text-muted">{t(`plan.${action}Help`)}</p>
        <PlanFiles key={`${projection.session_id}-${projection.generated_at}-${action}`} projection={projection} action={action} />
      </Panel>
    </div>
  );
}
