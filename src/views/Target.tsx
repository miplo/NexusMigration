import { useTranslation } from "react-i18next";
import { Button, DataTable, Empty, Figures, Loading, Meter, Panel } from "../components/ui";
import type { ViewProps } from "../lib/analysis";
import { formatBytes, formatDate, formatNumber } from "../lib/format";
import type { ProjectionSiteSummary } from "../types/migration";

export default function Target({ data, busy, task, onRun, onExport, onEditRules }: ViewProps & { onRun: () => void; onExport: () => void; onEditRules: () => void }) {
  const { t } = useTranslation();
  const { projection } = data;
  const rules = <Button icon="settings" onClick={onEditRules}>{t("target.rules")}</Button>;
  if (projection === undefined) return <Panel><Loading /></Panel>;
  if (projection === null) {
    return <Panel>{task?.kind === "projection" ? <Loading /> : <Empty title={t("target.emptyTitle")} body={t("target.emptyBody")} action={<div className="flex gap-2"><Button variant="primary" onClick={onRun} disabled={busy}>{t("target.run")}</Button>{rules}</div>} />}</Panel>;
  }
  const biggest = Math.max(0, ...projection.sites.map((s) => s.total_bytes));
  const count = (key: keyof ProjectionSiteSummary, label: string) => ({ key, label, numeric: true, render: (s: ProjectionSiteSummary) => formatNumber(s[key] as number) });
  return (
    <div className="space-y-5">
      <Panel
        title={t("target.summary")}
        actions={<>{rules}<Button icon="file" onClick={onExport}>{t("target.export")}</Button><Button icon="refresh" onClick={onRun} disabled={busy}>{t("target.rerun")}</Button></>}
      >
        <Figures items={[
          { label: t("target.files"), value: formatNumber(projection.total_files) },
          { label: t("target.volume"), value: formatBytes(projection.total_bytes) },
          { label: t("target.duplicates"), value: formatBytes(projection.deduplicated_bytes), note: t("common.files", { count: projection.deduplicated_count, files: formatNumber(projection.deduplicated_count) }) },
          { label: t("target.archived"), value: formatBytes(projection.rot_bytes), note: t("common.files", { count: projection.rot_archived_count, files: formatNumber(projection.rot_archived_count) }) },
          { label: t("target.restricted"), value: formatNumber(projection.restricted_count), alert: projection.restricted_count > 0 },
          { label: t("target.unclassified"), value: formatNumber(projection.unclassified_count), alert: projection.unclassified_count > 0 },
        ]} />
        <p className="mt-5 text-muted">{t("common.computedAt", { date: formatDate(projection.generated_at) })}</p>
      </Panel>
      <Panel title={t("target.sites")}>
        <DataTable
          rows={projection.sites}
          rowKey={(s) => s.target_site}
          empty={t("target.noSite")}
          columns={[
            { key: "site", label: t("target.site"), className: "font-medium", render: (s) => s.target_site },
            { key: "volume", label: t("fields.volume"), className: "w-1/5", render: (s) => <span className="flex items-center gap-3"><Meter value={s.total_bytes} max={biggest} /><span className="whitespace-nowrap">{formatBytes(s.total_bytes)}</span></span> },
            count("total_files", t("fields.files")),
            count("work_files_count", t("target.work")),
            count("toolbox_files_count", t("target.toolbox")),
            count("other_files_count", t("target.other")),
            count("deduplicated_count", t("target.duplicatesShort")),
            count("rot_archived_count", t("target.archivedShort")),
            count("restricted_count", t("target.restrictedShort")),
            count("unclassified_count", t("target.unclassified")),
          ]}
        />
        <p className="mt-4 max-w-[90ch] text-muted">{t("target.note")}</p>
      </Panel>
    </div>
  );
}
