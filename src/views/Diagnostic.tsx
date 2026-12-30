import { useTranslation } from "react-i18next";
import { Badge, Button, DataTable, Empty, Figures, Loading, Meter, Panel, PathText, ShareBar } from "../components/ui";
import ObsoleteYears from "../components/ObsoleteYears";
import VolumeShare from "../components/VolumeShare";
import { thresholdYears, type ViewProps } from "../lib/analysis";
import { formatBytes, formatDate, formatNumber } from "../lib/format";

const PRIORITY_TONE = { high: "bad", medium: "warning", low: "neutral" } as const;

export default function Diagnostic({ data, busy, task, years, onYears, onRun, onExport }: ViewProps & { years: number; onYears: (years: number) => void; onRun: () => void; onExport: () => void }) {
  const { t } = useTranslation();
  const { org } = data;
  if (org === undefined) return <Panel><Loading /></Panel>;
  if (org === null) {
    return <Panel>{task?.kind === "org" ? <Loading /> : <Empty title={t("diagnostic.emptyTitle")} body={t("diagnostic.emptyBody")} action={<><Button variant="primary" onClick={onRun} disabled={busy}>{t("diagnostic.run")}</Button><ObsoleteYears years={years} busy={busy} onChange={onYears} /></>} />}</Panel>;
  }
  const depth = org.depth_histogram;
  const depths = [
    { key: "depth02", files: depth.level_0_2_files, bytes: depth.level_0_2_bytes },
    { key: "depth34", files: depth.level_3_4_files, bytes: depth.level_3_4_bytes },
    { key: "depth5", files: depth.level_5_plus_files, bytes: depth.level_5_plus_bytes },
  ];
  const biggest = Math.max(0, ...org.top_branches.map((b) => b.total_bytes));
  const level = (label: string, value: number, color: string) => ({ label, value, color, display: formatNumber(value) });
  return (
    <div className="space-y-5">
      <Panel
        title={t("diagnostic.volume")}
        help={t("help.rot", { count: thresholdYears(org.obsolete_threshold_days) })}
        actions={<><Button icon="file" onClick={onExport}>{t("diagnostic.export")}</Button><Button icon="refresh" onClick={onRun} disabled={busy}>{t("diagnostic.rerun")}</Button></>}
      >
        <VolumeShare org={org} />
        <p className="mt-4 text-muted">{t("common.computedAt", { date: formatDate(org.generated_at) })}</p>
        <ObsoleteYears years={years} used={thresholdYears(org.obsolete_threshold_days)} busy={busy} onChange={onYears} />
      </Panel>

      <Panel title={t("diagnostic.recommendations")}>
        {org.recommendations.length === 0 ? <p className="text-muted">{t("diagnostic.noRecommendation")}</p> : (
          <ol className="divide-y divide-line">
            {org.recommendations.map((r) => (
              <li key={r.kind} className="grid gap-x-6 gap-y-1 py-4 first:pt-0 last:pb-0 md:grid-cols-[1fr_13rem]">
                <div>
                  <h3 className="font-semibold">{t(`advice.${r.kind}.title`)}</h3>
                  <p className="mt-1 max-w-prose">{t(`advice.${r.kind}.body`)}</p>
                  {r.details.length > 0 ? <ul className="mt-2 list-inside list-disc text-muted">{r.details.map((d) => <li key={d} className="[overflow-wrap:anywhere]">{d}</li>)}{r.count > r.details.length ? <li className="list-none text-muted">{t("structure.more", { count: r.count - r.details.length })}</li> : null}</ul> : null}
                </div>
                <div className="space-y-1 md:text-right">
                  <Badge tone={PRIORITY_TONE[r.priority]}>{t(`diagnostic.${r.priority}`)}</Badge>
                  <p className="text-muted">{t("diagnostic.impact", { count: r.impact_files, files: formatNumber(r.impact_files), bytes: formatBytes(r.impact_bytes) })}</p>
                </div>
              </li>
            ))}
          </ol>
        )}
      </Panel>

      <Panel title={t("diagnostic.sensitivity")} help={t("help.sensitivity")}>
        <ShareBar label={t("diagnostic.sensitivity")} segments={[
          level(t("level.restricted"), org.restricted_files, "#b42318"),
          level(t("level.confidential"), org.confidential_files, "#d98e04"),
          level(t("level.internal"), org.internal_files + org.public_files, "#93a1ad"),
        ]} />
      </Panel>

      <Panel title={t("diagnostic.depth")} help={t("help.depth")}>
        <Figures items={[
          { label: t("diagnostic.maxDepth"), value: org.max_depth },
          { label: t("diagnostic.averageDepth"), value: formatNumber(org.average_depth, 1) },
          { label: t("diagnostic.deepFiles"), value: formatNumber(org.deep_files), alert: org.deep_files > 0 },
        ]} />
        <ul className="mt-5 space-y-2.5">
          {depths.map((d) => (
            <li key={d.key} className="grid grid-cols-[11rem_1fr_13rem] items-center gap-4">
              <span>{t(`diagnostic.${d.key}`)}</span>
              <Meter value={d.files} max={org.total_files} />
              <span className="text-right tabular-nums text-muted">{t("diagnostic.filesAndVolume", { count: d.files, files: formatNumber(d.files), bytes: formatBytes(d.bytes) })}</span>
            </li>
          ))}
        </ul>
      </Panel>

      <Panel title={t("diagnostic.branches")}>
        <DataTable
          rows={org.top_branches}
          rowKey={(b) => b.path}
          empty={t("diagnostic.noBranch")}
          columns={[
            { key: "path", label: t("fields.folder"), className: "font-medium", render: (b) => <PathText path={b.path} /> },
            { key: "bar", label: t("fields.volume"), className: "w-1/4", render: (b) => <span className="flex items-center gap-3"><Meter value={b.total_bytes} max={biggest} /><span className="whitespace-nowrap">{formatBytes(b.total_bytes)}</span></span> },
            { key: "files", label: t("fields.files"), numeric: true, render: (b) => formatNumber(b.file_count) },
            { key: "restricted", label: t("diagnostic.restricted"), numeric: true, render: (b) => formatNumber(b.restricted_files) },
            { key: "confidential", label: t("diagnostic.confidential"), numeric: true, render: (b) => formatNumber(b.confidential_files) },
            { key: "date", label: t("fields.modified"), className: "whitespace-nowrap", render: (b) => formatDate(b.last_modified_at, false) },
          ]}
        />
      </Panel>

      <Panel title={t("diagnostic.catchall")} help={t("help.catchall")}>
        <DataTable
          rows={org.catchall_folders}
          rowKey={(c) => c.path}
          empty={t("diagnostic.noCatchall")}
          columns={[
            { key: "path", label: t("fields.folder"), render: (c) => <PathText path={c.path} /> },
            { key: "files", label: t("fields.files"), numeric: true, render: (c) => formatNumber(c.file_count) },
            { key: "volume", label: t("fields.volume"), numeric: true, render: (c) => formatBytes(c.total_bytes) },
          ]}
        />
      </Panel>
    </div>
  );
}
