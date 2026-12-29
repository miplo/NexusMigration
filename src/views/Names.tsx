import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button, DataTable, Empty, inputClass, Loading, Panel, PathText, Segments, SeverityBadge } from "../components/ui";
import type { ViewProps } from "../lib/analysis";
import type { AuditIssueType, IssueSeverity } from "../types/migration";

const SEVERITIES: IssueSeverity[] = ["critical", "error", "warning", "info"];

export default function Names({ data, busy, onSimulate, onExport }: ViewProps & { onSimulate: () => void; onExport: () => void }) {
  const { t } = useTranslation();
  const [severity, setSeverity] = useState<IssueSeverity | "all">("all");
  const [type, setType] = useState<AuditIssueType | "all">("all");
  const { issues } = data;
  if (!issues) return <Panel><Loading /></Panel>;
  if (issues.length === 0) return <Panel><Empty title={t("names.emptyTitle")} body={t("names.emptyBody")} /></Panel>;

  const types = [...new Set(issues.map((i) => i.issue_type))];
  // Un filtre peut ne plus exister après un changement d'analyse.
  const activeSeverity = severity !== "all" && issues.some((i) => i.severity === severity) ? severity : "all";
  const activeType = type !== "all" && types.includes(type) ? type : "all";
  const rows = issues.filter((i) => (activeSeverity === "all" || i.severity === activeSeverity) && (activeType === "all" || i.issue_type === activeType));
  return (
    <Panel>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3" data-pdf-exclude>
        <p className="max-w-prose text-muted">{t("names.intro")}</p>
        <div className="flex flex-wrap gap-2">
          <Button onClick={onSimulate} disabled={busy}>{t("names.simulate")}</Button>
          <Button icon="file" onClick={onExport}>{t("common.exportCsv")}</Button>
          <Button disabled title={t("names.applyDisabled")}>{t("names.apply")}</Button>
        </div>
      </div>
      <DataTable
        key={data.sessionId}
        rows={rows}
        rowKey={(i) => i.id}
        searchText={(i) => `${i.relative_path} ${i.message} ${i.suggested_fix ?? ""}`}
        empty={t("table.noMatch")}
        toolbar={
          <>
            <Segments
              label={t("fields.severity")}
              value={activeSeverity}
              onChange={setSeverity}
              options={[{ value: "all", label: t("common.all"), count: issues.length }, ...SEVERITIES.map((value) => ({ value, label: t(`severity.${value}`), count: issues.filter((i) => i.severity === value).length })).filter((o) => o.count > 0)]}
            />
            {types.length > 1 ? (
              <select aria-label={t("names.problem")} value={activeType} onChange={(e) => setType(e.currentTarget.value as AuditIssueType | "all")} className={inputClass}>
                <option value="all">{t("names.allProblems")}</option>
                {types.map((value) => <option key={value} value={value}>{t(`issueType.${value}`)}</option>)}
              </select>
            ) : null}
          </>
        }
        columns={[
          { key: "path", label: t("fields.path"), className: "w-[36%]", render: (i) => <PathText path={i.relative_path} /> },
          { key: "severity", label: t("fields.severity"), render: (i) => <SeverityBadge severity={i.severity} /> },
          { key: "problem", label: t("names.problem"), className: "w-[28%]", render: (i) => <><span className="block font-medium">{t(`issueType.${i.issue_type}`)}</span><span className="text-muted">{i.message}</span></> },
          { key: "fix", label: t("names.fix"), className: "w-[28%]", render: (i) => (i.suggested_fix ? <PathText path={i.suggested_fix} /> : "—") },
        ]}
      />
    </Panel>
  );
}
