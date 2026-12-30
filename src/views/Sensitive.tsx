import { useState } from "react";
import { useTranslation } from "react-i18next";
import ContentPanel from "../components/ContentPanel";
import { Button, DataTable, Empty, LevelBadge, Loading, Panel, PathText, Segments } from "../components/ui";
import type { ViewProps } from "../lib/analysis";
import { reasonText } from "../lib/reasons";

type Level = "all" | "restricted" | "confidential";

export default function Sensitive({ data, busy, onExport, onRescan }: ViewProps & { onExport: () => void; onRescan: () => void }) {
  const { t } = useTranslation();
  const [level, setLevel] = useState<Level>("all");
  const { sensitive } = data;
  if (!sensitive) return <Panel><Loading /></Panel>;
  const note = <p className="mt-5 max-w-[90ch] border-t border-line pt-4 text-muted">{t("sensitive.limits")}</p>;
  const content = data.content ? <ContentPanel sessionId={data.sessionId} counts={data.content} busy={busy} onRescan={onRescan} /> : null;
  if (sensitive.length === 0) return <div className="space-y-5">{content}<Panel><Empty title={t("sensitive.emptyTitle")} body={t("sensitive.emptyBody")} />{note}</Panel></div>;
  const count = (value: Level) => (value === "all" ? sensitive.length : sensitive.filter((f) => f.sensitivity_level === value).length);
  const active = count(level) > 0 ? level : "all";
  return (
    <div className="space-y-5">
    {content}
    <Panel>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-prose text-muted">{t("sensitive.intro")}</p>
        <Button icon="file" onClick={onExport}>{t("common.exportCsv")}</Button>
      </div>
      <DataTable
        key={data.sessionId}
        rows={active === "all" ? sensitive : sensitive.filter((f) => f.sensitivity_level === active)}
        rowKey={(f) => f.id}
        searchText={(f) => `${f.relative_path} ${reasonText(f.sensitivity_reasons, t)}`}
        empty={t("table.noMatch")}
        toolbar={<Segments label={t("fields.level")} value={active} onChange={setLevel} options={[{ value: "all", label: t("common.all"), count: count("all") }, { value: "restricted", label: t("level.restricted"), count: count("restricted") }, { value: "confidential", label: t("level.confidential"), count: count("confidential") }]} />}
        columns={[
          { key: "path", label: t("fields.path"), className: "w-1/2", render: (f) => <PathText path={f.relative_path} /> },
          { key: "level", label: t("fields.level"), render: (f) => <LevelBadge level={f.sensitivity_level} /> },
          { key: "reasons", label: t("sensitive.reasons"), render: (f) => reasonText(f.sensitivity_reasons, t) || "—" },
        ]}
      />
      {note}
    </Panel>
    </div>
  );
}
