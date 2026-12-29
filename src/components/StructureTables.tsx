import { useState } from "react";
import { useTranslation } from "react-i18next";
import { formatDate, formatNumber } from "../lib/format";
import type { PrescanEntry, PrescanResults } from "../types/migration";
import { Badge, DataTable, PathText, Segments, type Column } from "./ui";

type Topic = "dormant" | "old" | "deep" | "catchall" | "duplicates";
interface FolderRow extends PrescanEntry {
  category?: string;
}

/** Dossiers à revoir, par motif. */
export default function StructureTables({ results }: { results: PrescanResults }) {
  const { t } = useTranslation();
  const counts: Record<Topic, number> = {
    deep: results.deep_trees.length,
    catchall: results.fourre_tout_folders.length,
    duplicates: results.potential_duplicates.length,
    dormant: results.dormant_folders.length,
    old: results.old_folders.length,
  };
  const topics = Object.keys(counts) as Topic[];
  const [topic, setTopic] = useState<Topic>(() => topics.find((k) => counts[k] > 0) ?? "deep");

  const folders: FolderRow[] =
    topic === "dormant" ? results.dormant_folders
    : topic === "old" ? results.old_folders
    : topic === "deep" ? results.deep_trees
    : results.fourre_tout_folders.map(([entry, category]) => ({ ...entry, category }));
  const pathOf = (path: string) => path || t("structure.root");
  const columns: Column<FolderRow>[] = [
    { key: "path", label: t("fields.folder"), render: (r) => <PathText path={pathOf(r.rel_path)} /> },
    ...(topic === "catchall" ? [{ key: "category", label: t("structure.category"), render: (r: FolderRow) => <Badge tone="neutral">{r.category}</Badge> }] : []),
    { key: "depth", label: t("structure.level"), numeric: true, render: (r) => r.depth },
    { key: "children", label: t("structure.children"), numeric: true, render: (r) => formatNumber(r.direct_dir_count) },
    { key: "modified", label: t("fields.modified"), className: "whitespace-nowrap", render: (r) => formatDate(r.modified_at, false) },
  ];

  return (
    <div>
      <Segments label={t("nav.structure")} value={topic} onChange={setTopic} options={topics.map((value) => ({ value, label: t(`structure.${value}`), count: counts[value] }))} />
      <p className="my-4 max-w-prose text-muted">{t(`structure.${topic}Help`)}</p>
      {topic === "duplicates" ? (
        <DataTable<[string, string[]]>
          key={topic}
          rows={results.potential_duplicates}
          rowKey={([name]) => name}
          searchText={([name, paths]) => `${name} ${paths.join(" ")}`}
          empty={t("structure.none")}
          columns={[
            { key: "name", label: t("structure.name"), className: "font-medium", render: ([name]) => name },
            { key: "count", label: t("structure.occurrences"), numeric: true, render: ([, paths]) => formatNumber(paths.length) },
            { key: "paths", label: t("structure.places"), render: ([, paths]) => <ul>{paths.slice(0, 5).map((p) => <li key={p}><PathText path={pathOf(p)} /></li>)}{paths.length > 5 ? <li className="text-muted" title={paths.slice(5).join("\n")}>{t("structure.more", { count: paths.length - 5 })}</li> : null}</ul> },
          ]}
        />
      ) : (
        <DataTable key={topic} rows={folders} columns={columns} rowKey={(r) => r.rel_path} searchText={(r) => r.rel_path} empty={t("structure.none")} />
      )}
    </div>
  );
}
