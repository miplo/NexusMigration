import { useTranslation } from "react-i18next";
import { Button, DataTable, Empty, Panel, StatusBadge } from "../components/ui";
import Icon from "../components/Icon";
import { folderName, formatBytes, formatDate, formatNumber, isInProgress } from "../lib/format";
import type { Session } from "../types/migration";

interface Props {
  sessions: Session[];
  selectedId: number | null;
  busy: boolean;
  onOpen: (id: number) => void;
  onDelete: (session: Session) => void;
  onNew: () => void;
}

export default function Analyses({ sessions, selectedId, busy, onOpen, onDelete, onNew }: Props) {
  const { t } = useTranslation();
  if (sessions.length === 0) {
    return <Panel><Empty title={t("list.emptyTitle")} body={t("list.emptyBody")} action={<Button variant="primary" icon="plus" onClick={onNew}>{t("nav.new")}</Button>} /></Panel>;
  }
  return (
    <Panel>
      <DataTable
        rows={sessions}
        rowKey={(s) => s.id}
        searchText={(s) => `${s.source_path} ${formatDate(s.created_at)} ${t(`status.${s.status}`)}`}
        empty=""
        onRowClick={(s) => onOpen(s.id)}
        rowClass={(s) => (s.id === selectedId ? "bg-manila/20" : "")}
        columns={[
          {
            key: "folder", label: t("fields.folder"),
            render: (s) => (
              <button type="button" className="text-left" onClick={(e) => { e.stopPropagation(); onOpen(s.id); }}>
                <span className="block font-semibold text-action">{folderName(s.source_path)}</span>
                <span className="block text-muted [overflow-wrap:anywhere]">{s.source_path}</span>
              </button>
            ),
          },
          { key: "date", label: t("fields.date"), className: "whitespace-nowrap", render: (s) => formatDate(s.created_at) },
          { key: "status", label: t("fields.status"), render: (s) => <StatusBadge status={s.status} /> },
          { key: "files", label: t("fields.files"), numeric: true, render: (s) => formatNumber(s.scanned_files) },
          { key: "volume", label: t("fields.volume"), numeric: true, className: "whitespace-nowrap", render: (s) => formatBytes(s.scanned_size_bytes) },
          {
            key: "delete", label: "",
            render: (s) => {
              const locked = isInProgress(s) || busy;
              const label = locked ? t("list.deleteLocked") : t("list.delete", { name: folderName(s.source_path) });
              return <button type="button" disabled={locked} aria-label={label} title={label} onClick={(e) => { e.stopPropagation(); onDelete(s); }} className="rounded p-1.5 text-muted hover:bg-red-50 hover:text-red-800 disabled:cursor-not-allowed disabled:opacity-40"><Icon name="trash" /></button>;
            },
          },
        ]}
      />
    </Panel>
  );
}
