import { useTranslation } from "react-i18next";
import StructureTables from "../components/StructureTables";
import { Button, Figures, inputClass, Panel } from "../components/ui";
import { formatBytes, formatDate, formatNumber } from "../lib/format";
import type { Task } from "../lib/analysis";
import type { LatestPrescan } from "../types/migration";

interface Props {
  path: string;
  onPathChange: (path: string) => void;
  readContents: boolean;
  onReadContents: (on: boolean) => void;
  onBrowse: () => void;
  onScan: (path: string) => void;
  onPrescan: () => void;
  task: Task | null;
  prescan: LatestPrescan | null;
}

export default function NewAnalysis({ path, onPathChange, readContents, onReadContents, onBrowse, onScan, onPrescan, task, prescan }: Props) {
  const { t } = useTranslation();
  const busy = task !== null;
  const ready = path.trim() !== "" && !busy;
  const scan = task?.kind === "scan" ? task.scan : undefined;
  return (
    <div className="space-y-5">
      <Panel>
        <form onSubmit={(e) => { e.preventDefault(); if (ready) onScan(path); }}>
          <label htmlFor="source-path" className="mb-1.5 block font-semibold">{t("new.pathLabel")}</label>
          <div className="flex gap-2">
            <input id="source-path" type="text" autoFocus value={path} onChange={(e) => onPathChange(e.currentTarget.value)} placeholder={t("new.pathPlaceholder")} disabled={busy} spellCheck={false} className={`${inputClass} min-w-0 flex-1 py-2`} />
            <Button icon="folder" onClick={onBrowse} disabled={busy}>{t("new.browse")}</Button>
          </div>
          <div className="mt-5 grid gap-5 md:grid-cols-2">
            <div className="flex flex-col items-start gap-3 rounded-md bg-surface p-4">
              <p><span className="font-semibold">{t("new.fullTitle")}</span> <span className="text-muted">{t("new.fullBody")}</span></p>
              <label className="flex items-start gap-2.5">
                <input type="checkbox" checked={readContents} disabled={busy} onChange={(e) => onReadContents(e.currentTarget.checked)} className="mt-1" />
                <span>{t("new.readContents")} <span className="text-muted">{t("new.readContentsHelp")}</span></span>
              </label>
              <Button type="submit" variant="primary" disabled={!ready} className="mt-auto">{t("new.full")}</Button>
            </div>
            <div className="flex flex-col items-start gap-3 rounded-md bg-surface p-4">
              <p><span className="font-semibold">{t("new.quickTitle")}</span> <span className="text-muted">{t("new.quickBody")}</span></p>
              <Button onClick={onPrescan} disabled={!ready} className="mt-auto">{t("new.quick")}</Button>
            </div>
          </div>
        </form>
      </Panel>

      {scan ? (
        <Panel title={t("new.progress")}>
          <Figures items={[
            { label: t("fields.files"), value: formatNumber(scan.files) },
            { label: t("fields.folders"), value: formatNumber(scan.dirs) },
            { label: t("fields.volume"), value: formatBytes(scan.bytes) },
            { label: t("nav.names"), value: formatNumber(scan.issues) },
            { label: t("nav.sensitive"), value: formatNumber(scan.sensitive), alert: scan.sensitive > 0 },
            { label: t("fields.errors"), value: formatNumber(scan.errors), alert: scan.errors > 0 },
          ]} />
          <p className="mt-4 truncate text-muted" title={task?.detail}>{task?.detail}</p>
        </Panel>
      ) : null}

      {prescan && task?.kind !== "prescan" ? (
        <Panel
          title={t("new.quickResult")}
          actions={<Button onClick={() => onScan(prescan.root_path)} disabled={busy}>{t("new.fullFromQuick")}</Button>}
        >
          <p className="-mt-2 mb-4 text-muted [overflow-wrap:anywhere]">{t("new.quickOf", { path: prescan.root_path, date: formatDate(prescan.generated_at), count: prescan.results.total_dirs, dirs: formatNumber(prescan.results.total_dirs) })}</p>
          <StructureTables key={prescan.generated_at} results={prescan.results} />
        </Panel>
      ) : null}
    </div>
  );
}
