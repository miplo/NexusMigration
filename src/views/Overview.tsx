import { useState } from "react";
import { useTranslation } from "react-i18next";
import { invoke } from "@tauri-apps/api/core";
import Icon from "../components/Icon";
import { Button, DataTable, Empty, Figures, Loading, Modal, Panel, PathText, StatusBadge } from "../components/ui";
import VolumeShare from "../components/VolumeShare";
import { thresholdYears, TO_DECIDE, type View, type ViewProps } from "../lib/analysis";
import { errorText, formatBytes, formatDate, formatNumber } from "../lib/format";
import type { UnreadableItem } from "../types/migration";

interface Step {
  view: View;
  result?: string;
  state: "loading" | "todo" | "clear" | "review";
  run?: () => void;
}

/** Signale une analyse incomplète, avec la liste de ce qui manque. */
function UnreadableNotice({ sessionId, count }: { sessionId: number; count: number }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<UnreadableItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const show = () => {
    setOpen(true);
    invoke<UnreadableItem[]>("list_unreadable_items", { sessionId: String(sessionId) }).then(setItems).catch((e) => setError(errorText(e)));
  };
  return (
    <section data-pdf-root className="flex flex-wrap items-center gap-4 rounded-lg border border-red-300 bg-red-50 p-5">
      <Icon name="alert" className="h-6 w-6 text-red-800" />
      <div className="min-w-0 flex-1">
        <h2 className="font-semibold">{t("gaps.title")}</h2>
        <p>{t("gaps.body", { count, items: formatNumber(count) })}</p>
      </div>
      <Button onClick={show}>{t("gaps.show")}</Button>
      {open ? (
        <Modal wide title={t("gaps.listTitle")} onClose={() => setOpen(false)}>
          <p className="mb-4 max-w-prose text-muted">{t("gaps.help")}</p>
          {error ? <p role="alert" className="text-red-800">{error}</p> : items === null ? <Loading /> : (
            <DataTable rows={items} rowKey={(_, i) => i} searchText={(i) => i.relative_path} empty="" columns={[
              { key: "path", label: t("fields.path"), render: (i) => <PathText path={i.relative_path || t("structure.root")} /> },
              { key: "reason", label: t("gaps.reason"), render: (i) => t(`gaps.${i.reason}`) },
            ]} />
          )}
        </Modal>
      ) : null}
    </section>
  );
}

/** Analyse arrêtée avant la fin : ses résultats restent lisibles, mais partiels. */
function PartialNotice({ status, busy, onRescan }: { status: "interrupted" | "cancelled" | "failed"; busy: boolean; onRescan: () => void }) {
  const { t } = useTranslation();
  return (
    <section data-pdf-root className="flex flex-wrap items-center gap-4 rounded-lg border border-manila bg-manila/20 p-5">
      <Icon name="alert" className="h-6 w-6" />
      <div className="min-w-0 flex-1">
        <h2 className="font-semibold">{t(`partial.${status}`)}</h2>
        <p>{t("partial.body")}</p>
      </div>
      <Button onClick={onRescan} disabled={busy}>{t("partial.rescan")}</Button>
    </section>
  );
}

export default function Overview({ session, data, busy, years, onOpen, onDiagnose, onProject, onRescan }: ViewProps & { years: number; onOpen: (view: View) => void; onDiagnose: () => void; onProject: () => void; onRescan: () => void }) {
  const { t } = useTranslation();
  const { structure, issues, sensitive, org, projection } = data;
  const folders = structure ? structure.deep_trees.length + structure.fourre_tout_folders.length : 0;
  // Ce que le plan laisse volontairement à l'utilisateur.
  const waiting = projection ? TO_DECIDE.reduce((sum, a) => sum + projection[a].files, 0) : 0;
  const decided = TO_DECIDE.reduce((sum, a) => sum + (data.progress?.find((p) => p.action === a)?.decided ?? 0), 0);
  const pending = Math.max(0, waiting - decided);
  const steps: Step[] = [
    {
      view: "structure",
      state: !structure ? "loading" : folders > 0 ? "review" : "clear",
      result: structure && (folders > 0 ? t("overview.structure", { count: folders, folders: formatNumber(folders) }) : t("overview.structureClear")),
    },
    {
      view: "names",
      state: !issues ? "loading" : issues.length > 0 ? "review" : "clear",
      result: issues && (issues.length > 0 ? t("overview.names", { count: issues.length, issues: formatNumber(issues.length) }) : t("overview.namesClear")),
    },
    {
      view: "sensitive",
      state: !sensitive ? "loading" : sensitive.length > 0 ? "review" : "clear",
      result: sensitive && (sensitive.length > 0 ? t("overview.sensitive", { count: sensitive.length, files: formatNumber(sensitive.length) }) : t("overview.sensitiveClear")),
    },
    {
      view: "diagnostic",
      state: org === undefined ? "loading" : org === null ? "todo" : org.recommendations.length > 0 ? "review" : "clear",
      result: org === null ? t("overview.diagnosticTodo") : org && (org.recommendations.length > 0 ? t("overview.diagnostic", { count: org.recommendations.length }) : t("overview.diagnosticClear")),
      run: onDiagnose,
    },
    {
      view: "target",
      state: projection === undefined ? "loading" : projection === null ? "todo" : pending > 0 ? "review" : "clear",
      result: projection === null ? t("overview.targetTodo") : projection && (pending > 0 ? t("overview.target", { count: pending, files: formatNumber(pending) }) : waiting > 0 ? t("overview.targetDecided") : t("overview.targetClear", { count: projection.sites.length })),
      run: onProject,
    },
  ];

  return (
    <div className="space-y-5">
      {session.status === "interrupted" || session.status === "cancelled" || session.status === "failed" ? <PartialNotice status={session.status} busy={busy} onRescan={onRescan} /> : null}
      {session.unreadable_count ? <UnreadableNotice key={session.id} sessionId={session.id} count={session.unreadable_count} /> : null}
      <Panel>
        <Figures items={[
          { label: t("fields.files"), value: formatNumber(session.scanned_files) },
          { label: t("fields.folders"), value: structure ? formatNumber(Math.max(0, structure.total_dirs - 1)) : "…" },
          { label: t("fields.volume"), value: formatBytes(session.scanned_size_bytes) },
          { label: t("fields.date"), value: formatDate(session.created_at) },
          { label: t("gaps.unread"), value: session.unreadable_count === null ? "—" : formatNumber(session.unreadable_count), note: session.unreadable_count === null ? t(session.status === "interrupted" ? "gaps.unknownInterrupted" : "gaps.unknown") : session.skipped_count ? t("gaps.skipped", { count: session.skipped_count, items: formatNumber(session.skipped_count) }) : undefined, help: t("gaps.skippedHelp"), alert: Boolean(session.unreadable_count) },
          { label: t("fields.status"), value: <StatusBadge status={session.status} /> },
        ]} />
      </Panel>

      <Panel title={t("overview.volumeTitle")} help={t("help.rot", { count: org ? thresholdYears(org.obsolete_threshold_days) : years })}>
        {org ? <VolumeShare org={org} /> : org === null ? (
          <Empty title={t("overview.volumeEmptyTitle")} body={t("overview.volumeEmptyBody")} action={<Button variant="primary" onClick={onDiagnose} disabled={busy}>{t("diagnostic.run")}</Button>} />
        ) : null}
      </Panel>

      <Panel title={t("overview.stepsTitle")}>
        <ol className="divide-y divide-line">
          {steps.map((step) => (
            <li key={step.view} className="flex items-center gap-4 py-3 first:pt-0 last:pb-0">
              <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full ${step.state === "clear" ? "bg-emerald-100 text-emerald-800" : step.state === "review" ? "bg-manila/40 text-ink" : "border-2 border-dashed border-line"}`}>
                {step.state === "clear" ? <Icon name="check" /> : step.state === "review" ? <Icon name="alert" /> : null}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block font-semibold">{t(`nav.${step.view}`)}</span>
                <span className="block text-muted">{step.result ?? t("common.loading")}</span>
              </span>
              {step.state === "todo" && step.run
                ? <Button onClick={step.run} disabled={busy}>{t("overview.run")}</Button>
                : <Button variant="ghost" onClick={() => onOpen(step.view)}>{t("overview.see")}</Button>}
            </li>
          ))}
        </ol>
      </Panel>
    </div>
  );
}
