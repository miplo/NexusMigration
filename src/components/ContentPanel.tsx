import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { invoke } from "@tauri-apps/api/core";
import { errorText, formatNumber } from "../lib/format";
import type { ContentCount, ContentGap, ContentStatus } from "../types/migration";
import { Button, DataTable, Loading, Modal, Panel, PathText, Segments } from "./ui";

/** Du plus utile à vérifier au moins pressé. */
const GAPS: ContentStatus[] = ["no_text", "protected", "error", "partial", "too_large", "offline", "not_read"];

function GapList({ sessionId, counts, onClose }: { sessionId: number; counts: ContentCount[]; onClose: () => void }) {
  const { t } = useTranslation();
  const [rows, setRows] = useState<ContentGap[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<ContentStatus>(counts[0].status);
  useEffect(() => {
    let current = true;
    invoke<ContentGap[]>("list_content_gaps", { sessionId: String(sessionId) })
      .then((r) => { if (current) setRows(r); })
      .catch((e) => { if (current) setError(errorText(e)); });
    return () => { current = false; };
  }, [sessionId]);
  return (
    <Modal wide title={t("content.listTitle")} onClose={onClose}>
      <Segments label={t("content.listTitle")} value={status} onChange={setStatus} options={counts.map((c) => ({ value: c.status, label: t(`content.${c.status}`), count: c.files }))} />
      <p className="my-4 max-w-prose text-muted">{t(`content.${status}Help`)}</p>
      {error ? <p role="alert" className="text-red-800">{error}</p> : rows === null ? <Loading /> : (
        <DataTable
          key={status}
          rows={rows.filter((r) => r.status === status)}
          rowKey={(r) => r.relative_path}
          searchText={(r) => r.relative_path}
          empty=""
          columns={[{ key: "path", label: t("fields.path"), render: (r) => <PathText path={r.relative_path} /> }]}
        />
      )}
    </Modal>
  );
}

/** Dit ce qui a été lu : l'absence d'alerte n'a de sens que pour un contenu lu. */
export default function ContentPanel({ sessionId, counts, busy, onRescan }: { sessionId: number; counts: ContentCount[]; busy: boolean; onRescan: () => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const total = counts.reduce((sum, c) => sum + c.files, 0);
  if (total === 0) return null;
  const files = (status: ContentStatus) => counts.find((c) => c.status === status)?.files ?? 0;
  const gaps = GAPS.filter((s) => files(s) > 0).map((status) => ({ status, files: files(status) }));
  const never = files("not_read") === total;
  return (
    <Panel
      title={t("content.title")}
      help={t("content.help")}
      actions={never ? <Button icon="refresh" onClick={onRescan} disabled={busy}>{t("content.rescan")}</Button> : gaps.length > 0 ? <Button onClick={() => setOpen(true)}>{t("gaps.show")}</Button> : null}
    >
      {never ? <p className="max-w-[90ch]">{t("content.never", { count: total, files: formatNumber(total) })}</p> : (
        <>
          <p>{t("content.summary", { count: files("read") + files("partial"), files: formatNumber(files("read") + files("partial")), total: formatNumber(total) })}</p>
          {gaps.length > 0 ? (
            <ul className="mt-3 divide-y divide-line border-t border-line">
              {gaps.map((g) => (
                <li key={g.status} className="grid grid-cols-[5rem_13rem_1fr] gap-4 py-2">
                  <span className="text-right font-semibold tabular-nums">{formatNumber(g.files)}</span>
                  <span className="font-medium">{t(`content.${g.status}`)}</span>
                  <span className="text-muted">{t(`content.${g.status}Help`)}</span>
                </li>
              ))}
            </ul>
          ) : null}
        </>
      )}
      {open ? <GapList sessionId={sessionId} counts={gaps} onClose={() => setOpen(false)} /> : null}
    </Panel>
  );
}
