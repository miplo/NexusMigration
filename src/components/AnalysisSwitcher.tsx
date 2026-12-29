import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { folderName, formatDate, normalize } from "../lib/format";
import type { Session } from "../types/migration";
import Icon from "./Icon";
import { inputClass, StatusBadge } from "./ui";

/** Choix de l'analyse affichée, présent sur toutes les pages d'analyse. */
export default function AnalysisSwitcher({ sessions, selected, onSelect }: { sessions: Session[]; selected: Session; onSelect: (id: number) => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const listRef = useRef<HTMLUListElement>(null);

  // `sessions` va de la plus récente à la plus ancienne.
  const position = sessions.findIndex((s) => s.id === selected.id);
  const newer = sessions[position - 1];
  const older = sessions[position + 1];

  const matches = useMemo(() => {
    const q = normalize(query.trim());
    return q ? sessions.filter((s) => normalize(`${s.source_path} ${formatDate(s.created_at)}`).includes(q)) : sessions;
  }, [sessions, query]);

  useEffect(() => {
    if (!open) return undefined;
    const outside = (e: PointerEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);

  useEffect(() => {
    listRef.current?.children[active]?.scrollIntoView({ block: "nearest" });
  }, [active, open]);

  const toggle = () => {
    setQuery("");
    setActive(Math.max(0, position));
    setOpen((v) => !v);
  };
  const choose = (session: Session | undefined) => {
    if (!session) return;
    onSelect(session.id);
    setOpen(false);
    trigger.current?.focus();
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      setOpen(false);
      trigger.current?.focus();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setActive((i) => Math.min(matches.length - 1, Math.max(0, i + (e.key === "ArrowDown" ? 1 : -1))));
    } else if (e.key === "Enter") {
      e.preventDefault();
      choose(matches[active]);
    }
  };
  const step = "flex w-8 items-center justify-center text-muted hover:bg-surface hover:text-ink disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent";

  return (
    <div ref={root} className="relative min-w-0">
      <div className="flex h-11 items-stretch divide-x divide-line overflow-hidden rounded-md border border-line bg-card">
        <button type="button" className={step} disabled={!newer} onClick={() => newer && onSelect(newer.id)} aria-label={t("switcher.newer")} title={t("switcher.newer")}><Icon name="left" /></button>
        <button ref={trigger} type="button" onClick={toggle} aria-haspopup="listbox" aria-expanded={open} title={open ? undefined : t("switcher.change")} className="flex min-w-0 items-center gap-3 px-3 text-left hover:bg-surface">
          <Icon name="folder" className="h-5 w-5 text-action" />
          <span className="min-w-0 leading-tight">
            <span className="block max-w-80 truncate font-semibold">{folderName(selected.source_path)}</span>
            <span className="block text-xs text-muted">{formatDate(selected.created_at)}</span>
          </span>
          <Icon name="down" className="h-4 w-4 text-muted" />
        </button>
        <button type="button" className={step} disabled={!older} onClick={() => older && onSelect(older.id)} aria-label={t("switcher.older")} title={t("switcher.older")}><Icon name="right" /></button>
      </div>
      {open ? (
        <div className="absolute right-0 top-full z-40 mt-1.5 w-[34rem] max-w-[80vw] rounded-lg border border-line bg-card p-2 shadow-xl" onKeyDown={onKeyDown}>
          <input autoFocus type="search" value={query} onChange={(e) => { setQuery(e.currentTarget.value); setActive(0); }} placeholder={t("switcher.search")} aria-label={t("switcher.search")} aria-controls="analysis-list" className={`${inputClass} mb-2 w-full`} />
          {matches.length === 0 ? <p className="px-3 py-2 text-muted">{t("table.noMatch")}</p> : null}
          <ul ref={listRef} id="analysis-list" role="listbox" aria-label={t("switcher.change")} className="max-h-80 overflow-y-auto">
            {matches.map((s, i) => (
              <li key={s.id} role="option" aria-selected={s.id === selected.id} onClick={() => choose(s)} onMouseMove={() => setActive(i)} className={`flex cursor-pointer items-center gap-3 rounded px-3 py-2 ${i === active ? "bg-surface" : ""}`}>
                <Icon name="check" className={`h-4 w-4 text-action ${s.id === selected.id ? "" : "invisible"}`} />
                <span className="min-w-0 flex-1 leading-tight">
                  <span className="block truncate font-medium">{folderName(s.source_path)}</span>
                  <span className="block truncate text-xs text-muted" title={s.source_path}>{s.source_path}</span>
                </span>
                <span className="text-right text-xs leading-tight text-muted">
                  <span className="mb-0.5 block">{formatDate(s.created_at)}</span>
                  <StatusBadge status={s.status} />
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
