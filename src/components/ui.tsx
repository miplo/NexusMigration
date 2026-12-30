import { createContext, useContext, useEffect, useMemo, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber, formatPercent, normalize } from "../lib/format";
import type { IssueSeverity, SensitivityLevel, SessionStatus } from "../types/migration";
import HelpTooltip from "./HelpTooltip";
import Icon, { type IconName } from "./Icon";

/** Vrai pendant la capture PDF : les tableaux montrent plus de lignes. */
export const PdfModeContext = createContext(false);
const PDF_ROWS = 100;

type Variant = "primary" | "secondary" | "ghost" | "danger";
const VARIANTS: Record<Variant, string> = {
  primary: "bg-action text-white hover:bg-action-strong",
  secondary: "border border-line bg-card text-ink hover:border-muted/60 hover:bg-surface",
  ghost: "text-action hover:bg-action/10",
  danger: "bg-red-700 text-white hover:bg-red-800",
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  icon?: IconName;
}

export function Button({ variant = "secondary", icon, className = "", children, ...rest }: ButtonProps) {
  return (
    <button type="button" {...rest} className={`inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${VARIANTS[variant]} ${className}`}>
      {icon ? <Icon name={icon} /> : null}
      {children}
    </button>
  );
}

export const inputClass =
  "rounded-md border border-line bg-card px-3 py-1.5 text-sm placeholder:text-muted/80 disabled:bg-surface disabled:text-muted";

/** Bloc de contenu. Chaque bloc est aussi une unité de capture du PDF. */
export function Panel({ title, help, actions, children, className = "" }: { title?: ReactNode; help?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section data-pdf-root className={`rounded-lg border border-line bg-card p-5 ${className}`}>
      {title || actions ? (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            {title}
            {help ? <HelpTooltip text={help} /> : null}
          </h2>
          {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export function Empty({ title, body, action }: { title: string; body?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-1 py-4">
      <p className="font-semibold">{title}</p>
      {body ? <p className="max-w-prose text-muted">{body}</p> : null}
      {action ? <div className="mt-3">{action}</div> : null}
    </div>
  );
}

export function Loading() {
  const { t } = useTranslation();
  return (
    <p className="flex items-center gap-3 py-4 text-muted" role="status">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-line border-t-action" aria-hidden="true" />
      {t("common.loading")}
    </p>
  );
}

const BADGE = "inline-block whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium";
const TONES = {
  neutral: "bg-slate-100 text-slate-700",
  info: "bg-sky-100 text-sky-900",
  good: "bg-emerald-100 text-emerald-900",
  warning: "bg-amber-100 text-amber-900",
  bad: "bg-red-100 text-red-900",
};
export type Tone = keyof typeof TONES;

export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`${BADGE} ${TONES[tone]}`}>{children}</span>;
}

const LEVEL_TONE: Record<SensitivityLevel, Tone> = { public: "neutral", internal: "neutral", confidential: "warning", restricted: "bad" };
export function LevelBadge({ level }: { level: SensitivityLevel }) {
  const { t } = useTranslation();
  return <Badge tone={LEVEL_TONE[level]}>{t(`level.${level}`)}</Badge>;
}

const SEVERITY_TONE: Record<IssueSeverity, Tone> = { info: "info", warning: "warning", error: "bad", critical: "bad" };
export function SeverityBadge({ severity }: { severity: IssueSeverity }) {
  const { t } = useTranslation();
  return <Badge tone={SEVERITY_TONE[severity]}>{t(`severity.${severity}`)}</Badge>;
}

export function StatusBadge({ status }: { status: SessionStatus }) {
  const { t } = useTranslation();
  const tone: Tone = status === "failed" ? "bad" : status === "cancelled" || status === "interrupted" ? "warning" : ["scanned", "audited", "migrated"].includes(status) ? "good" : "info";
  return <Badge tone={tone}>{t(`status.${status}`)}</Badge>;
}

/** Choix exclusif avec compteur : filtre une liste sans quitter la page. */
export function Segments<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: { value: T; label: string; count?: number }[]; onChange: (value: T) => void }) {
  return (
    <div className="flex flex-wrap gap-1.5" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)} className={`flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm font-medium transition-colors ${o.value === value ? "border-binder bg-binder text-white" : "border-line bg-card hover:bg-surface"}`}>
          {o.label}
          {o.count === undefined ? null : <span className={`tabular-nums ${o.value === value ? "text-white/80" : "text-muted"}`}>{formatNumber(o.count)}</span>}
        </button>
      ))}
    </div>
  );
}

export function SearchField({ value, onChange, label }: { value: string; onChange: (value: string) => void; label: string }) {
  return (
    <span className="relative inline-flex min-w-64" data-pdf-exclude>
      <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
      <input type="search" value={value} onChange={(e) => onChange(e.currentTarget.value)} placeholder={label} aria-label={label} className={`${inputClass} w-full pl-8`} />
    </span>
  );
}

export interface Column<T> {
  key: string;
  label: ReactNode;
  className?: string;
  /** Colonne de nombres, alignée à droite. */
  numeric?: boolean;
  render: (row: T) => ReactNode;
}

const PAGE_SIZES = [25, 50, 100, 250];

/** Lignes cochées, désignées par leur clé, et actions qui s'y appliquent. */
export interface Selection {
  keys: Set<string | number>;
  onChange: (keys: Set<string | number>) => void;
  actions: ReactNode;
}

/** Tableau paginé, avec recherche facultative sur `searchText`. */
export function DataTable<T>({ rows, columns, rowKey, searchText, toolbar, empty, onRowClick, rowClass, selection }: {
  rows: T[];
  columns: Column<T>[];
  rowKey: (row: T, index: number) => string | number;
  searchText?: (row: T) => string;
  toolbar?: ReactNode;
  empty: string;
  onRowClick?: (row: T) => void;
  rowClass?: (row: T) => string;
  selection?: Selection;
}) {
  const { t } = useTranslation();
  const pdf = useContext(PdfModeContext);
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(50);

  const found = useMemo(() => {
    const q = normalize(query.trim());
    return q && searchText ? rows.filter((r) => normalize(searchText(r)).includes(q)) : rows;
    // `searchText` est recréée à chaque rendu mais ne dépend que de la ligne.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, query]);
  useEffect(() => {
    setPage(1);
  }, [rows, query, size]);

  const pageCount = Math.max(1, Math.ceil(found.length / size));
  const current = Math.min(page, pageCount);
  const start = pdf ? 0 : (current - 1) * size;
  const visible = found.slice(start, pdf ? PDF_ROWS : start + size);
  const select = pdf ? undefined : selection;
  const visibleKeys = visible.map((r, i) => rowKey(r, start + i));
  const allVisible = select !== undefined && visibleKeys.length > 0 && visibleKeys.every((k) => select.keys.has(k));
  const check = (keys: (string | number)[], on: boolean) => {
    if (!select) return;
    const next = new Set(select.keys);
    keys.forEach((k) => (on ? next.add(k) : next.delete(k)));
    select.onChange(next);
  };
  const cell = (c: Column<T>) => `px-3 py-2 align-top ${c.numeric ? "text-right" : "text-left"} ${c.className ?? ""}`;

  return (
    <div>
      {toolbar || (searchText && rows.length > 0) ? (
        <div data-pdf-exclude className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">{toolbar}</div>
          {searchText && rows.length > 0 ? <SearchField value={query} onChange={setQuery} label={t("table.search")} /> : null}
        </div>
      ) : null}
      {found.length === 0 ? (
        <p className="py-4 text-muted">{rows.length === 0 ? empty : t("table.noMatch")}</p>
      ) : (
        <>
          {select ? (
            <div className="mb-2 flex min-h-9 flex-wrap items-center gap-3 rounded-md bg-surface px-3 py-1.5" role="status">
              <span className="font-medium">{t("table.selected", { count: select.keys.size, rows: formatNumber(select.keys.size) })}</span>
              {select.actions}
              {select.keys.size < found.length ? <Button variant="ghost" onClick={() => select.onChange(new Set(found.map((r, i) => rowKey(r, i))))}>{t("table.selectAll", { rows: formatNumber(found.length) })}</Button> : null}
              {select.keys.size > 0 ? <Button variant="ghost" onClick={() => select.onChange(new Set())}>{t("table.selectNone")}</Button> : null}
            </div>
          ) : null}
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="border-b border-line text-muted">
                  {select ? <th className="w-8 px-3 py-2 text-left align-top"><input type="checkbox" checked={allVisible} onChange={(e) => check(visibleKeys, e.currentTarget.checked)} aria-label={t("table.selectPage")} title={t("table.selectPage")} /></th> : null}
                  {columns.map((c) => (
                    <th key={c.key} className={`${cell(c)} font-medium`}>{c.label}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {visible.map((row, i) => (
                  <tr key={rowKey(row, start + i)} onClick={onRowClick ? () => onRowClick(row) : undefined} className={`border-b border-line/60 ${onRowClick ? "cursor-pointer hover:bg-surface" : ""} ${rowClass?.(row) ?? ""}`}>
                    {select ? <td className="px-3 py-2 align-top"><input type="checkbox" checked={select.keys.has(visibleKeys[i])} onChange={(e) => check([visibleKeys[i]], e.currentTarget.checked)} aria-label={t("table.selectRow", { name: String(visibleKeys[i]) })} /></td> : null}
                    {columns.map((c) => (
                      <td key={c.key} className={cell(c)}>{c.render(row)}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {pdf ? (
            found.length > visible.length ? <p className="mt-3 text-muted">{t("table.pdfLimit", { shown: visible.length, total: formatNumber(found.length) })}</p> : null
          ) : found.length > PAGE_SIZES[0] ? (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-muted">
              <span>{t("table.range", { from: formatNumber(start + 1), to: formatNumber(start + visible.length), total: formatNumber(found.length) })}</span>
              <span className="flex items-center gap-2">
                <label className="mr-2 flex items-center gap-2">
                  {t("table.perPage")}
                  <select value={size} onChange={(e) => setSize(Number(e.currentTarget.value))} className={`${inputClass} px-2`}>
                    {PAGE_SIZES.map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </label>
                <Button icon="left" className="px-2" aria-label={t("table.previous")} title={t("table.previous")} disabled={current <= 1} onClick={() => setPage(current - 1)} />
                <span className="tabular-nums">{formatNumber(current)} / {formatNumber(pageCount)}</span>
                <Button icon="right" className="px-2" aria-label={t("table.next")} title={t("table.next")} disabled={current >= pageCount} onClick={() => setPage(current + 1)} />
              </span>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}

/** Chemin complet, qui passe à la ligne aux séparateurs. */
export function PathText({ path }: { path: string }) {
  // Texte simple pour le PDF : la capture ralentit avec le nombre d'éléments.
  if (useContext(PdfModeContext)) return <span className="[overflow-wrap:anywhere]">{path}</span>;
  return (
    <span className="[overflow-wrap:anywhere]" title={path}>
      {path.split(/(?<=[\\/])/).map((part, i) => <span key={i}>{part}<wbr /></span>)}
    </span>
  );
}

export interface Segment {
  label: string;
  value: number;
  color: string;
  display: string;
}

/** Barre de répartition et sa légende chiffrée. */
export function ShareBar({ label, segments, large = false }: { label: string; segments: Segment[]; large?: boolean }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  return (
    <div>
      <div className={`flex w-full gap-0.5 overflow-hidden rounded ${large ? "h-9" : "h-5"} ${total > 0 ? "" : "bg-line"}`} role="img" aria-label={`${label} : ${segments.map((s) => `${s.label} ${s.display}`).join(", ")}`}>
        {segments.filter((s) => s.value > 0).map((s) => (
          <div key={s.label} title={`${s.label} : ${s.display} (${formatPercent(s.value, total)})`} style={{ flexGrow: s.value, flexBasis: 0, minWidth: 3, backgroundColor: s.color }} />
        ))}
      </div>
      <ul className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 lg:grid-cols-4">
        {segments.map((s) => (
          <li key={s.label} className="flex items-start gap-2">
            <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-sm" style={{ backgroundColor: s.color }} aria-hidden="true" />
            <span>
              <span className="block text-muted">{s.label}</span>
              <span className={`tabular-nums font-semibold ${large ? "text-lg" : ""}`}>{s.display}</span>{" "}
              <span className="tabular-nums text-muted">{formatPercent(s.value, total)}</span>
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function Meter({ value, max, color = "var(--color-serie-1)" }: { value: number; max: number; color?: string }) {
  return (
    <span className="block h-2.5 w-full rounded-sm bg-surface" aria-hidden="true">
      <span className="block h-full rounded-sm" style={{ width: `${max > 0 ? Math.max(value > 0 ? 1 : 0, (value / max) * 100) : 0}%`, backgroundColor: color }} />
    </span>
  );
}

/** Suite de chiffres clés, séparés par des filets. */
export function Figures({ items }: { items: { label: ReactNode; value: ReactNode; note?: ReactNode; help?: string; alert?: boolean }[] }) {
  return (
    <dl className="grid grid-cols-[repeat(auto-fit,minmax(170px,1fr))] gap-y-5">
      {items.map((item, i) => (
        <div key={i} className="border-l border-line pl-4 pr-3">
          <dt className="flex items-center gap-2 text-muted">{item.label}{item.help ? <HelpTooltip text={item.help} /> : null}</dt>
          <dd className={`mt-0.5 text-xl font-semibold ${item.alert ? "text-red-800" : ""}`}>{item.value}</dd>
          {item.note ? <dd className="text-muted">{item.note}</dd> : null}
        </div>
      ))}
    </dl>
  );
}

export function Modal({ title, onClose, children, footer, wide = false }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);
  return (
    <dialog ref={ref} aria-label={title} onCancel={(e) => { e.preventDefault(); onClose(); }} onMouseDown={(e) => { if (e.target === ref.current) onClose(); }} className={`m-auto max-h-[88vh] w-full overflow-hidden rounded-lg bg-card p-0 text-ink shadow-2xl backdrop:bg-binder/50 ${wide ? "max-w-6xl" : "max-w-xl"}`}>
      <div className="flex max-h-[88vh] flex-col">
        <div className="flex items-center justify-between border-b border-line px-5 py-3">
          <h2 className="text-base font-semibold">{title}</h2>
          <button type="button" onClick={onClose} aria-label={t("common.close")} title={t("common.close")} className="rounded p-1.5 text-muted hover:bg-surface hover:text-ink"><Icon name="close" /></button>
        </div>
        <div className="overflow-y-auto px-5 py-4">{children}</div>
        {footer ? <div className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</div> : null}
      </div>
    </dialog>
  );
}

export interface Toast {
  id: number;
  tone: "info" | "good" | "bad";
  message: string;
  /** Fichier produit : propose de l'ouvrir ou de le montrer. */
  file?: string;
}

const TOAST_DELAY = 7000;

function ToastItem({ toast, onClose, onOpen, onReveal }: { toast: Toast; onClose: () => void; onOpen: (path: string) => void; onReveal: (path: string) => void }) {
  const { t } = useTranslation();
  const close = useRef(onClose);
  close.current = onClose;
  // Une erreur ou un fichier à ouvrir reste affiché jusqu'à sa fermeture.
  const persistent = toast.tone === "bad" || toast.file !== undefined;
  useEffect(() => {
    if (persistent) return undefined;
    const timer = window.setTimeout(() => close.current(), TOAST_DELAY);
    return () => window.clearTimeout(timer);
  }, [persistent]);
  const edge = toast.tone === "bad" ? "border-l-red-700" : toast.tone === "good" ? "border-l-emerald-600" : "border-l-action";
  return (
    <div role={toast.tone === "bad" ? "alert" : "status"} className={`flex w-96 items-start gap-3 rounded-md border border-l-4 border-line bg-card p-3 shadow-lg ${edge}`}>
      <div className="min-w-0 flex-1">
        <p className="[overflow-wrap:anywhere]">{toast.message}</p>
        {toast.file ? (
          <>
            <p className="mt-1 text-muted [overflow-wrap:anywhere]">{toast.file}</p>
            <div className="mt-2 flex gap-2">
              <Button onClick={() => onOpen(toast.file!)}>{t("toast.open")}</Button>
              <Button variant="ghost" onClick={() => onReveal(toast.file!)}>{t("toast.reveal")}</Button>
            </div>
          </>
        ) : null}
      </div>
      <button type="button" onClick={onClose} aria-label={t("common.close")} title={t("common.close")} className="rounded p-1 text-muted hover:bg-surface hover:text-ink"><Icon name="close" /></button>
    </div>
  );
}

export function Toasts({ toasts, onClose, onOpen, onReveal }: { toasts: Toast[]; onClose: (id: number) => void; onOpen: (path: string) => void; onReveal: (path: string) => void }) {
  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2">
      {toasts.map((toast) => <ToastItem key={toast.id} toast={toast} onClose={() => onClose(toast.id)} onOpen={onOpen} onReveal={onReveal} />)}
    </div>
  );
}
