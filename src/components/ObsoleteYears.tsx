import { useTranslation } from "react-i18next";
import { inputClass } from "./ui";

const CHOICES = [1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 15, 20, 30];

/** Seuil d'ancienneté, commun au diagnostic et au plan de toutes les analyses. */
export default function ObsoleteYears({ years, used, busy, onChange }: { years: number; used?: number; busy: boolean; onChange: (years: number) => void }) {
  const { t } = useTranslation();
  return (
    <div data-pdf-exclude className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1">
      <label className="flex items-center gap-2">
        {t("obsolete.label")}
        <select value={years} disabled={busy} onChange={(e) => onChange(Number(e.currentTarget.value))} className={`${inputClass} px-2`}>
          {CHOICES.map((value) => <option key={value} value={value}>{t("obsolete.years", { count: value })}</option>)}
        </select>
      </label>
      {used !== undefined && used !== years ? <span role="status" className="font-medium text-amber-900">{t("obsolete.outdated", { count: used })}</span> : null}
    </div>
  );
}
