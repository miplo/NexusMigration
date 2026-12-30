import { useTranslation } from "react-i18next";
import { thresholdYears } from "../lib/analysis";
import { formatBytes } from "../lib/format";
import type { OrgDiagnosticReport } from "../types/migration";
import { ShareBar } from "./ui";

/** Ce qui mérite d'être migré, et ce qui peut être laissé. */
export default function VolumeShare({ org }: { org: OrgDiagnosticReport }) {
  const { t } = useTranslation();
  const part = (label: string, value: number, color: number) => ({ label, value, color: `var(--color-serie-${color})`, display: formatBytes(value) });
  return (
    <ShareBar large label={t("diagnostic.volume")} segments={[
      part(t("diagnostic.useful"), org.useful_size_bytes, 1),
      part(t("diagnostic.duplicates"), org.rot.exclusive_duplicate_bytes, 2),
      part(t("diagnostic.obsolete", { count: thresholdYears(org.obsolete_threshold_days) }), org.rot.obsolete_bytes, 3),
      part(t("diagnostic.trivial"), org.rot.trivial_bytes, 4),
    ]} />
  );
}
