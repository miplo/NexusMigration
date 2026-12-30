import type { TFunction } from "i18next";
import type { OrgDiagnosticReport } from "../types/migration";
import { thresholdYears } from "./analysis";
import { formatBytes, formatDate, formatNumber } from "./format";

/** Diagnostic lisible : chiffres et préconisations, sans contenu de fichier. */
export function diagnosticMarkdown(org: OrgDiagnosticReport, t: TFunction): string {
  const line = (label: string, value: string) => `- **${label}** : ${value}`;
  return [
    `# ${t("nav.diagnostic")}`,
    "",
    `${org.source_path}  `,
    t("common.computedAt", { date: formatDate(org.generated_at) }),
    "",
    `## ${t("diagnostic.volume")}`,
    "",
    line(t("diagnostic.useful"), `${formatBytes(org.useful_size_bytes)} / ${formatBytes(org.total_size_bytes)}`),
    line(t("diagnostic.duplicates"), formatBytes(org.rot.exclusive_duplicate_bytes)),
    line(t("diagnostic.obsolete", { count: thresholdYears(org.obsolete_threshold_days) }), formatBytes(org.rot.obsolete_bytes)),
    line(t("diagnostic.trivial"), formatBytes(org.rot.trivial_bytes)),
    line(t("diagnostic.restricted"), formatNumber(org.restricted_files)),
    line(t("diagnostic.confidential"), formatNumber(org.confidential_files)),
    line(t("diagnostic.maxDepth"), String(org.max_depth)),
    line(t("diagnostic.deepFiles"), formatNumber(org.deep_files)),
    "",
    `## ${t("diagnostic.recommendations")}`,
    "",
    ...(org.recommendations.length === 0
      ? [t("diagnostic.noRecommendation")]
      : org.recommendations.flatMap((r) => [
          `### ${t(`advice.${r.kind}.title`)} (${t(`diagnostic.${r.priority}`)})`,
          "",
          t(`advice.${r.kind}.body`),
          "",
          t("diagnostic.impact", { count: r.impact_files, files: formatNumber(r.impact_files), bytes: formatBytes(r.impact_bytes) }),
          "",
          ...r.details.map((d) => `- ${d}`),
          "",
        ])),
    "",
  ].join("\n");
}
