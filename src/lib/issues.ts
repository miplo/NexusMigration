import type { TFunction } from "i18next";
import type { AuditIssue } from "../types/migration";

/** Caractères refusés par SharePoint Online, et caractères de contrôle. */
// eslint-disable-next-line no-control-regex
const FORBIDDEN = /["*:<>?/\\|\u0000-\u001f\u007f-\u009f]/g;

/** Précision utile à la correction, dans la langue de l'interface. */
export function issueDetail(issue: AuditIssue, t: TFunction): string | null {
  const name = issue.relative_path.split("/").pop() ?? "";
  if (issue.issue_type === "invalid_chars") {
    const found = [...new Set(name.match(FORBIDDEN) ?? [])].map((c) => (c < " " || c > "~" ? `U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}` : c));
    return found.length > 0 ? t("names.chars", { list: found.join("  ") }) : null;
  }
  if (issue.issue_type === "path_too_long") return t("names.length", { path: [...issue.relative_path].length, name: [...name].length });
  return null;
}
