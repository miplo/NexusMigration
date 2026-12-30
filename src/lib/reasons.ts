import type { TFunction } from "i18next";

/** Motifs de sensibilité en toutes lettres : « rh:avenant » devient « Ressources humaines : avenant ». */
export function reasonText(reasons: string | null, t: TFunction): string {
  return (reasons ?? "")
    .split(";")
    .filter(Boolean)
    .map((reason) => {
      const [code, term] = reason.split(":");
      const label = t(`reason.${code}`, { defaultValue: code });
      return term ? t("reason.found", { label, term }) : label;
    })
    .join(", ");
}
