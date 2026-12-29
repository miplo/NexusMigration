import i18n from "../locales/i18n";
import type { Session } from "../types/migration";

const locale = () => (i18n.language?.startsWith("en") ? "en-GB" : "fr-FR");

export function formatNumber(value: number, digits = 0): string {
  return value.toLocaleString(locale(), { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

export function formatPercent(part: number, total: number): string {
  return `${formatNumber(total > 0 ? (part / total) * 100 : 0, 1)} %`;
}

export function formatBytes(bytes: number): string {
  const units = i18n.language?.startsWith("en") ? ["B", "KiB", "MiB", "GiB", "TiB"] : ["o", "Kio", "Mio", "Gio", "Tio"];
  let value = Math.max(0, bytes);
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${formatNumber(value, unit === 0 ? 0 : value < 10 ? 2 : 1)} ${units[unit]}`;
}

export function formatDate(value: string | null, withTime = true): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(locale(), {
    day: "2-digit",
    month: "short",
    year: "numeric",
    ...(withTime ? { hour: "2-digit", minute: "2-digit" } : {}),
  });
}

/** Dernier segment d'un chemin : le nom sous lequel on reconnaît une analyse. */
export function folderName(path: string): string {
  const parts = path.split(/[\\/]+/).filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

export function isInProgress(session: Session): boolean {
  return ["scanning", "auditing", "migrating"].includes(session.status);
}

/** Recherche insensible à la casse et aux accents. */
export function normalize(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

export function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
