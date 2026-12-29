import { toCanvas } from "html-to-image";
import { jsPDF } from "jspdf";
import { formatDate } from "../lib/format";

/**
 * V1.2.7 — Export PDF paysage fidèle d'une page de l'écran.
 *
 * Le contenu visible est capturé tel quel (`html-to-image`, rendu navigateur
 * réel : Tailwind, tableaux, barres) puis paginé verticalement dans un PDF
 * A4 **paysage** via jsPDF — l'apparence du rapport est identique à celle du
 * logiciel. Les contrôles interactifs (`button`, `input`, `select`,
 * `textarea`, `[data-pdf-exclude]`) sont exclus de la capture.
 * Chaque page reçoit un en-tête (titre + date) et un pied (app + pagination).
 */

/** Résultat d'un export PDF : le document généré, prêt à être enregistré. */
export interface PdfReportResult {
  /** Contenu binaire du PDF (à enregistrer par l'appelant, cf. `App.tsx`). */
  blob: Blob;
  /** Nom de fichier proposé, horodaté (ex. `nexusmigration-historique-2026-12-14_15-04-05.pdf`). */
  fileName: string;
}

export interface PdfReportOptions {
  /** Titre affiché dans l'en-tête du PDF (déjà traduit par l'appelant). */
  title: string;
  /** Nom de fichier sans extension (ex. `nexusmigration-historique`). */
  fileName: string;
  /** Texte du pied de page (déjà traduit), ex. `NexusMigration v1.2.7`. */
  footerText: string;
  /** Libellé du numéro de page, ex. `Page`. */
  pageLabel: string;
  /** Libellé de la date de génération, ex. `Généré le`. */
  generatedAtLabel: string;
}

const PAGE_W = 297; // mm — A4 paysage
const PAGE_H = 210; // mm
const MARGIN = 10; // mm
const HEADER_H = 12; // mm (titre + date)
const FOOTER_H = 10; // mm (nom app + pagination)
const BLOCK_GAP = 4; // mm

/**
 * Prédicat d'exclusion des éléments interactifs (boutons, champs, listes
 * déroulantes…) et des éléments marqués `data-pdf-exclude` (bouton « Exporter
 * en PDF » lui-même, infobulles d'aide…).
 *
 * V1.2.8 — correction du bug « PDF vides » : l'option `filter` de
 * `html-to-image` attend un prédicat de CONSERVATION — un nœud est cloné
 * seulement si `filter(node)` retourne `true` (`clone-node.js` :
 * `if (!isRoot && options.filter && !options.filter(node)) return null`).
 * La version précédente passait directement ce prédicat d'exclusion comme
 * `filter`, inversant la sémantique : tous les éléments ordinaires (et leurs
 * sous-arbres, textes compris) étaient rejetés, et la capture ne contenait
 * plus que le fond blanc et la bordure du bloc → PDF visuellement vide.
 */
function isExcluded(node: Node): boolean {
  if (node.nodeType !== Node.ELEMENT_NODE) return false;
  const el = node as HTMLElement;
  if (el.hasAttribute("data-pdf-exclude")) return true;
  const tag = el.tagName;
  return tag === "BUTTON" || tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA";
}

/** Prédicat de conservation attendu par `html-to-image` (voir `isExcluded`). */
function isIncluded(node: Node): boolean {
  return !isExcluded(node);
}

function sanitizeFileName(name: string): string {
  const cleaned = name.replace(/[\\/:*?"<>|]/g, "-").trim();
  return cleaned.length > 0 ? cleaned : "nexusmigration";
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/**
 * Nom de fichier du rapport, horodaté à la seconde
 * (`nexusmigration-<page>-2026-12-14_15-04-05.pdf`) : chaque génération
 * produit un fichier distinct dans le dossier de dépôt, sans jamais écraser
 * un rapport précédent.
 */
function timestampedFileName(base: string): string {
  const now = new Date();
  const stamp =
    `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())}` +
    `_${pad2(now.getHours())}-${pad2(now.getMinutes())}-${pad2(now.getSeconds())}`;
  return `${sanitizeFileName(base)}-${stamp}.pdf`;
}

function context2d(canvas: HTMLCanvasElement): CanvasRenderingContext2D {
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("Capture impossible.");
  return ctx;
}

/**
 * Capture presque entièrement blanche (moins de 0,5 % de pixels non blancs) :
 * le contenu n'a pas été rendu, mieux vaut échouer que produire un PDF vide.
 */
function isNearlyBlank(canvas: HTMLCanvasElement): boolean {
  const { data } = context2d(canvas).getImageData(0, 0, canvas.width, Math.min(canvas.height, 2000));
  let inked = 0;
  let sampled = 0;
  for (let i = 0; i < data.length; i += 4 * 16) {
    sampled += 1;
    if (data[i] < 250 || data[i + 1] < 250 || data[i + 2] < 250) inked += 1;
  }
  return sampled > 0 && inked / sampled < 0.005;
}

/**
 * Remonte la coupe jusqu'au filet qui sépare deux rangées ou, à défaut,
 * jusqu'à une ligne sans texte : aucune rangée n'est tranchée.
 */
function cleanCut(canvas: HTMLCanvasElement, top: number, wanted: number): number {
  const reach = Math.min(500, wanted - top - 1);
  const x = Math.round(canvas.width * 0.04);
  const width = canvas.width - 2 * x;
  const { data } = context2d(canvas).getImageData(x, wanted - reach, width, reach);
  let blank: number | null = null;
  for (let row = reach - 1; row >= 0; row -= 1) {
    const start = row * width * 4;
    const [r, g, b] = [data[start], data[start + 1], data[start + 2]];
    let uniform = true;
    for (let i = start; uniform && i < start + width * 4; i += 8) {
      uniform = Math.abs(data[i] - r) + Math.abs(data[i + 1] - g) + Math.abs(data[i + 2] - b) < 9;
    }
    if (!uniform) continue;
    if (r + g + b < 740) return wanted - reach + row + 1;
    blank ??= wanted - reach + row;
  }
  return blank ?? wanted;
}

/** Pose l'en-tête (titre + date) et le pied de page (app + pagination). */
function stampHeaderFooter(
  doc: jsPDF,
  options: PdfReportOptions,
  pageNumber: number,
  pageCount: number,
): void {
  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(23, 23, 23);
  doc.text(options.title, MARGIN, MARGIN + 4);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(115, 115, 115);
  doc.text(`${options.generatedAtLabel} : ${formatDate(new Date().toISOString())}`, PAGE_W - MARGIN, MARGIN + 4, {
    align: "right",
  });
  doc.setDrawColor(212, 212, 212);
  doc.setLineWidth(0.3);
  doc.line(MARGIN, MARGIN + HEADER_H - 2, PAGE_W - MARGIN, MARGIN + HEADER_H - 2);
  doc.line(MARGIN, PAGE_H - MARGIN - FOOTER_H + 2, PAGE_W - MARGIN, PAGE_H - MARGIN - FOOTER_H + 2);
  doc.setFontSize(9);
  doc.text(options.footerText, MARGIN, PAGE_H - MARGIN + 2);
  doc.text(`${options.pageLabel} ${pageNumber} / ${pageCount}`, PAGE_W - MARGIN, PAGE_H - MARGIN + 2, {
    align: "right",
  });
}

/**
 * Capture le(s) nœud(s) DOM fourni(s), les pagine en paysage A4 et déclenche
 * le téléchargement du PDF. Lève en cas d'échec (l'appelant affiche l'erreur).
 */
export async function exportNodesToLandscapePdf(
  nodes: HTMLElement[],
  options: PdfReportOptions,
): Promise<PdfReportResult> {
  const visible = nodes.filter((n) => n.offsetParent !== null || n === document.body);
  if (visible.length === 0) throw new Error("Aucun contenu visible à exporter.");

  const contentTop = MARGIN + HEADER_H;
  const contentBottom = PAGE_H - MARGIN - FOOTER_H;
  const contentH = contentBottom - contentTop;
  const contentW = PAGE_W - MARGIN * 2;

  const doc = new jsPDF({ orientation: "landscape", unit: "mm", format: "a4" });
  let yCursor = contentTop;

  const newPage = () => {
    doc.addPage();
    yCursor = contentTop;
  };

  for (const node of visible) {
    const rect = node.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    const canvas = await toCanvas(node, { pixelRatio: 2, backgroundColor: "#ffffff", filter: isIncluded });
    if (node.innerText.trim() !== "" && isNearlyBlank(canvas)) throw new Error("la page n'a pas pu être capturée.");
    const mmPerPx = contentW / canvas.width;
    const pagePx = Math.floor(contentH / mmPerPx);
    // Un bloc qui tient sur une page n'est jamais coupé.
    if (yCursor > contentTop && canvas.height * mmPerPx > contentBottom - yCursor) newPage();
    let top = 0;
    while (top < canvas.height) {
      const bottom = canvas.height - top <= pagePx ? canvas.height : cleanCut(canvas, top, top + pagePx);
      const slice = document.createElement("canvas");
      slice.width = canvas.width;
      slice.height = bottom - top;
      context2d(slice).drawImage(canvas, 0, -top);
      const height = slice.height * mmPerPx;
      // JPEG : jsPDF recompresse les PNG en JavaScript, très lentement.
      doc.addImage(slice.toDataURL("image/jpeg", 0.92), "JPEG", MARGIN, yCursor, contentW, height);
      yCursor += height + BLOCK_GAP;
      top = bottom;
      if (top < canvas.height) newPage();
    }
  }

  // En-tête / pied de page sur chaque page créée (pagination finale connue).
  const pageCount = doc.getNumberOfPages();
  for (let i = 1; i <= pageCount; i += 1) {
    doc.setPage(i);
    stampHeaderFooter(doc, options, i, pageCount);
  }

  // V1.2.8 — plus de `doc.save()` (téléchargement WebView2 opaque, emplacement
  // inconnu de l'utilisateur) : le `Blob` est retourné à l'appelant qui
  // l'enregistre via le backend Tauri (`save_pdf_report`, dans le dossier
  // Téléchargements) et affiche le chemin complet avec lien d'ouverture.
  return {
    blob: doc.output("blob"),
    fileName: timestampedFileName(options.fileName),
  };
}
