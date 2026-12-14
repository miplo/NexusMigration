import { toPng } from "html-to-image";
import { jsPDF } from "jspdf";

/**
 * V1.2.7 â€” Export PDF paysage fidÃ¨le d'une page de l'Ã©cran.
 *
 * Le contenu visible est capturÃ© tel quel (`html-to-image`, rendu navigateur
 * rÃ©el : Tailwind, tableaux, barres) puis paginÃ© verticalement dans un PDF
 * A4 **paysage** via jsPDF â€” l'apparence du rapport est identique Ã  celle du
 * logiciel. Les contrÃ´les interactifs (`button`, `input`, `select`,
 * `textarea`, `[data-pdf-exclude]`) sont exclus de la capture.
 * Chaque page reÃ§oit un en-tÃªte (titre + date) et un pied (app + pagination).
 */

export interface PdfReportOptions {
  /** Titre affichÃ© dans l'en-tÃªte du PDF (dÃ©jÃ  traduit par l'appelant). */
  title: string;
  /** Nom de fichier sans extension (ex. `nexusmigration-historique`). */
  fileName: string;
  /** Texte du pied de page (dÃ©jÃ  traduit), ex. `NexusMigration v1.2.7`. */
  footerText: string;
  /** LibellÃ© du numÃ©ro de page, ex. `Page`. */
  pageLabel: string;
  /** LibellÃ© de la date de gÃ©nÃ©ration, ex. `GÃ©nÃ©rÃ© le`. */
  generatedAtLabel: string;
}

const PAGE_W = 297; // mm â€” A4 paysage
const PAGE_H = 210; // mm
const MARGIN = 10; // mm
const HEADER_H = 12; // mm (titre + date)
const FOOTER_H = 10; // mm (nom app + pagination)

/** NÅ“uds exclus de la capture : tout contrÃ´le interactif et les Ã©lÃ©ments
 * explicitement marquÃ©s `data-pdf-exclude`. */
function isExcluded(node: Node): boolean {
  if (node.nodeType !== Node.ELEMENT_NODE) return true;
  const el = node as HTMLElement;
  if (el.hasAttribute("data-pdf-exclude")) return true;
  const tag = el.tagName;
  return tag === "BUTTON" || tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA";
}

function sanitizeFileName(name: string): string {
  const cleaned = name.replace(/[\\/:*?"<>|]/g, "-").trim();
  return cleaned.length > 0 ? cleaned : "nexusmigration";
}

function loadImage(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("Ã‰chec du chargement de la capture."));
    img.src = src;
  });
}

/** Pose l'en-tÃªte (titre + date) et le pied de page (app + pagination). */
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
  doc.text(`${options.generatedAtLabel} : ${new Date().toLocaleString()}`, PAGE_W - MARGIN, MARGIN + 4, {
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
 * Capture le(s) nÅ“ud(s) DOM fourni(s), les pagine en paysage A4 et dÃ©clenche
 * le tÃ©lÃ©chargement du PDF. LÃ¨ve en cas d'Ã©chec (l'appelant affiche l'erreur).
 */
export async function exportNodesToLandscapePdf(
  nodes: HTMLElement[],
  options: PdfReportOptions,
): Promise<void> {
  const visible = nodes.filter((n) => n.offsetParent !== null || n === document.body);
  if (visible.length === 0) throw new Error("Aucun contenu visible Ã  exporter.");

  const contentTop = MARGIN + HEADER_H;
  const contentBottom = PAGE_H - MARGIN - FOOTER_H;
  const contentH = contentBottom - contentTop;
  const contentW = PAGE_W - MARGIN * 2;

  const doc = new jsPDF({ orientation: "landscape", unit: "mm", format: "a4" });
  let yCursor = contentTop;
  let isFirstContent = true;

  const newPage = () => {
    doc.addPage();
    yCursor = contentTop;
  };

  for (const node of visible) {
    const rect = node.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    const dataUrl = await toPng(node, {
      pixelRatio: 2,
      cacheBust: true,
      backgroundColor: "#ffffff",
      filter: isExcluded,
    });
    const img = await loadImage(dataUrl);
    const mmPerPx = contentW / img.width;
    const renderedH = img.height * mmPerPx;

    // Bloc tenant sur une page : page courante si la place suffit, sinon nouvelle page.
    if (renderedH <= contentH) {
      if (!isFirstContent && yCursor + renderedH > contentBottom) newPage();
      doc.addImage(dataUrl, "PNG", MARGIN, yCursor, contentW, renderedH);
      yCursor += renderedH;
      isFirstContent = false;
      continue;
    }
    // Grand bloc : découpage vertical en tranches d'une page (slicing image).
    const slicePxPerPage = Math.floor(contentH / mmPerPx);
    if (slicePxPerPage <= 0) continue;
    let offsetPx = 0;
    while (offsetPx < img.height) {
      if (!isFirstContent && yCursor > contentTop) newPage();
      const sliceH = Math.min(slicePxPerPage, img.height - offsetPx);
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = sliceH;
      const ctx = canvas.getContext("2d");
      if (!ctx) break;
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, -offsetPx);
      const sliceMmH = sliceH * mmPerPx;
      doc.addImage(canvas.toDataURL("image/png"), "PNG", MARGIN, yCursor, contentW, sliceMmH);
      yCursor += sliceMmH;
      isFirstContent = false;
      offsetPx += sliceH;
      if (offsetPx < img.height) newPage();
    }
  }

  // En-tête / pied de page sur chaque page créée (pagination finale connue).
  const pageCount = doc.getNumberOfPages();
  for (let i = 1; i <= pageCount; i += 1) {
    doc.setPage(i);
    stampHeaderFooter(doc, options, i, pageCount);
  }

  doc.save(`${sanitizeFileName(options.fileName)}.pdf`);
}
