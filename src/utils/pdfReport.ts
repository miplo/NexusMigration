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

/** Résultat d'un export PDF : le document généré, prêt à être enregistré. */
export interface PdfReportResult {
  /** Contenu binaire du PDF (à enregistrer par l'appelant, cf. `App.tsx`). */
  blob: Blob;
  /** Nom de fichier proposé, horodaté (ex. `nexusmigration-historique-2026-12-14_15-04-05.pdf`). */
  fileName: string;
}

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

/**
 * Détecte une image de capture quasi intégralement blanche (moins de 0,5 %
 * de pixels non blancs, échantillonnage par pas de 16 px) : signature du bug
 * v1.2.7 où le filtre inversé ne laissait subsister que fond et bordure.
 */
function isNearlyBlank(img: HTMLImageElement): boolean {
  const canvas = document.createElement("canvas");
  canvas.width = img.width;
  canvas.height = img.height;
  const ctx = canvas.getContext("2d");
  if (!ctx) return false;
  ctx.drawImage(img, 0, 0);
  const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
  let nonWhite = 0;
  let sampled = 0;
  for (let i = 0; i < data.length; i += 4 * 16) {
    sampled += 1;
    if (!(data[i] === 255 && data[i + 1] === 255 && data[i + 2] === 255)) nonWhite += 1;
  }
  return sampled > 0 && nonWhite / sampled < 0.005;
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
): Promise<PdfReportResult> {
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
      // `html-to-image` conserve les nœuds pour lesquels le filtre retourne
      // `true` : on lui passe donc le prédicat inverse de `isExcluded`
      // (bug corrigé en v1.2.8 — voir le commentaire de `isExcluded`).
      filter: isIncluded,
    });
    const img = await loadImage(dataUrl);
    // Garde anti-régression (v1.2.8) : une capture quasi blanche alors que le
    // bloc contient du texte visible signifie que la capture a échoué (filtre
    // inversé, styles non résolus…) — mieux vaut échouer explicitement que de
    // produire un PDF vide trompeur. Le seuil est large pour ne jamais
    // rejeter un bloc légitimement clair (ex. tableau quasi vide).
    if (node.innerText.trim() !== "" && isNearlyBlank(img)) {
      throw new Error("NexusMigrate PDF : capture DOM quasi vide malgré du contenu visible (capture refusée).");
    }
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

  // V1.2.8 — plus de `doc.save()` (téléchargement WebView2 opaque, emplacement
  // inconnu de l'utilisateur) : le `Blob` est retourné à l'appelant qui
  // l'enregistre via le backend Tauri (`save_pdf_report`, dans le dossier
  // Téléchargements) et affiche le chemin complet avec lien d'ouverture.
  return {
    blob: doc.output("blob"),
    fileName: timestampedFileName(options.fileName),
  };
}
