// Essai réel sous Windows : ouvre l'application, analyse un dossier, calcule le
// diagnostic et le plan, visite chaque page. Échoue à la première erreur.
// Usage : node check-window.mjs <exécutable> [capture.png]
import { spawn, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [exe, shot = "fenetre.png"] = process.argv.slice(2);
const PORT = 9222;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const app = spawn(exe, [], {
  env: { ...process.env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` },
  stdio: "inherit",
});
let exited = null;
app.on("exit", (code) => (exited = code));

let page;
for (let i = 0; i < 60 && !page && exited === null; i += 1) {
  await wait(1000);
  try {
    const targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
    page = targets.find((t) => t.type === "page");
  } catch {
    /* pas encore prêt */
  }
}
if (!page) {
  console.log(`::error::Aucune page : application ${exited === null ? "ouverte mais muette" : `fermée (code ${exited})`}.`);
  process.exit(1);
}
console.log("Page :", page.url);
const socket = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => (socket.onopen = r));
let id = 0;
const pending = new Map();
const problems = [];
socket.onmessage = ({ data }) => {
  const m = JSON.parse(data);
  if (m.id) pending.get(m.id)?.(m);
  if (m.method === "Runtime.exceptionThrown") problems.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
  if (m.method === "Log.entryAdded" && m.params.entry.level === "error") problems.push(`${m.params.entry.text} ${m.params.entry.url ?? ""}`);
};
const send = (method, params = {}) => new Promise((r) => { id += 1; pending.set(id, r); socket.send(JSON.stringify({ id, method, params })); });
const text = async () => (await send("Runtime.evaluate", { expression: "document.getElementById('root')?.innerText ?? ''", returnByValue: true })).result?.result?.value ?? "";
await send("Runtime.enable");
await send("Log.enable");
await send("Page.enable");
let shown = "";
for (let i = 0; i < 30 && shown.trim() === ""; i += 1) { await wait(1000); shown = await text(); }
if (shown.trim() === "") {
  // Rejoue le chargement pour recueillir l'erreur.
  await send("Page.reload", { ignoreCache: true });
  await wait(8000);
  console.log("Après rechargement :", JSON.stringify((await text()).slice(0, 200)));
}
// Parcours complet, seulement si l'interface s'est affichée.
const run = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;
const click = (label, scope = "document") => run(`(() => { const b = [...${scope}.querySelectorAll("button")].find((x) => x.innerText.trim().startsWith(${JSON.stringify(label)}) && !x.disabled); b?.click(); return !!b; })()`);
const until = async (what, condition) => {
  for (let i = 0; i < 40; i += 1) {
    if (await condition()) return;
    await wait(500);
  }
  problems.push(`Attendu, non obtenu : ${what}`);
};
const title = () => run("document.querySelector('h1')?.innerText ?? ''");
const menu = "document.querySelector('aside')";
if (shown.trim() !== "") {
  const folder = mkdtempSync(join(tmpdir(), "partage-"));
  for (const d of ["RH/Paie", "CIAS", "Urbanisme"]) mkdirSync(join(folder, d), { recursive: true });
  writeFileSync(join(folder, "RH/Paie/bulletin_de_paie.txt"), "salaire");
  writeFileSync(join(folder, "CIAS/dossier social.txt"), "x");
  writeFileSync(join(folder, "Urbanisme/plan.txt"), "plan");
  writeFileSync(join(folder, "CIAS/Certificat MDPH.pdf"), "certificat");
  writeFileSync(join(folder, "Urbanisme/suivi.accdb"), "base");
  // Documents fictifs, aux noms anodins, et deux copies abîmées.
  cpSync(".github/essai", join(folder, "Documents"), { recursive: true });
  writeFileSync(join(folder, "Documents/abime.pdf"), "%PDF-1.7 fichier tronqué");
  writeFileSync(join(folder, "Documents/abime.docx"), Buffer.from("PK\x03\x04 fichier tronqué", "latin1"));
  writeFileSync(join(folder, "Urbanisme/zonage.pdf"), "même contenu");
  writeFileSync(join(folder, "Urbanisme/zonage - Copie.pdf"), "même contenu");
  await click("Nouvelle analyse", menu);
  await until("champ du dossier", () => run("!!document.querySelector('#source-path')"));
  await run(`(() => { const i = document.querySelector("#source-path"); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(i, ${JSON.stringify(folder)}); i.dispatchEvent(new Event("input", { bubbles: true })); })()`);
  await wait(300);
  await click("Lancer l'analyse complète");
  await until("synthèse après l'analyse", async () => (await title()) === "Synthèse");
  await click("Diagnostic", menu);
  await until("bouton du diagnostic", () => click("Lancer le diagnostic"));
  await until("diagnostic", async () => (await text()).includes("Répartition du volume"));
  await click("Architecture cible", menu);
  await until("bouton du plan", () => click("Proposer un plan"));
  await until("plan", async () => (await text()).includes("SITE-RH"));
  for (const name of ["Toutes les analyses", "Synthèse", "Structure des dossiers", "Compatibilité", "Données sensibles", "Diagnostic", "Architecture cible"]) {
    await click(name, menu);
    await until(`page « ${name} »`, async () => (await title()) === name);
    await wait(300);
  }
  console.log("Pages visitées, dernière :", await title());
  await click("Données sensibles", menu);
  await until("motif en toutes lettres", async () => /Santé ou social\s: MDPH/.test(await text()));
  // Le contenu fait foi : ces noms ne disent rien.
  const list = await text();
  for (const name of ["courrier.pdf", "lettre.doc", "note.docx", "liste.xls"]) {
    if (!new RegExp(`Documents/${name.replace(".", "\\.")}\\s+Restreint\\s+[^\\n]*Numéro de sécurité sociale`).test(list)) problems.push(`Contenu non reconnu : ${name}`);
  }
  await until("bilan de lecture", async () => {
    const seen = await text();
    return /1\s+Numérisés, sans texte/.test(seen) && /1\s+Protégés par mot de passe/.test(seen) && /2\s+Illisibles/.test(seen);
  });
  await click("Notes de version", menu);
  await until("notes en français", async () => (await text()).includes("Lecture des PDF, Word et Excel"));
  await click("Fermer");
  // Une décision se note, compte dans l'avancement et s'affiche.
  await click("Architecture cible", menu);
  await until("copie renommée reconnue", async () => /Doublons[\s\S]{0,120}?\b1 fichier/.test(await text()));
  await until("base Access à part", async () => /À traiter à part\s+0 \/ 1 décidés/.test(await text()));
  await click("À arbitrer", "document.querySelector('main')");
  await until("bouton Décider", () => click("Décider"));
  await until("choix", () => run(`(() => { const r = document.querySelector("dialog input[value=keep]"); r?.click(); return !!r; })()`));
  await wait(200);
  await click("Enregistrer", "document.querySelector('dialog')");
  await until("décision enregistrée", async () => /À arbitrer\s+1 \/ \d+ décidés/.test(await text()));
  await click("Synthèse", menu);
  await click("Données sensibles", menu);
  await until("export des données sensibles proposé", async () => (await text()).includes("Exporter en CSV"));
  // Une seconde ouverture doit s'arrêter d'elle-même et laisser la première intacte.
  const second = spawn(exe, [], { stdio: "ignore" });
  let closed = false;
  second.on("exit", () => (closed = true));
  await until("fermeture de la seconde ouverture", () => closed);
  await until("première fenêtre toujours active", async () => exited === null && (await title()) === "Données sensibles");
}
{
  await click("Toutes les analyses", menu); await wait(800); console.log("LISTE :", JSON.stringify((await text()).slice(200, 700)));
  const analyse = async (dossier, lire) => {
    await click("Nouvelle analyse", menu); await wait(300);
    await run(`(() => { const i = document.querySelector("#source-path"); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(i, ${JSON.stringify(dossier)}); i.dispatchEvent(new Event("input", { bubbles: true })); const c = document.querySelector("input[type=checkbox]"); if (c.checked !== ${lire}) c.click(); })()`);
    await wait(200); const t0 = Date.now(); await click("Lancer l'analyse complète");
    for (let i = 0; i < 2400 && (await title()) !== "Synthèse"; i += 1) await wait(250);
    return ((Date.now() - t0) / 1000).toFixed(1);
  };
  const gros = mkdtempSync(join(tmpdir(), "gros-"));
  const noms = ["courrier.pdf", "lettre.doc", "note.docx", "liste.xls"];
  for (let i = 0; i < 3000; i += 1) cpSync(join(".github/essai", noms[i % 4]), join(gros, `d${i}${noms[i % 4].slice(noms[i % 4].lastIndexOf("."))}`));
  console.log("MESURE sans lecture :", await analyse(gros, false), "s");
  console.log("MESURE avec lecture :", await analyse(gros, true), "s");
  await click("Données sensibles", menu); await wait(1500); console.log("MESURE bilan :", JSON.stringify((await text()).slice(240, 420)));
}
const capture = await send("Page.captureScreenshot");
if (capture.result?.data) writeFileSync(shot, Buffer.from(capture.result.data, "base64"));
console.log("Navigateur :", (await send("Browser.getVersion")).result?.product);
console.log("Texte affiché :", JSON.stringify(shown.slice(0, 400)));
console.log("Erreurs :", problems.length ? problems.join("\n---\n") : "aucune");
spawnSync("taskkill", ["/pid", String(app.pid), "/t", "/f"]);
if (shown.trim() === "" || problems.length > 0) {
  console.log("::error::L'application ne fonctionne pas correctement sous Windows.");
  process.exit(1);
}
process.exit(0);
