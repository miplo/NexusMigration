// Change le numéro de version de NexusMigration partout où il apparaît.
// À lancer depuis le dossier du projet :  node scripts/nouvelle-version.mjs 2.1.2
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const next = process.argv[2] ?? "";
const stop = (message) => {
  console.error(message);
  process.exit(1);
};
if (!/^\d+\.\d+\.\d+$/.test(next)) stop("Indique un numéro du type 2.1.2 : node scripts/nouvelle-version.mjs 2.1.2");
if (!existsSync("src-tauri/tauri.conf.json")) stop("Lance cette commande depuis le dossier NexusMigration.");

const current = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")).version;
const rank = (v) => v.split(".").reduce((total, n) => total * 100000 + Number(n), 0);
if (rank(next) <= rank(current)) stop(`La version doit être supérieure à l'actuelle (${current}).`);

const v = current.replaceAll(".", "\\.");
// fichier, motif à trouver, nombre d'occurrences attendu
const targets = [
  ["src-tauri/tauri.conf.json", `("version": ")${v}(")`, 1],
  ["package.json", `("version": ")${v}(")`, 1],
  ["package-lock.json", `("name": "tauri-app",\\s+"version": ")${v}(")`, 2],
  ["src-tauri/Cargo.toml", `(\\nversion = ")${v}(")`, 1],
  ["src-tauri/Cargo.lock", `(name = "tauri-app"\\r?\\nversion = ")${v}(")`, 1],
  ["README.md", `(^# NexusMigration — v)${v}()`, 1],
];
// Tout est contrôlé avant la première écriture.
const edits = targets.map(([file, pattern, expected]) => {
  const text = readFileSync(file, "utf8");
  const regex = new RegExp(pattern, "g");
  const found = [...text.matchAll(regex)].length;
  if (found !== expected) stop(`${file} : ${found} occurrence(s) au lieu de ${expected}. Rien n'a été modifié.`);
  return [file, text.replace(regex, `$1${next}$2`)];
});
for (const [file, text] of edits) writeFileSync(file, text);
console.log(`Version ${current} -> ${next} : ${edits.length} fichiers modifiés.`);
