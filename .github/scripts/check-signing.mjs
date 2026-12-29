// Vérifie, avant la longue compilation, que la clé de signature s'ouvre avec le
// mot de passe fourni et qu'elle correspond à la clé publique des postes installés.
// N'affiche jamais ni la clé ni le mot de passe.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const fail = (message) => {
  console.log(`::error::${message}`);
  process.exitCode = 1;
};

// Format minisign : algorithme (2 octets), identifiant de clé (8 octets), données.
const keyId = (encoded) => {
  const line = Buffer.from(encoded, "base64").toString("utf8").split(/\r?\n/)[1];
  return Buffer.from(line, "base64").subarray(2, 10).toString("hex");
};

const config = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8"));
const dir = mkdtempSync(join(tmpdir(), "signing-"));
const file = join(dir, "probe.txt");
try {
  writeFileSync(file, "probe");
  const result = spawnSync(
    process.execPath,
    ["node_modules/@tauri-apps/cli/tauri.js", "signer", "sign", file],
    {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 120_000,
      env: {
        ...process.env,
        TAURI_SIGNING_PRIVATE_KEY_PASSWORD: process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD ?? "",
      },
    },
  );
  const output = `${result.stdout}${result.stderr}`;
  if (result.status !== 0) {
    fail(
      /password/i.test(output)
        ? "Mot de passe de la cle incorrect ou absent : corrigez le secret TAURI_SIGNING_PRIVATE_KEY_PASSWORD."
        : "Cle de signature illisible : recopiez le contenu entier du fichier .key dans TAURI_SIGNING_PRIVATE_KEY.",
    );
  } else if (keyId(readFileSync(`${file}.sig`, "utf8")) !== keyId(config.plugins.updater.pubkey)) {
    fail("Cette cle n'est pas celle de NexusMigration : les postes installes refuseraient la mise a jour.");
  } else {
    console.log("Clé et mot de passe valides, conformes à la clé publique de l'application.");
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
