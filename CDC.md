# CAHIER DES CHARGES FONCTIONNEL & ARCHITECTURAL
## Projet : **NexusMigrate** *(par SYNÍR Studio)* — Solution d'audit et de migration documentaire SMB vers Microsoft SharePoint Online

---

### 1. VISION DU PRODUIT & OBJECTIFS
1. **Finalité :** Concevoir une application bureautique Windows professionnelle permettant d'auditer des partages de fichiers réseau locaux (**SMB / UNC**) et de migrer leur contenu documentaire vers **Microsoft SharePoint Online** (bibliothèques de documents) de manière sécurisée, traçable et résiliente.
2. **Philosophie « Audit avant Transfert » :** Aucun fichier ne doit être poussé vers SharePoint sans avoir été préalablement analysé, vérifié contre les contraintes techniques de Microsoft 365 et corrigé/validé via une étape de pré-contrôle.
3. **Architecture modulaire & évolutive :** Le code est structuré en briques indépendantes (scanner réseau, moteur de règles SharePoint, connecteur Microsoft Graph / Entra ID, base locale SQLite, interface React) permettant un développement incrémental par lots sans refonte.
4. **Internationalisation native (Bilingue FR / EN) :** Interface disponible dès le départ en **Français** (par défaut, `fr.json`) et en **Anglais** (`en.json`) via `i18next`, avec sélecteur de langue dans la barre supérieure et aucun texte figé en dur dans les composants.
5. **Sécurité & Confidentialité :** Toutes les analyses locales s'exécutent sur le poste administrateur sans transit par un serveur tiers. Les jetons OAuth2 et secrets d'application Entra ID sont chiffrés via le **Gestionnaire d'identifiants Windows** (`keyring`).

---

### 2. STACK TECHNIQUE & ARCHITECTURE DU PROJET
* **Socle applicatif :** Tauri v2, Rust (édition 2021+), React 19, TypeScript strict, Tailwind CSS v4.
* **Design System :** Thème clair épuré par défaut (avec bascule mode sombre/système), navigation latérale gauche, cartes d'indicateurs arrondies, tableaux de données lisibles et barre d'état de sécurité en pied de fenêtre.
* **Persistance locale :** SQLite embarqué (`rusqlite` / `sqlx`) pour stocker l'inventaire des fichiers scannés, les anomalies détectées, les règles de renommage, la file de transfert et les journaux d'audit.
* **Packaging Windows :** Exécutable natif Windows (`.exe` / installeur NSIS) généré via `npm run tauri build`.

```text
NexusMigrate/
├── CDC.md                       # Présent cahier des charges de référence
├── README.md                    # Documentation d'installation, architecture et commandes
├── package.json                 # Scripts frontend & Tauri
├── src/                         # Frontend React 19 + TypeScript + Tailwind CSS v4
│   ├── locales/                 # Traductions i18next (fr.json, en.json)
│   ├── components/              # Composants UI réutilisables (Layout, Tables, Badges, Modales)
│   ├── views/                   # Vues principales (Tableau de bord, Sources SMB, Cibles SharePoint, Règles & Mapping, Journal d'audit, Paramètres)
│   └── types/                   # Contrats TypeScript alignés sur les structures Rust
└── src-tauri/                   # Backend Rust (Tauri v2)
    ├── Cargo.toml
    └── src/
        ├── main.rs / lib.rs     # Point d'entrée et enregistrement des commandes IPC Tauri
        ├── db.rs                # Initialisation et requêtes SQLite (sessions, fichiers, logs)
        ├── security.rs          # Coffre-fort Windows Keyring (secrets Entra ID / tokens)
        ├── smb_scanner.rs       # Parcours asynchrone de l'arborescence réseau SMB/UNC
        ├── sharepoint_audit.rs  # Moteur de règles de conformité SharePoint Online
        ├── sanitizer.rs         # Simulation et correction automatique des noms/chemins
        └── graph_client.rs      # Connecteur Microsoft Graph API (Entra ID, upload par blocs)
