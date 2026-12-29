# CAHIER DES CHARGES FONCTIONNEL & ARCHITECTURAL
## Projet : **NexusMigrate** *(par SYNÍR Studio)* — Solution d'audit et de migration documentaire SMB vers Microsoft SharePoint Online

---

### 1. VISION DU PRODUIT & OBJECTIFS
1. **Finalité :** Concevoir une application bureautique Windows professionnelle permettant d'auditer des partages de fichiers réseau locaux (**SMB / UNC**) et de migrer leur contenu documentaire vers **Microsoft SharePoint Online** (bibliothèques de documents) de manière sécurisée, traçable et résiliente.
2. **Philosophie « Audit avant Transfert » :** Aucun fichier ne doit être poussé vers SharePoint sans avoir été préalablement analysé, vérifié contre les contraintes techniques de Microsoft 365 et corrigé/validé via une étape de pré-contrôle.
3. **Aide à la décision :** L'application analyse, signale et propose ; elle ne déplace, ne renomme et ne supprime aucun fichier analysé. Les données de santé, sociales ou restreintes restent « à arbitrer », sans destination proposée.
4. **Architecture modulaire & évolutive :** Le code est structuré en briques indépendantes (scanner réseau, moteur de règles SharePoint, connecteur Microsoft Graph / Entra ID, base locale SQLite, interface React) permettant un développement incrémental par lots sans refonte.
5. **Internationalisation native (Bilingue FR / EN) :** Interface disponible dès le départ en **Français** (par défaut, `fr.json`) et en **Anglais** (`en.json`) via `i18next`, avec sélecteur de langue dans la barre supérieure et aucun texte figé en dur dans les composants.
6. **Sécurité & Confidentialité :** Toutes les analyses locales s'exécutent sur le poste administrateur sans transit par un serveur tiers. Les jetons OAuth2 et secrets d'application Entra ID sont chiffrés via le **Gestionnaire d'identifiants Windows** (`keyring`).

---

### 2. STACK TECHNIQUE & ARCHITECTURE DU PROJET
- **Socle applicatif :** Tauri v2, Rust (édition 2021+), React 19, TypeScript strict, Tailwind CSS v4.
- **Design System :** Thème clair épuré par défaut (avec bascule mode sombre/système), navigation latérale gauche, cartes d'indicateurs arrondies, tableaux de données lisibles et barre d'état de sécurité en pied de fenêtre.
- **Persistance locale :** SQLite embarqué et chiffré (`rusqlite` + SQLCipher, clé dans le Gestionnaire d'identifiants Windows) pour stocker l'inventaire des fichiers scannés, les anomalies détectées, les règles de renommage, la file de transfert et les journaux d'audit.
- **Packaging Windows :** Exécutable natif Windows (`.exe` / installeur NSIS) généré via `npm run tauri build`.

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
```

---

### 3. PÉRIMÈTRE FONCTIONNEL PAR MODULES

#### Module 1 : Scanner de Sources Réseau (SMB / UNC)
- Sélection d'un ou plusieurs répertoires sources (lecteur mappé ou chemin UNC `\\SERVEUR\Partage\Dossier`) via le sélecteur natif Windows (`tauri-plugin-dialog`) ou saisie directe.
- Parcours récursif haute performance (via `walkdir` / `tokio`) avec calcul en temps réel du nombre de dossiers, du nombre de fichiers, du volume total (Mo/Go) et des dates de création/modification.
- Possibilité d'exclure des motifs (ex. `~$*`, `Thumbs.db`, `.DS_Store`, `*.tmp`) et d'annuler un scan en cours proprement.

#### Module 2 : Moteur d'Audit de Compatibilité SharePoint Online
Analyse automatique de chaque élément inventorié selon les limites officielles de Microsoft SharePoint Online :
1. **Longueur totale du chemin URL :** Détection des chemins dépassant **400 caractères** une fois projetés sur l'URL cible SharePoint (`https://tenant.sharepoint.com/sites/...`).
2. **Caractères interdits dans les noms de fichiers/dossiers :** Détection des 9 caractères officiellement interdits par Microsoft SharePoint Online — `" * : < > ? / \ |` — ainsi que des caractères de contrôle (signalés au format `U+XXXX`). `&`, `#`, `%`, `{`, `}` sont autorisés nativement et conservés tels quels.
3. **Noms et préfixes/suffixes réservés :** Espaces en début ou fin de segment et points en début/fin de segment (avertissement `Warning`, statut « Nom corrigé », non bloquants), noms réservés Windows/SharePoint (`CON`, `PRN`, `AUX`, `NUL`, `COM0..9`, `LPT0..9` — `COM0` et `LPT0` inclus — y compris sur le radical avant extension, ex. `CON.txt`, comparaison insensible à la casse, `_vti_`, `desktop.ini`, `forms`).
4. **Fichiers vides (0 octet) :** Signalement des fichiers de taille nulle (souvent rejetés ou problématiques lors de la synchronisation OneDrive/SharePoint).
5. **Taille maximale de fichier :** Alerte sur les fichiers dépassant la limite configurée (jusqu'à 250 Go sur SharePoint Online).
6. **Classification par statut :** `Prêt`, `Nom corrigé` (correction automatique applicable), `Chemin > 400 car.` (nécessite troncature ou réorganisation), `Bloqué / Exclu`.

#### Module 3 : Règles de Remédiation, Mapping & Simulation (« Dry-Run »)
- **Nettoyage automatique configurable :** Remplacement des caractères interdits par `_` ou `-`, suppression des espaces/points finaux, troncature intelligente des noms trop longs tout en préservant l'extension.
- **Mapping Source → Cible :** Association d'un dossier SMB source à un site SharePoint, une bibliothèque de documents et un sous-dossier cible.
- **Mode Simulation (`Dry-Run`) :** Prévisualisation complète des transformations avant tout envoi réseau et export d'un **rapport d'audit détaillé (CSV / PDF)** listant les anomalies détectées et les corrections proposées.

#### Module 4 : Authentification Microsoft Entra ID & Transfert SharePoint (Lot ultérieur)
- Connexion sécurisée via **Microsoft Entra ID (OAuth2 / App Registration)** avec stockage des secrets dans le Gestionnaire d'identifiants Windows.
- Exploration des sites SharePoint et bibliothèques de documents disponibles sur le tenant.
- Transfert résilient par morceaux (*Chunked Upload Session* via Microsoft Graph API) avec gestion des limites de débit (*throttling* HTTP 429 / `Retry-After`), reprise sur erreur, conservation des dates de création/modification d'origine et mode incrémental (*delta* basé sur la date de modification ou l'empreinte).

#### Module DLP/RGPD : Détection locale de données sensibles (100 % hors-ligne)
- Classificateur `dlp_scanner.rs` appliqué pendant `start_scan` : aucun appel réseau ; analyse du `relative_path` et, pour les fichiers texte légers (`.txt/.csv/.md/.xml/.json/.log` ≤ 512 Ko), des 64 premiers Ko lus sur disque.
- Niveaux `public < internal < confidential < restricted`, priorité au plus haut. **Restricted** : NIR français (regex) + mots-clés santé/social (`arret maladie`, `certificat médical`, `rqth`, `inaptitude`, …). **Confidential** : IBAN (regex, ex. `FR76…`) + BIC/SWIFT/bancaire (`rib`, `iban`, `bic`, `virement`) + RH/paie (`bulletin de paie`, `salaire`, `rémunération`, `contrat de travail`, `cv_`, …).
- Persistance SQLite uniquement : `sensitivity_level` (`internal` par défaut) + `sensitivity_reasons` (catégories jointes par `;`, ex. `nir;iban`). **Jamais de valeur sensible brute** (NIR/IBAN) en base, en CSV ou en log. Migration sûre `ALTER TABLE` sur base existante.
- UI : badge rouge (`restricted`) / ambre (`confidential`), compteur de fichiers sensibles pendant le scan, section dédiée via `list_sensitive_files`, colonnes ajoutées au CSV d'audit.

#### Module 5 : Journal d'Audit & Traçabilité
- Historique complet des sessions d'analyse et de migration (horodatage, utilisateur, source, cible, statut par fichier, erreurs éventuelles).
- Filtrage par statut, recherche instantanée (`Ctrl+K`) et export des journaux pour archivage administratif.

---

### 4. FEUILLE DE ROUTE PAR LOTS

| Lot | Périmètre technique | Livrable concret à valider |
| :--- | :--- | :--- |
| **Lot 1** | **Socle Tauri v2, UI bilingue FR/EN, Scanner SMB & Audit SharePoint** | Application desktop fonctionnelle capable de scanner un dossier réseau SMB, d'appliquer toutes les règles de compatibilité SharePoint, d'afficher les métriques et le tableau détaillé des anomalies, et d'exporter un rapport d'audit. |
| **Lot 2** | **Moteur de Remédiation, Mapping & Simulation (Dry-Run)** | Écran de configuration des règles de nettoyage, troncature des chemins > 400 caractères, prévisualisation avant/après et export du rapport d'analyse PDF/CSV. |
| **Lot 3** | **Connecteur Microsoft Entra ID & Explorateur SharePoint** | Authentification OAuth2 sécurisée (Keyring Windows), sélection des sites et bibliothèques SharePoint cibles via Microsoft Graph API. |
| **Lot 4** | **Moteur de Transfert Résilient & Journal d'Audit complet** | Upload par blocs via Graph API, gestion du throttling HTTP 429, migration incrémentale, reprise sur incident et traçabilité complète. |

---

### 5. CONTRÔLES QUALITÉ OBLIGATOIRES À CHAQUE ÉTAPE
Avant chaque validation de lot ou commit :
1. `npm run typecheck` : zéro erreur TypeScript.
2. `npm run lint` : zéro erreur de lint.
3. `cargo check --manifest-path src-tauri/Cargo.toml` : compilation Rust sans erreur.
4. `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings` : zéro avertissement Clippy.
5. Aucun secret, clé API ou donnée client en dur dans le dépôt Git.