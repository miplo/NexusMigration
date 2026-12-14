# NexusMigration — v1.2.2

**NexusMigration** (par SYNÍR Studio) est une application bureautique Windows
(Tauri v2 · Rust · React 19 · TypeScript) dédiée à l'**audit de partages de
fichiers SMB** et à la **préparation de la migration vers Microsoft
SharePoint Online**, selon la philosophie « Audit avant Transfert » du cahier
des charges (`CDC.md`) : aucun fichier n'est poussé vers SharePoint sans
avoir été préalablement analysé, vérifié contre les contraintes techniques
de Microsoft 365 et corrigé/validé via une étape de pré-contrôle.

> La v1.0.0 livre le périmètre **scan SMB/local → audit SharePoint →
> simulation de renommage (Dry-Run) → application sécurisée → export CSV**.
> Le transfert effectif vers SharePoint (Entra ID / Microsoft Graph, lots
> ultérieurs du CDC) n'est volontairement **pas** inclus dans cette version.

## Fonctionnalités livrées (v1.1.0)

- **DLP / RGPD 100 % local** (`dlp_scanner.rs`, dépendance `regex = "1"`) —
  classification de chaque fichier pendant le scan, sans aucun appel réseau :
  `relative_path` + échantillon de 64 Ko pour les textes légers
  (`.txt/.csv/.md/.xml/.json/.log` ≤ 512 Ko). Niveaux
  `public/internal/confidential/restricted` (priorité au plus haut).
  *Restricted* : NIR français et mots-clés santé/social (arrêt maladie, RQTH…).
  *Confidential* : IBAN `FR76…`, BIC/bancaire, RH/paie (bulletin de paie,
  salaire, contrat de travail…). En base : `sensitivity_level` +
  `sensitivity_reasons` (catégories `;`, jamais la valeur brute), badge
  rouge/ambre et compteur dans l'UI, colonnes dans le CSV d'audit.

- **Scan SMB / local** — parcours récursif haute performance d'un chemin UNC
  (`\\serveur\partage\dossier`) ou d'un dossier local, avec exclusions par
  motifs (`~$*`, `Thumbs.db`, `.DS_Store`, `*.tmp`), suivi en temps réel
  (fichiers, dossiers, volume, erreurs, anomalies) et annulation propre.
  Les fichiers et leurs anomalies sont persistés en SQLite par lots
  transactionnels.
- **Audit SharePoint par segment** — chaque élément est contrôlé segment par
  segment (dossiers + fichier) selon les règles officielles SharePoint Online
  modernes :
  - **9 caractères interdits bloquants** : `" * : < > ? / \ |` (sévérité
    `Error`, statut `invalid_chars`) ;
  - **`&`, `#`, `%`, `{`, `}` autorisés nativement** : conservés tels quels,
    sans erreur (ex. `Marché & Contrat_2026.pdf` passe l'audit avec
    **0 anomalie**) ;
  - **caractères de contrôle interdits** : détectés indépendamment de la
    configuration et signalés au format `U+XXXX` (sévérité `Error`, statut
    `invalid_chars`) ;
  - **espaces/points en début ou fin de segment** : signalés en `Warning`
    (`leading_spaces`, `trailing_spaces`, `trailing_dots`), statut
    `NameCorrected` (`name_fixed`) — corrigibles par le remediator, jamais
    bloquants à eux seuls ;
  - **noms réservés étendus** : `CON`, `PRN`, `AUX`, `NUL`, `COM0..9`,
    `LPT0..9` — y compris sur le radical avant extension (ex. `CON.txt`) —,
    `_vti_`, `desktop.ini`, `forms` (comparaison insensible à la casse,
    statut `reserved_name`) ;
  - **longueur du chemin relatif projeté > 400 caractères**
    (`path_too_long`).
  Statuts : `ready`, `name_fixed`, `path_too_long`, `blocked`, `excluded`,
  `empty_file`, `reserved_name`, `invalid_chars`, `max_size_exceeded`.
- **Simulation de renommage avec résolution de collisions (Dry-Run)** —
  nettoyage automatique : les 9 caractères interdits SharePoint Online et les
  caractères de contrôle sont remplacés par `_` (`&`, `#`, `%`, `{`, `}` sont
  conservés), espaces et points de début/fin de segment supprimés, noms
  réservés préfixés par `_`, troncature
  intelligente à 400 caractères préservant l'extension, et suffixes
  `_1`, `_2`, … en cas de collision (comparaison insensible à la casse).
  Règles littérales `RenameRule` appliquées dans l'ordre `priority, id`
  (les règles regex sont ignorées faute de dépendance `regex` en v1).
- **Application sécurisée des corrections** — deux modes, toujours après
  confirmation explicite dans l'interface :
  - **Copie assainie** vers un répertoire cible, sous le chemin proposé ;
  - **Renommage sur place** sous le chemin proposé.

  Aucun écrasement silencieux : une destination déjà existante (ou déjà
  planifiée dans le lot) est refusée sur le champ, les sources absentes et
  les traversées de répertoire (`..`) sont rejetées, et chaque tentative —
  succès comme échec — est **journalisée en base** (`remediation_log`) avec
  un bilan par fichier (appliquées / ignorées / échouées) affiché à
  l'utilisateur. Une erreur sur un fichier n'interrompt jamais le lot.
- **Export CSV du rapport d'audit et du plan de remédiation** — commande
  `export_audit_csv(session_id, output_path)`, colonnes
  `relative_path,proposed_path,audit_status,issue_type,severity,message`,
  **UTF-8 avec BOM** (compatibilité Excel) et échappement RFC 4180 des
  champs (virgules, guillemets, sauts de ligne).

## Interface

- Bilingue **FR / EN** via `i18next` (`src/locales/fr.json`, `en.json`),
  français par défaut, aucun texte figé en dur dans les composants.
- **Ergonomie UI (v1.1.1)** — fenêtre ouverte **maximisée par défaut**
  (`maximized: true` dans `tauri.conf.json`) ; **pagination indépendante** sur
  le tableau d'audit et le tableau DLP (50 / 100 / 250 / 500 lignes par page,
  100 par défaut, page et taille propres à chaque tableau) ; chemins longs
  **tronqués au milieu à 75 caractères** (`truncateMiddle`, chemin complet au
  survol via l'attribut `title`) avec **retour à la ligne doux `break-words`**
  sur les cellules concernées.
- Sections : source SMB/local + suivi du scan, historique des sessions
  (SQLite), anomalies d'audit, simulation des corrections, export CSV et
  application des corrections avec modale de confirmation et bilan
  d'exécution détaillé.

## Installation & développement

Prérequis : Node.js, Rust (MSVC), WebView2 (Windows 10/11).

```bash
npm install
npm run tauri dev      # application desktop en développement
npm run build          # build frontend (typecheck + Vite)
npm run tauri build    # exécutable / installeur NSIS Windows
```

Contrôles qualité (CDC §5) :

```bash
npm run build
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

Base locale : fichier SQLite `nexus_migrate.db` créé dans le répertoire de
données de l'application (`app_data_dir`), tables `sessions`,
`scanned_files`, `audit_issues`, `rename_rules`, `sharepoint_mappings`,
`remediation_log`.

## Notes de version

### v1.2.2 — Pré-analyse dossiers, arrêt immédiat, verrou unique & 3 onglets

- **Pré-analyse de structure (dossiers uniquement)** — nouveau bouton
  « Pré-analyse de structure (Dossiers) » à côté du lancement du scan
  (`structure_prescan.rs`, sans création de session en base) : parcours des
  seuls répertoires et synthèse immédiate (total des dossiers, dormants
  ≥ 5 ans sans modification, anciens ≥ 3 ans, arborescences profondes
  `depth ≥ 5`, dossiers fourre-tout sur le nom de base — Divers, Vrac,
  À trier, Nouveau dossier, Sauvegarde, Archives, Old — et doublons
  potentiels par nom plié casse/accents, racine incluse à profondeur 0).
  Dates de modification réelles (`modified_at`) et nombre de sous-dossiers
  directs (`direct_dir_count`). Tests unitaires dédiés.
- **Arrêt immédiat du scan en cours** — le bouton « Annuler » du formulaire
  de lancement disparaît ; un bouton rouge « Stop — Arrêter le scan en
  cours » apparaît dans « Suivi du scan » pendant le scan SMB **et** pendant
  la pré-analyse (annulation coopérative vérifiée à chaque entrée, flag
  partagé `cancel_scan` / commande `cancel_active_scan`). L'historique des
  sessions antérieures reste intact après un arrêt.
- **Verrou d'exécution unique des opérations lourdes** — garde RAII
  (`OperationGuard`) côté backend : une seule opération lourde à la fois
  (scan SMB, pré-analyse, diagnostic ROT, projection cible, application des
  corrections), libérée sur toutes les sorties (succès, erreur, annulation).
  État remonté au frontend par polling `is_any_task_running` (1 s) :
  boutons de lancement désactivés pendant une opération, et **corbeille
  désactivée** pour les sessions actives (`scanning` / `auditing` /
  `migrating`), avec protection backend équivalente dans `delete_session`
  (statuts `running` / `in_progress` / `scanning` / `auditing` /
  `remediating`).
- **Navigation en 3 onglets** — « Anomalies d'audit » / « Diagnostic &
  Préconisations » (ROT) / « Architecture cible SharePoint » (projection,
  matrice de classification éditable et export CSV cible, introduits en
  v1.2.1 puis séparés de l'onglet diagnostic).
- **Bandeau figé (sticky) corrigé** — replié via le chevron, le titre,
  le sélecteur FR/EN et le bouton « ? » Notes de version restent toujours
  visibles ; seul le contenu extensible (navigation, lancement, suivi) se
  masque.
- **Version portée à `1.2.2`** (`package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/tauri.conf.json`) ; traductions FR/EN complétées
  (`prescan.*`, `scan.stop`, `tabs.projection`, `sessions.deleteActive`).

### v1.2.0 — Résilience, ergonomie, pédagogie & visualisations

- **Résilience au démarrage** — routine transactionnelle
  `recover_interrupted_sessions` exécutée dans le `setup` Tauri : les
  sessions restées bloquées sur un statut d'exécution (`running`,
  `in_progress`, `scanning`, `auditing`, `migrating`, `remediating`) —
  coupure réseau, fermeture brutale ou plantage — sont **intégralement
  purgées** (`remediation_log`, `audit_issues`, `scanned_files`, puis
  `sessions`) pour garantir une base SQLite saine, sans données partielles.
  La récupération est journalisée et signalée au frontend via
  `get_recovery_info` (bandeau dismissible). Tests unitaires dédiés
  (suppression d'une session `running`, conservation des sessions terminées,
  idempotence).
- **Suppression d'une session depuis l'Historique** — commande IPC
  `delete_session(session_id)` en cascade transactionnelle, bouton corbeille
  par ligne avec confirmation, rafraîchissement automatique et
  réinitialisation de la sélection si la session supprimée était active.
- **En-tête figé (« Figer les volets »)** — bandeau supérieur
  `sticky top-0 z-30 bg-white/95 backdrop-blur` regroupant titre, sélecteur
  **FR / EN**, bouton **`?` Notes de version**, bloc de lancement et
  « Suivi du scan » ; le contenu situé en dessous (Historique, audit,
  remédiation, diagnostic) défile proprement sous cette zone. Commande
  `get_release_notes()` lisant le présent `README.md` embarqué via
  `include_str!` ; la modale affiche les notes de version de façon structurée.
- **Deux pages distinctes par onglets pleine page** —
  « Audit de conformité & Remédiation » (anomalies SharePoint, fichiers
  sensibles DLP, simulation Dry-Run, export CSV, application des corrections)
  et « Diagnostic & Préconisations » (KPIs ROT, profondeur, dossiers
  fourre-tout, branches racines, recommandations).
- **Indicateur d'activité temps réel de l'analyse organisationnelle** —
  événements Tauri `org-analysis-progress` émis depuis `org_analyzer.rs`
  (étape courante : métriques ROT, vérification SHA-256 des doublons,
  profondeur, préconisations ; pourcentage et compteur de fichiers) ;
  barre de progression animée + spinner + libellé dynamique côté frontend.
- **Bulles d'aide pédagogiques généralisées** — composant réutilisable
  `HelpTooltip` (infobulle clampée dans le viewport) et textes FR/EN sur :
  ROT (Redundant / Obsolete / Trivial et volume récupérable), sensibilité
  `R` / `C` (Restreint NIR/santé, Confidentiel IBAN/paie/RH), volume utile
  vs volume brut, profondeur d'arborescence (≥ 5 niveaux), dossiers
  fourre-tout, statuts d'audit SharePoint (`Ready`, `NameCorrected`,
  `PathTooLong`, `Blocked`) et modes de remédiation (copie assainie vs
  renommage sur place).
- **Visualisations « Diagnostic » enrichies** (CSS pur, sans dépendance) :
  jauge empilée du volume (utile / doublons / obsolètes > 5 ans / triviaux),
  graphique horizontal des Top 10 branches racines (volume en Go, code
  couleur selon présence de données sensibles R/C) et répartition de la
  sensibilité RGPD Public / Interne / Confidentiel / Restreint (fichiers et
  %). Le rapport expose désormais `public_files` / `internal_files`.
- **Version portée à `1.2.0`** (`package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/tauri.conf.json`).
- **Validation** : `cargo clippy --manifest-path src-tauri/Cargo.toml
  --all-targets -- -D warnings`, `cargo test` (**44 tests** passants) et
  `npm run build`.

### v1.1.1 — Alignement strict SharePoint Online & ergonomie UI

- **Alignement strict des règles SharePoint Online modernes** sur la liste
  officielle Microsoft : seuls les 9 caractères `" * : < > ? / \ |` sont
  bloquants ; `&`, `#`, `%`, `{`, `}` sont autorisés nativement et conservés
  par le remediator. Détection des caractères de contrôle (`U+XXXX`), des
  espaces/points en début ou fin de segment (`Warning` / `NameCorrected`) et
  des noms réservés étendus (`COM0`/`LPT0` inclus, radical avant extension
  pris en compte).
- **Ergonomie UI** : fenêtre maximisée par défaut, pagination indépendante des
  tableaux d'audit et DLP (50 / 100 / 250 / 500 lignes par page), troncature
  lisible des chemins à 75 caractères (`break-words`, chemin complet au
  survol).
- **Validation** : `cargo clippy --all-targets -- -D warnings` sans alerte et
  **35 tests unitaires passants** (`cargo test`), dont
  `Marché & Contrat_2026.pdf` accepté sans erreur et le blocage de
  `*`, `:`, `<`, `>`, `?`, `|`, `"`.

### v1.1.0 (DLP/RGPD local)

- Nouveau module `dlp_scanner` hors-ligne (NIR + santé = `restricted` ;
  IBAN/BIC + RH/paie = `confidential`), 8 tests unitaires.
- Colonnes `sensitivity_level`/`sensitivity_reasons` sur `scanned_files`
  (migration `ALTER TABLE` sûre), helper `update_file_sensitivity`,
  commande `list_sensitive_files`, champs remontés dans anomalies et CSV.
- UI : badge de sensibilité (rouge/ambre), compteur « fichiers sensibles »,
  section DLP par session ; traductions FR/EN.
- Version portée à **`1.1.0`** (`package.json`, `Cargo.toml`, `tauri.conf.json`).

### v1.0.0 (Lot 3 — finalisation)

- Export CSV du rapport d'audit/plan de remédiation
  (`export_audit_csv`, UTF-8+BOM, Excel).
- Exécution sécurisée des renommages/copies conformes
  (`apply_remediation`, modes copie / renommage sur place, journalisation
  `remediation_log`, gestion d'erreur par fichier, anti-écrasement).
- Actions « Exporter en CSV » et « Appliquer les corrections » (confirmation
  explicite + bilan) dans l'interface, traduites FR/EN.
- Tests unitaires : export CSV (BOM, en-tête, échappement, erreurs de
  session/écriture) et application copie/renommage sur répertoires
  temporaires (anti-écrasement, erreur par fichier, journal).
- Version du projet portée à **`1.0.0`** (`package.json`,
  `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`).

### Périmètre antérieur repris en v1.0.0

- **Lot 1** — socle Tauri v2, UI bilingue, scanner SMB, audit SharePoint par
  segment, persistance SQLite, commandes IPC de scan/session/anomalies.
- **Lot 2** — moteur de remédiation et simulation Dry-Run
  (`preview_remediation`) : sanitisation, troncature 400 caractères,
  résolution de collisions.

## Limites connues (v1.0.0)

- Pas encore de transfert SharePoint (Entra ID / Graph API) : l'application
  prépare et assainit les fichiers localement pour une migration ultérieure.
- Les règles regex `RenameRule` sont ignorées (seules les règles littérales
  sont appliquées) ; l'écran de mapping Source → SharePoint reste à venir.
- L'assainissement d'un segment ne remplace pas les caractères `?` / `\` au
  niveau du système de fichiers Windows (impossibles à créer sur disque) :
  ils sont traités comme séparateurs/interdits par l'audit et reconstruits
  par segments lors de l'exécution.
## Interface
