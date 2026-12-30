use chrono::{DateTime, NaiveDateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Migration error: {0}")]
    Migration(String),
}

pub type DbResult<T> = Result<T, DbError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: i64,
    pub name: String,
    pub source_path: String,
    pub target_site_url: Option<String>,
    pub target_library: Option<String>,
    pub target_folder: Option<String>,
    pub status: SessionStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub total_files: i64,
    pub total_size_bytes: i64,
    pub scanned_files: i64,
    pub scanned_size_bytes: i64,
    /// Éléments que l'analyse n'a pas pu lire ; `None` avant la v2.6.
    pub unreadable_count: Option<i64>,
    /// Éléments ignorés (cachés, système, temporaires) ; `None` avant la v2.6.
    pub skipped_count: Option<i64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Pending,
    Scanning,
    Scanned,
    Auditing,
    Audited,
    Migrating,
    Migrated,
    Failed,
    Cancelled,
    /// Application fermée ou poste éteint pendant l'analyse : ce qui a été lu est gardé.
    Interrupted,
}

impl SessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionStatus::Pending => "pending",
            SessionStatus::Scanning => "scanning",
            SessionStatus::Scanned => "scanned",
            SessionStatus::Auditing => "auditing",
            SessionStatus::Audited => "audited",
            SessionStatus::Migrating => "migrating",
            SessionStatus::Migrated => "migrated",
            SessionStatus::Failed => "failed",
            SessionStatus::Cancelled => "cancelled",
            SessionStatus::Interrupted => "interrupted",
        }
    }
}

/// Niveau de sensibilité DLP/RGPD (100 % local, voir `dlp_scanner`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityLevel {
    Public,
    #[default]
    Internal,
    Confidential,
    Restricted,
}

impl SensitivityLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            SensitivityLevel::Public => "public",
            SensitivityLevel::Internal => "internal",
            SensitivityLevel::Confidential => "confidential",
            SensitivityLevel::Restricted => "restricted",
        }
    }
    /// Rang pour appliquer la priorité la plus haute.
    pub fn rank(&self) -> u8 {
        match self {
            SensitivityLevel::Public => 0,
            SensitivityLevel::Internal => 1,
            SensitivityLevel::Confidential => 2,
            SensitivityLevel::Restricted => 3,
        }
    }
    pub fn max(self, other: Self) -> Self {
        if other.rank() > self.rank() { other } else { self }
    }
}

fn parse_sensitivity_level(s: &str) -> SensitivityLevel {
    match s {
        "public" => SensitivityLevel::Public,
        "confidential" => SensitivityLevel::Confidential,
        "restricted" => SensitivityLevel::Restricted,
        _ => SensitivityLevel::Internal,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedFile {
    pub id: i64,
    pub session_id: i64,
    pub relative_path: String,
    pub name: String,
    pub extension: Option<String>,
    pub size_bytes: i64,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub accessed_at: Option<DateTime<Utc>>,
    pub attributes: FileAttributes,
    pub audit_status: Option<AuditStatus>,
    pub audit_details: Option<String>,
    pub proposed_name: Option<String>,
    pub proposed_path: Option<String>,
    #[serde(default)]
    pub sensitivity_level: SensitivityLevel,
    #[serde(default)]
    pub sensitivity_reasons: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileAttributes {
    None = 0,
    ReadOnly = 1,
    Hidden = 2,
    System = 4,
    Directory = 16,
    Archive = 32,
    Temporary = 256,
    Compressed = 2048,
    Encrypted = 16384,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Ready,
    NameFixed,
    PathTooLong,
    Blocked,
    Excluded,
    EmptyFile,
    ReservedName,
    InvalidChars,
    MaxSizeExceeded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditIssue {
    pub id: i64,
    pub file_id: i64,
    /// Chemin relatif du fichier audité (`scanned_files.relative_path`, via JOIN).
    /// Vide pour les issues créées en mémoire avant insertion (`insert_audit_issue` l'ignore).
    pub relative_path: String,
    #[serde(default)]
    pub sensitivity_level: SensitivityLevel,
    #[serde(default)]
    pub sensitivity_reasons: Option<String>,
    pub session_id: i64,
    pub issue_type: AuditIssueType,
    pub severity: IssueSeverity,
    pub message: String,
    pub suggested_fix: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditIssueType {
    PathTooLong,
    InvalidChars,
    ReservedName,
    LeadingTrailingSpaces,
    TrailingDots,
    EmptyFile,
    MaxSizeExceeded,
    InvalidExtension,
    // Types de fichiers inadaptés (`file_types`).
    TypeDatabase,
    TypeMailbox,
    TypeShortcut,
    TypeNotebook,
    TypeProgram,
    TypeDiskImage,
    TypeLinked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
// API Lot 2 (règles de renommage) : schéma et types déjà en place.
#[allow(dead_code)]
pub struct RenameRule {
    pub id: i64,
    pub session_id: i64,
    pub pattern: String,
    pub replacement: String,
    pub is_regex: bool,
    pub priority: i32,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}


#[cfg(test)]
pub fn init_db(db_path: &str) -> DbResult<Connection> {
    let conn = Connection::open(db_path)?;
    prepare(&conn)?;
    Ok(conn)
}

/// Crée ou met à niveau le schéma d'une base déjà ouverte (et déverrouillée).
pub fn prepare(conn: &Connection) -> DbResult<()> {
    // Active l'application des clés étrangères (ON DELETE CASCADE du schéma)
    // pour garantir l'intégrité référentielle sur toutes les connexions.
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    conn.execute_batch(MIGRATIONS)?;
    ensure_sensitivity_columns(conn)?;
    ensure_projection_columns(conn)?;
    ensure_columns(conn, "sessions", &[("unreadable_count", "INTEGER"), ("skipped_count", "INTEGER"), ("audit_version", "INTEGER")])?;
    seed_default_classification_rules(conn)?;
    discard_outdated_reports(conn)
}

/// Version des règles de calcul des rapports enregistrés.
const REPORTS_VERSION: i64 = 4;

/// Mots-clés d'origine de la règle « RH & Paie ».
const RH_KEYWORDS: &str = "rh;ressources humaines;paie;salaire;arret maladie;carriere;agent;recrutement";

/// Les diagnostics et plans calculés avec d'anciennes règles sont retirés, pour
/// être recalculés à la demande. Analyses et règles de classement sont gardées.
///
/// La règle « RH & Paie » livrée avant la v2.6 exigeait un fichier restreint :
/// elle ne s'appliquait donc jamais, une fiche de paie étant confidentielle.
/// Elle est corrigée si elle n'a pas été modifiée depuis.
fn discard_outdated_reports(conn: &Connection) -> DbResult<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version >= REPORTS_VERSION {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM session_reports", [])?;
    tx.execute(
        "UPDATE scanned_files SET projected_site = NULL, projected_library = NULL, projected_path = NULL,
             projection_action = NULL, projection_reason = NULL, projection_note = NULL",
        [],
    )?;
    if version < 2 {
        tx.execute(
            "UPDATE classification_rules SET required_sensitivity = NULL
             WHERE name = 'RH & Paie' AND target_site = 'SITE-RH' AND required_sensitivity = 'restricted' AND keywords = ?1",
            params![RH_KEYWORDS],
        )?;
    }
    tx.pragma_update(None, "user_version", REPORTS_VERSION)?;
    tx.commit()?;
    Ok(())
}

/// Version des contrôles appliqués à une analyse : noms, sensibilité depuis la 3
/// (v2.6.2), types de fichiers depuis la 4 (v2.7).
pub const AUDIT_VERSION: i64 = 4;

pub fn audit_version(conn: &Connection, session_id: i64) -> DbResult<i64> {
    Ok(conn.query_row("SELECT COALESCE(audit_version, 0) FROM sessions WHERE id = ?1", params![session_id], |r| r.get(0))?)
}

pub fn set_audit_version(conn: &Connection, session_id: i64) -> DbResult<()> {
    conn.execute("UPDATE sessions SET audit_version = ?1 WHERE id = ?2", params![AUDIT_VERSION, session_id])?;
    Ok(())
}

/// Élément dont les contrôles sont à refaire.
pub struct AuditTarget {
    pub id: i64,
    pub relative_path: String,
    /// Absente pour un dossier.
    pub size: Option<u64>,
    pub sensitivity_reasons: Option<String>,
    /// Contenu lu, en entier ou en partie, dans un processus de lecture.
    pub content_read: bool,
}

/// Efface les contrôles de noms d'une analyse et liste ses éléments.
pub fn reset_audit(conn: &Connection, session_id: i64) -> DbResult<Vec<AuditTarget>> {
    conn.execute("DELETE FROM audit_issues WHERE session_id = ?1", params![session_id])?;
    conn.execute("UPDATE scanned_files SET proposed_name = NULL, proposed_path = NULL WHERE session_id = ?1", params![session_id])?;
    let mut stmt = conn.prepare("SELECT id, relative_path, size_bytes, attributes = 16, sensitivity_reasons, content_status IS NOT NULL FROM scanned_files WHERE session_id = ?1 ORDER BY id")?;
    let items = stmt
        .query_map(params![session_id], |r| {
            let is_dir: bool = r.get(3)?;
            let size: i64 = r.get(2)?;
            Ok(AuditTarget {
                id: r.get(0)?,
                relative_path: r.get(1)?,
                size: (!is_dir).then(|| u64::try_from(size).unwrap_or(0)),
                sensitivity_reasons: r.get(4)?,
                content_read: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(items)
}

/// Élément que l'analyse n'a pas pu lire. `reason` : `denied`, `missing`,
/// `content` (nom connu, contenu illisible) ou `other`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UnreadableItem {
    pub relative_path: String,
    pub reason: String,
}

pub fn save_scan_gaps(conn: &Connection, session_id: i64, unreadable: &[UnreadableItem], skipped: i64) -> DbResult<()> {
    let tx = conn.unchecked_transaction()?;
    for item in unreadable {
        tx.execute(
            "INSERT INTO unreadable_items (session_id, relative_path, reason) VALUES (?1, ?2, ?3)",
            params![session_id, item.relative_path, item.reason],
        )?;
    }
    tx.execute(
        "UPDATE sessions SET unreadable_count = ?1, skipped_count = ?2 WHERE id = ?3",
        params![unreadable.len() as i64, skipped, session_id],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn list_unreadable_items(conn: &Connection, session_id: i64) -> DbResult<Vec<UnreadableItem>> {
    let mut stmt = conn.prepare("SELECT relative_path, reason FROM unreadable_items WHERE session_id = ?1 ORDER BY relative_path")?;
    let items = stmt
        .query_map(params![session_id], |r| Ok(UnreadableItem { relative_path: r.get(0)?, reason: r.get(1)? }))?
        .collect::<Result<_, _>>()?;
    Ok(items)
}

/// Chemin et nature de tous les éléments d'une session, conformes ou non.
pub fn list_plan_entries(conn: &Connection, session_id: i64) -> DbResult<Vec<(i64, crate::remediator::PlanEntry)>> {
    let mut stmt = conn.prepare(
        "SELECT id, relative_path, attributes = 16 FROM scanned_files WHERE session_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![session_id], |r| {
            Ok((r.get(0)?, crate::remediator::PlanEntry { relative_path: r.get(1)?, is_dir: r.get(2)? }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Migration sûre : ajoute les colonnes DLP si absentes sur une base existante.
fn ensure_sensitivity_columns(conn: &Connection) -> DbResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(scanned_files)")?;
    let cols: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(1))?.filter_map(|r| r.ok()).collect();
    drop(stmt);
    if !cols.iter().any(|c| c == "sensitivity_level") {
        conn.execute("ALTER TABLE scanned_files ADD COLUMN sensitivity_level TEXT NOT NULL DEFAULT 'internal'", [])?;
    }
    if !cols.iter().any(|c| c == "sensitivity_reasons") {
        conn.execute("ALTER TABLE scanned_files ADD COLUMN sensitivity_reasons TEXT", [])?;
    }
    // Lecture du contenu (v2.8) : vide si elle n'a pas été tentée.
    ensure_columns(conn, "scanned_files", &[("content_status", "TEXT")])
}

/// Colonnes de projection cible, ajoutées aux bases existantes.
fn ensure_projection_columns(conn: &Connection) -> DbResult<()> {
    ensure_columns(
        conn,
        "scanned_files",
        &[
            ("projected_site", "TEXT"),
            ("projected_library", "TEXT"),
            ("projected_path", "TEXT"),
            ("projection_action", "TEXT"),
            ("projection_reason", "TEXT"),
            ("projection_note", "TEXT"),
        ],
    )
}

/// Ajoute à une table existante les colonnes qui lui manquent.
fn ensure_columns(conn: &Connection, table: &str, columns: &[(&str, &str)]) -> DbResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let known: Vec<String> = stmt.query_map([], |r| r.get(1))?.collect::<Result<_, _>>()?;
    for (name, ddl) in columns.iter().filter(|(name, _)| !known.iter().any(|k| k == name)) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {name} {ddl}"), [])?;
    }
    Ok(())
}

/// Règle de la matrice de classification (V1.2.1) : mots-clés séparés par
/// `;`, comparés insensibles à la casse et aux accents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationRule {
    pub id: i64,
    pub name: String,
    pub priority: i64,
    pub keywords: String,
    #[serde(default)]
    pub required_sensitivity: Option<String>,
    pub target_site: String,
    #[serde(default = "default_target_library")]
    pub target_library: String,
    #[serde(default)]
    pub target_subfolder: Option<String>,
    #[serde(default = "default_enabled_true")]
    pub enabled: bool,
}

fn default_target_library() -> String { "Documents".to_string() }
fn default_enabled_true() -> bool { true }

/// Pré-remplit la matrice par défaut (10 sites cibles) si la table est vide.
pub fn seed_default_classification_rules(conn: &Connection) -> DbResult<()> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM classification_rules", [], |r| r.get(0))?;
    if count > 0 {
        return Ok(());
    }
    type SeedRule = (&'static str, i64, &'static str, Option<&'static str>, &'static str, Option<&'static str>);
    const SEED: &[SeedRule] = &[
        ("RH & Paie", 10, RH_KEYWORDS, None, "SITE-RH", None),
        ("Comptabilité & Finances", 20, "compta;comptabilite;budget;facture;mandat;titre;rib;iban;tresorerie;finance", None, "SITE-COMPTA", None),
        ("Services à la personne", 30, "service a la personne;services a la personne;social;cias;autonomie;france services;aide a domicile;portage", None, "SITE-SERVICES-PERSONNE", None),
        ("Pôle technique", 30, "technique;voirie;batiment;eau;assainissement;dechet;atelier;patrimoine;travaux;maintenance", None, "SITE-POLE-TECHNIQUE", None),
        ("Communication", 30, "communication;presse;charte;affiche;bulletin;reseaux sociaux;evenementiel;site internet", None, "SITE-COMMUNICATION", None),
        ("Enfance Jeunesse Culture - Médiathèque & Fablab", 30, "enfance;jeunesse;culture;mediatheque;fablab;alsh;creche;ram;rpe;lecture;spectacle", None, "SITE-ENFANCE-JEUNESSE-CULTURE", Some("{sub_pole}")),
        ("Planification & Transition", 30, "planification;transition;ecologique;pcaet;energie;mobilite;agriculture;alimentation;pat;climat", None, "SITE-PLANIFICATION-TRANSITION", None),
        ("Tourisme", 30, "tourisme;office de tourisme;randonnee;hebergement;taxe de sejour;station;promotion", None, "SITE-TOURISME", None),
        ("Urbanisme", 30, "urbanisme;plui;permis;ads;foncier;cadastre;habitat;opah;amenagement", None, "SITE-URBANISME", None),
        ("Direction & Administration", 40, "direction;dgs;conseil;bureau;deliberation;arrete;juridique;accueil;secretariat;administration", None, "SITE-DIRECTION", None),
    ];
    for (name, priority, keywords, req, site, sub) in SEED {
        conn.execute(
            "INSERT INTO classification_rules (name, priority, keywords, required_sensitivity, target_site, target_library, target_subfolder, enabled) VALUES (?1, ?2, ?3, ?4, ?5, 'Documents', ?6, 1)",
            params![name, priority, keywords, req, site, sub],
        )?;
    }
    Ok(())
}

const MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    source_path TEXT NOT NULL,
    target_site_url TEXT,
    target_library TEXT,
    target_folder TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    completed_at TEXT,
    total_files INTEGER NOT NULL DEFAULT 0,
    total_size_bytes INTEGER NOT NULL DEFAULT 0,
    scanned_files INTEGER NOT NULL DEFAULT 0,
    scanned_size_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scanned_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    name TEXT NOT NULL,
    extension TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    modified_at TEXT NOT NULL,
    accessed_at TEXT,
    attributes INTEGER NOT NULL DEFAULT 0,
    audit_status TEXT,
    audit_details TEXT,
    proposed_name TEXT,
    proposed_path TEXT,
    sensitivity_level TEXT NOT NULL DEFAULT 'internal',
    sensitivity_reasons TEXT,
    projected_site TEXT,
    projected_library TEXT,
    projected_path TEXT,
    projection_action TEXT,
    projection_reason TEXT,
    UNIQUE(session_id, relative_path)
);
CREATE INDEX IF NOT EXISTS idx_scanned_files_session ON scanned_files(session_id);
CREATE INDEX IF NOT EXISTS idx_scanned_files_audit_status ON scanned_files(audit_status);
CREATE TABLE IF NOT EXISTS audit_issues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL REFERENCES scanned_files(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    issue_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    suggested_fix TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_issues_file ON audit_issues(file_id);
CREATE INDEX IF NOT EXISTS idx_audit_issues_session ON audit_issues(session_id);
CREATE TABLE IF NOT EXISTS rename_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    replacement TEXT NOT NULL,
    is_regex INTEGER NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_rename_rules_session ON rename_rules(session_id);
CREATE TABLE IF NOT EXISTS sharepoint_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    source_path TEXT NOT NULL,
    target_site_url TEXT NOT NULL,
    target_library TEXT NOT NULL,
    target_folder TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_mappings_session ON sharepoint_mappings(session_id);
CREATE TABLE IF NOT EXISTS remediation_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    file_id INTEGER REFERENCES scanned_files(id) ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    proposed_path TEXT,
    destination_path TEXT,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_remediation_log_session ON remediation_log(session_id);
CREATE TABLE IF NOT EXISTS classification_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    keywords TEXT NOT NULL DEFAULT '',
    required_sensitivity TEXT,
    target_site TEXT NOT NULL,
    target_library TEXT NOT NULL DEFAULT 'Documents',
    target_subfolder TEXT,
    enabled INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_classification_rules_priority ON classification_rules(priority, id);
CREATE TABLE IF NOT EXISTS session_reports (
    session_id INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    org_report_json TEXT,
    org_report_at TEXT,
    projection_summary_json TEXT,
    projection_generated_at TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS unreadable_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_unreadable_session ON unreadable_items(session_id);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Décisions des utilisateurs, liées au dossier analysé et non à une analyse :
-- elles se retrouvent après une nouvelle analyse du même dossier.
CREATE TABLE IF NOT EXISTS decisions (
    source_key TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    choice TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    file_modified_at TEXT NOT NULL,
    PRIMARY KEY (source_key, relative_path)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS prescan_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
    root_path TEXT NOT NULL,
    results_json TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_prescan_reports_session ON prescan_reports(session_id, generated_at);
CREATE INDEX IF NOT EXISTS idx_prescan_reports_latest ON prescan_reports(generated_at DESC, id DESC);
CREATE TRIGGER IF NOT EXISTS update_sessions_updated_at
AFTER UPDATE ON sessions
BEGIN
    UPDATE sessions SET updated_at = datetime('now') WHERE id = NEW.id;
END;
"#;

pub fn create_session(conn: &Connection, name: &str, source_path: &str) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO sessions (name, source_path, status) VALUES (?1, ?2, 'pending')",
        params![name, source_path],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn update_session_status(
    conn: &Connection,
    session_id: i64,
    status: SessionStatus,
) -> DbResult<()> {
    conn.execute(
        "UPDATE sessions SET status = ?1, updated_at = datetime('now') WHERE id = ?2",
        params![status.as_str(), session_id],
    )?;
    Ok(())
}

/// Met à jour les compteurs de session après un scan (totaux + valeurs scannées).
pub fn update_session_totals(
    conn: &Connection,
    session_id: i64,
    total_files: i64,
    total_size_bytes: i64,
    scanned_files: i64,
    scanned_size_bytes: i64,
) -> DbResult<()> {
    conn.execute(
        "UPDATE sessions SET total_files = ?1, total_size_bytes = ?2,
         scanned_files = ?3, scanned_size_bytes = ?4, updated_at = datetime('now')
         WHERE id = ?5",
        params![
            total_files,
            total_size_bytes,
            scanned_files,
            scanned_size_bytes,
            session_id
        ],
    )?;
    Ok(())
}

// API Lot 1 : lecture unitaire (utilisée par les tests et futurs écrans).
#[allow(dead_code)]
pub fn get_session(conn: &Connection, session_id: i64) -> DbResult<Option<Session>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, source_path, target_site_url, target_library, target_folder,
                status, created_at, updated_at, completed_at,
                total_files, total_size_bytes, scanned_files, scanned_size_bytes,
                unreadable_count, skipped_count
         FROM sessions WHERE id = ?1",
    )?;
    let session = stmt.query_row(params![session_id], map_row_to_session)?;
    Ok(Some(session))
}

pub fn list_sessions(conn: &Connection) -> DbResult<Vec<Session>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, source_path, target_site_url, target_library, target_folder,
                status, created_at, updated_at, completed_at,
                total_files, total_size_bytes, scanned_files, scanned_size_bytes,
                unreadable_count, skipped_count
         FROM sessions ORDER BY id",
    )?;
    let sessions: Vec<Session> = stmt
        .query_map([], map_row_to_session)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(sessions)
}

/// Statuts de session considérés comme « en cours d'exécution » : si l'une
/// de ces valeurs subsiste en base au démarrage, c'est que l'application a
/// été interrompue (coupure réseau, fermeture brutale, plantage) avant
/// d'écrire le statut final. La liste couvre les valeurs historiques /
/// externes éventuellement présentes dans une base existante (`running`,
/// `in_progress`, `remediating`) en plus des statuts actifs de l'enum.
pub const INTERRUPTED_STATUSES: &[&str] = &[
    "running",
    "in_progress",
    "scanning",
    "auditing",
    "migrating",
    "remediating",
];

/// Supprime intégralement une session et ses données associées.
/// Transactionnel : tout ou rien. Les suppressions enfants sont explicites
/// (fonctionne même si `PRAGMA foreign_keys` est désactivé sur la connexion).
fn delete_session_data(tx: &rusqlite::Transaction<'_>, session_id: i64) -> DbResult<()> {
    // Suppressions explicites, sans compter sur `ON DELETE CASCADE`.
    for table in ["remediation_log", "audit_issues", "session_reports", "prescan_reports", "unreadable_items", "scanned_files"] {
        tx.execute(&format!("DELETE FROM {table} WHERE session_id = ?1"), params![session_id])?;
    }
    tx.execute("DELETE FROM sessions WHERE id = ?1", params![session_id])?;
    Ok(())
}

/// Reprend au démarrage les analyses restées « en cours » : l'application a été
/// fermée, ou le poste arrêté, avant la fin. Ce qui a été lu est gardé, avec le
/// statut « interrompue » ; une analyse sans aucun élément lu est retirée.
///
/// Retourne les identifiants des analyses gardées.
pub fn recover_interrupted_sessions(conn: &mut Connection) -> DbResult<Vec<i64>> {
    let placeholders = INTERRUPTED_STATUSES.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let sql = format!("SELECT id FROM sessions WHERE status IN ({placeholders}) ORDER BY id");
    let interrupted: Vec<i64> = conn
        .prepare(&sql)?
        .query_map(rusqlite::params_from_iter(INTERRUPTED_STATUSES), |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let mut kept = Vec::new();
    let tx = conn.transaction()?;
    for id in interrupted {
        let (items, files, bytes): (i64, i64, i64) = tx.query_row(
            "SELECT count(*), count(*) FILTER (WHERE attributes <> 16), COALESCE(sum(size_bytes) FILTER (WHERE attributes <> 16), 0)
             FROM scanned_files WHERE session_id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if items == 0 {
            delete_session_data(&tx, id)?;
            continue;
        }
        update_session_totals(&tx, id, files, bytes, files, bytes)?;
        update_session_status(&tx, id, SessionStatus::Interrupted)?;
        kept.push(id);
    }
    tx.commit()?;
    Ok(kept)
}

/// Supprime une session et toutes ses données associées (cascade explicite,
/// transactionnelle) : `remediation_log`, `audit_issues`, `scanned_files`,
/// puis la ligne dans `sessions`. Retourne `true` si la session existait.
pub fn delete_session(conn: &mut Connection, session_id: i64) -> DbResult<bool> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sessions WHERE id = ?1",
        params![session_id],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(false);
    }
    let tx = conn.transaction()?;
    let key = source_key(&tx, session_id)?;
    delete_session_data(&tx, session_id)?;
    // Les décisions partent avec la dernière analyse de leur dossier.
    let others: Vec<String> = tx.prepare("SELECT source_path FROM sessions")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if !others.iter().any(|path| normalized_source(path) == key) {
        tx.execute("DELETE FROM decisions WHERE source_key = ?1", params![key])?;
    }
    tx.commit()?;
    Ok(true)
}

fn map_row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: row.get(0)?,
        name: row.get(1)?,
        source_path: row.get(2)?,
        target_site_url: row.get(3)?,
        target_library: row.get(4)?,
        target_folder: row.get(5)?,
        status: parse_session_status(&row.get::<_, String>(6)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        created_at: parse_datetime(&row.get::<_, String>(7)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        updated_at: parse_datetime(&row.get::<_, String>(8)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        completed_at: row
            .get::<_, Option<String>>(9)?
            .map(|s| {
                parse_datetime(&s).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
            })
            .transpose()?,
        total_files: row.get(10)?,
        total_size_bytes: row.get(11)?,
        scanned_files: row.get(12)?,
        scanned_size_bytes: row.get(13)?,
        unreadable_count: row.get(14)?,
        skipped_count: row.get(15)?,
    })
}

fn parse_session_status(s: &str) -> DbResult<SessionStatus> {
    Ok(match s {
        "pending" => SessionStatus::Pending,
        "scanning" => SessionStatus::Scanning,
        "scanned" => SessionStatus::Scanned,
        "auditing" => SessionStatus::Auditing,
        "audited" => SessionStatus::Audited,
        "migrating" => SessionStatus::Migrating,
        "migrated" => SessionStatus::Migrated,
        "failed" => SessionStatus::Failed,
        "cancelled" => SessionStatus::Cancelled,
        "interrupted" => SessionStatus::Interrupted,
        _ => return Err(DbError::Migration(format!("Invalid session status: {}", s))),
    })
}

fn parse_datetime(s: &str) -> DbResult<DateTime<Utc>> {
    // RFC3339 d'abord
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    // Format SQLite datetime('now'): YYYY-MM-DD HH:MM:SS
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return Ok(dt.and_utc());
    }
    Err(DbError::Migration(format!(
        "Invalid datetime '{}': expected RFC3339 or SQLite datetime",
        s
    )))
}

fn audit_status_as_str(s: AuditStatus) -> &'static str {
    match s {
        AuditStatus::Ready => "ready",
        AuditStatus::NameFixed => "name_fixed",
        AuditStatus::PathTooLong => "path_too_long",
        AuditStatus::Blocked => "blocked",
        AuditStatus::Excluded => "excluded",
        AuditStatus::EmptyFile => "empty_file",
        AuditStatus::ReservedName => "reserved_name",
        AuditStatus::InvalidChars => "invalid_chars",
        AuditStatus::MaxSizeExceeded => "max_size_exceeded",
    }
}

impl AuditIssueType {
    pub fn as_str(self) -> &'static str {
        issue_type_as_str(self)
    }
}

fn issue_type_as_str(t: AuditIssueType) -> &'static str {
    match t {
        AuditIssueType::PathTooLong => "path_too_long",
        AuditIssueType::InvalidChars => "invalid_chars",
        AuditIssueType::ReservedName => "reserved_name",
        AuditIssueType::LeadingTrailingSpaces => "leading_trailing_spaces",
        AuditIssueType::TrailingDots => "trailing_dots",
        AuditIssueType::EmptyFile => "empty_file",
        AuditIssueType::MaxSizeExceeded => "max_size_exceeded",
        AuditIssueType::InvalidExtension => "invalid_extension",
        AuditIssueType::TypeDatabase => "type_database",
        AuditIssueType::TypeMailbox => "type_mailbox",
        AuditIssueType::TypeShortcut => "type_shortcut",
        AuditIssueType::TypeNotebook => "type_notebook",
        AuditIssueType::TypeProgram => "type_program",
        AuditIssueType::TypeDiskImage => "type_disk_image",
        AuditIssueType::TypeLinked => "type_linked",
    }
}

fn severity_as_str(s: IssueSeverity) -> &'static str {
    match s {
        IssueSeverity::Info => "info",
        IssueSeverity::Warning => "warning",
        IssueSeverity::Error => "error",
        IssueSeverity::Critical => "critical",
    }
}

pub fn insert_scanned_file(conn: &Connection, file: &ScannedFile) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO scanned_files (
            session_id, relative_path, name, extension, size_bytes,
            created_at, modified_at, accessed_at, attributes,
            sensitivity_level, sensitivity_reasons
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            file.session_id,
            file.relative_path,
            file.name,
            file.extension,
            file.size_bytes,
            file.created_at.to_rfc3339(),
            file.modified_at.to_rfc3339(),
            file.accessed_at.map(|dt| dt.to_rfc3339()),
            file.attributes as i32,
            file.sensitivity_level.as_str(),
            file.sensitivity_reasons,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Met à jour la classification DLP d'un fichier (catégories uniquement,
/// jamais de valeur sensible brute). `reasons` jointes par `;` par l'appelant.
pub fn update_file_sensitivity(
    conn: &Connection,
    file_id: i64,
    level: SensitivityLevel,
    reasons: &[String],
) -> DbResult<()> {
    let joined = if reasons.is_empty() {
        None
    } else {
        Some(reasons.join(";"))
    };
    conn.execute(
        "UPDATE scanned_files SET sensitivity_level = ?1, sensitivity_reasons = ?2 WHERE id = ?3",
        params![level.as_str(), joined, file_id],
    )?;
    Ok(())
}

pub fn update_file_audit_status(
    conn: &Connection,
    file_id: i64,
    status: AuditStatus,
    details: Option<&str>,
    proposed_name: Option<&str>,
    proposed_path: Option<&str>,
) -> DbResult<()> {
    conn.execute(
        "UPDATE scanned_files SET audit_status = ?1, audit_details = ?2,
         proposed_name = ?3, proposed_path = ?4 WHERE id = ?5",
        params![
            audit_status_as_str(status),
            details,
            proposed_name,
            proposed_path,
            file_id,
        ],
    )?;
    Ok(())
}

pub fn insert_audit_issue(conn: &Connection, issue: &AuditIssue) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO audit_issues (
            file_id, session_id, issue_type, severity, message, suggested_fix, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            issue.file_id,
            issue.session_id,
            issue_type_as_str(issue.issue_type),
            severity_as_str(issue.severity),
            issue.message,
            issue.suggested_fix,
            issue.created_at.to_rfc3339(),
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_audit_issues_by_session(
    conn: &Connection,
    session_id: i64,
) -> DbResult<Vec<AuditIssue>> {
    let mut stmt = conn.prepare(
        "SELECT a.id, a.file_id, sf.relative_path, a.session_id, a.issue_type, a.severity, a.message, sf.proposed_path, a.created_at, sf.sensitivity_level, sf.sensitivity_reasons
         FROM audit_issues a
         INNER JOIN scanned_files sf ON a.file_id = sf.id
         WHERE a.session_id = ?1 ORDER BY sf.relative_path, a.id",
    )?;
    let issues = stmt
        .query_map(params![session_id], |row| {
            Ok(AuditIssue {
                id: row.get(0)?,
                file_id: row.get(1)?,
                relative_path: row.get(2)?,
                session_id: row.get(3)?,
                issue_type: parse_issue_type(&row.get::<_, String>(4)?)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
                severity: parse_severity(&row.get::<_, String>(5)?)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
                message: row.get(6)?,
                suggested_fix: row.get(7)?,
                sensitivity_level: parse_sensitivity_level(&row.get::<_, String>(9).unwrap_or_else(|_| "internal".into())),
                sensitivity_reasons: row.get(10)?,
                created_at: parse_datetime(&row.get::<_, String>(8)?)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(issues)
}

fn parse_audit_status(s: &str) -> DbResult<AuditStatus> {
    Ok(match s {
        "ready" => AuditStatus::Ready,
        "name_fixed" => AuditStatus::NameFixed,
        "path_too_long" => AuditStatus::PathTooLong,
        "blocked" => AuditStatus::Blocked,
        "excluded" => AuditStatus::Excluded,
        "empty_file" => AuditStatus::EmptyFile,
        "reserved_name" => AuditStatus::ReservedName,
        "invalid_chars" => AuditStatus::InvalidChars,
        "max_size_exceeded" => AuditStatus::MaxSizeExceeded,
        _ => return Err(DbError::Migration(format!("Invalid audit status: {s}"))),
    })
}

fn parse_file_attributes(v: i32) -> DbResult<FileAttributes> {
    Ok(match v {
        0 => FileAttributes::None,
        1 => FileAttributes::ReadOnly,
        2 => FileAttributes::Hidden,
        4 => FileAttributes::System,
        16 => FileAttributes::Directory,
        32 => FileAttributes::Archive,
        256 => FileAttributes::Temporary,
        2048 => FileAttributes::Compressed,
        16384 => FileAttributes::Encrypted,
        _ => return Err(DbError::Migration(format!("Invalid file attributes: {v}"))),
    })
}

fn map_row_to_scanned_file(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScannedFile> {
    Ok(ScannedFile {
        id: row.get(0)?,
        session_id: row.get(1)?,
        relative_path: row.get(2)?,
        name: row.get(3)?,
        extension: row.get(4)?,
        size_bytes: row.get(5)?,
        created_at: parse_datetime(&row.get::<_, String>(6)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        modified_at: parse_datetime(&row.get::<_, String>(7)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        accessed_at: row
            .get::<_, Option<String>>(8)?
            .map(|s| {
                parse_datetime(&s).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
            })
            .transpose()?,
        attributes: parse_file_attributes(row.get::<_, i32>(9)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        audit_status: row
            .get::<_, Option<String>>(10)?
            .map(|s| {
                parse_audit_status(&s)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
            })
            .transpose()?,
        audit_details: row.get(11)?,
        proposed_name: row.get(12)?,
        proposed_path: row.get(13)?,
        sensitivity_level: parse_sensitivity_level(&row.get::<_, String>(14).unwrap_or_else(|_| "internal".into())),
        sensitivity_reasons: row.get(15)?,
    })
}

/// Fichiers sensibles (confidential/restricted) d'une session, pour l'UI. Triés par niveau décroissant.
pub fn list_sensitive_files(conn: &Connection, session_id: i64) -> DbResult<Vec<ScannedFile>> {
    let mut stmt = conn.prepare(
        "SELECT id, session_id, relative_path, name, extension, size_bytes,
                created_at, modified_at, accessed_at, attributes,
                audit_status, audit_details, proposed_name, proposed_path,
                sensitivity_level, sensitivity_reasons
         FROM scanned_files
         WHERE session_id = ?1 AND sensitivity_level IN ('confidential', 'restricted') AND attributes <> 16
         ORDER BY CASE sensitivity_level WHEN 'restricted' THEN 0 ELSE 1 END, relative_path",
    )?;
    let files: Vec<ScannedFile> = stmt.query_map(params![session_id], map_row_to_scanned_file)?.collect::<Result<Vec<_>, _>>()?;
    Ok(files)
}

/// Met à jour uniquement `proposed_name`/`proposed_path` d'un fichier.
pub fn update_proposed_path(
    conn: &Connection,
    file_id: i64,
    proposed_name: Option<&str>,
    proposed_path: Option<&str>,
) -> DbResult<()> {
    conn.execute(
        "UPDATE scanned_files SET proposed_name = ?1, proposed_path = ?2 WHERE id = ?3",
        params![proposed_name, proposed_path, file_id],
    )?;
    Ok(())
}

/// Toutes les règles de renommage d'une session (ordre : priorité, puis id).
pub fn list_rename_rules(conn: &Connection, session_id: i64) -> DbResult<Vec<RenameRule>> {
    let mut stmt = conn.prepare(
        "SELECT id, session_id, pattern, replacement, is_regex, priority, enabled, created_at
         FROM rename_rules WHERE session_id = ?1 ORDER BY priority, id",
    )?;
    let rules: Vec<RenameRule> = stmt
        .query_map(params![session_id], |row| {
            Ok(RenameRule {
                id: row.get(0)?,
                session_id: row.get(1)?,
                pattern: row.get(2)?,
                replacement: row.get(3)?,
                is_regex: row.get::<_, i32>(4)? != 0,
                priority: row.get(5)?,
                enabled: row.get::<_, i32>(6)? != 0,
                created_at: parse_datetime(&row.get::<_, String>(7)?)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rules)
}

fn map_row_to_classification_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClassificationRule> {
    Ok(ClassificationRule {
        id: row.get(0)?,
        name: row.get(1)?,
        priority: row.get(2)?,
        keywords: row.get(3)?,
        required_sensitivity: row.get(4)?,
        target_site: row.get(5)?,
        target_library: row.get(6)?,
        target_subfolder: row.get(7)?,
        enabled: row.get::<_, i32>(8)? != 0,
    })
}

/// Toutes les règles de classification (matrice V1.2.1), triées par priorité croissante.
pub fn list_classification_rules(conn: &Connection) -> DbResult<Vec<ClassificationRule>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, priority, keywords, required_sensitivity, target_site, target_library, target_subfolder, enabled \
         FROM classification_rules ORDER BY priority, id",
    )?;
    let rules = stmt.query_map([], map_row_to_classification_rule)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rules)
}

/// Insère ou met à jour une règle (`id <= 0` = création). Retourne l'`id`.
pub fn save_classification_rule(conn: &Connection, rule: &ClassificationRule) -> DbResult<i64> {
    if rule.id > 0 {
        conn.execute(
            "UPDATE classification_rules SET name = ?1, priority = ?2, keywords = ?3, required_sensitivity = ?4, target_site = ?5, target_library = ?6, target_subfolder = ?7, enabled = ?8 WHERE id = ?9",
            params![rule.name, rule.priority, rule.keywords, rule.required_sensitivity, rule.target_site, rule.target_library, rule.target_subfolder, i32::from(rule.enabled), rule.id],
        )?;
        Ok(rule.id)
    } else {
        conn.execute(
            "INSERT INTO classification_rules (name, priority, keywords, required_sensitivity, target_site, target_library, target_subfolder, enabled) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![rule.name, rule.priority, rule.keywords, rule.required_sensitivity, rule.target_site, rule.target_library, rule.target_subfolder, i32::from(rule.enabled)],
        )?;
        Ok(conn.last_insert_rowid())
    }
}

/// Supprime une règle ; retourne `true` si elle existait.
pub fn delete_classification_rule(conn: &Connection, rule_id: i64) -> DbResult<bool> {
    let n = conn.execute("DELETE FROM classification_rules WHERE id = ?1", params![rule_id])?;
    Ok(n > 0)
}

/// Ligne minimale d'un fichier pour la projection cible (V1.2.1).
#[derive(Debug, Clone)]
pub struct ProjectionFileRow {
    pub id: i64,
    pub relative_path: String,
    pub name: String,
    pub size_bytes: i64,
    pub modified_at: DateTime<Utc>,
    pub sensitivity_level: SensitivityLevel,
    pub sensitivity_reasons: Option<String>,
}

/// Tous les fichiers d'une session, pour le moteur de projection.
pub fn list_files_for_projection(conn: &Connection, session_id: i64) -> DbResult<Vec<ProjectionFileRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, relative_path, name, size_bytes, modified_at, sensitivity_level, sensitivity_reasons FROM scanned_files WHERE session_id = ?1 AND attributes <> 16 ORDER BY id",
    )?;
    let rows = stmt.query_map(params![session_id], |row| {
        Ok(ProjectionFileRow {
            id: row.get(0)?,
            relative_path: row.get(1)?,
            name: row.get(2)?,
            size_bytes: row.get(3)?,
            modified_at: parse_datetime(&row.get::<_, String>(4)?).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
            sensitivity_level: parse_sensitivity_level(&row.get::<_, String>(5).unwrap_or_else(|_| "internal".into())),
            sensitivity_reasons: row.get(6)?,
        })
    })?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Écrit la projection cible d'un fichier (site, bibliothèque, chemin projeté, action, motif).
#[allow(clippy::too_many_arguments)]
pub fn update_file_projection(
    conn: &Connection,
    file_id: i64,
    site: Option<&str>,
    library: Option<&str>,
    projected_path: Option<&str>,
    action: Option<&str>,
    reason: Option<&str>,
    note: Option<&str>,
) -> DbResult<()> {
    conn.execute(
        "UPDATE scanned_files SET projected_site = ?1, projected_library = ?2, projected_path = ?3, projection_action = ?4, projection_reason = ?5, projection_note = ?6 WHERE id = ?7",
        params![site, library, projected_path, action, reason, note, file_id],
    )?;
    Ok(())
}

/// Ligne du plan de migration cible (export CSV V1.2.1).
#[derive(Debug, Clone, Serialize)]
pub struct TargetMigrationRow {
    pub relative_path: String,
    pub size_bytes: i64,
    pub projected_site: Option<String>,
    pub projected_library: Option<String>,
    pub projected_path: Option<String>,
    pub projection_action: Option<String>,
    pub sensitivity_level: String,
    pub projection_reason: Option<String>,
    pub projection_note: Option<String>,
    pub decision: Option<FileDecision>,
}

/// V1.2.4 — Persistance des rapports d'analyse par session.
///
/// Avant la v1.2.4, le diagnostic organisationnel (`OrgDiagnosticReport`) et
/// le résumé de projection (`ProjectionSummary`) n'existaient qu'en mémoire
/// frontend : à la réouverture du logiciel (ou après une simple
/// resélection d'une ligne d'historique), l'onglet « Diagnostic » et
/// l'onglet « Architecture cible » réapparaissaient vides, alors que les
/// « Anomalies d'audit » — persistées en SQLite — survivaient.
///
/// La table `session_reports` (une ligne par session, cascade suppression)
/// stocke le snapshot JSON du dernier diagnostic calculé et du dernier
/// résumé de projection calculé pour cette session. Les valeurs sont des
/// JSON brutes (sérialisation par les appelants) : le module `db` reste
/// agnostique des types de rapports. Le rechargement à la sélection d'une
/// session est assuré par les commandes `get_org_report` /
/// `get_projection_summary` (`lib.rs`, v1.2.4).
///
/// Enregistre (upsert) le diagnostic organisationnel d'une session.
/// `json` : sérialisation JSON de `OrgDiagnosticReport` ;
/// `generated_at_rfc3339` : horodatage du calcul (colonne d'audit).
pub fn save_org_report(
    conn: &Connection,
    session_id: i64,
    json: &str,
    generated_at_rfc3339: &str,
) -> DbResult<()> {
    conn.execute(
        "INSERT INTO session_reports (session_id, org_report_json, org_report_at, updated_at) \
         VALUES (?1, ?2, ?3, datetime('now')) \
         ON CONFLICT(session_id) DO UPDATE SET \
             org_report_json = excluded.org_report_json, \
             org_report_at = excluded.org_report_at, \
             updated_at = datetime('now')",
        params![session_id, json, generated_at_rfc3339],
    )?;
    Ok(())
}

/// Lit le JSON du dernier diagnostic d'une session.
/// `Ok(None)` si aucun diagnostic n'a encore été calculé pour cette session.
pub fn load_org_report(conn: &Connection, session_id: i64) -> DbResult<Option<String>> {
    let row = conn.query_row(
        "SELECT org_report_json FROM session_reports WHERE session_id = ?1",
        params![session_id],
        |row| row.get::<_, Option<String>>(0),
    );
    match row {
        Ok(v) => Ok(v.filter(|s| !s.trim().is_empty())),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Enregistre (upsert) le résumé de projection cible d'une session.
/// `json` : sérialisation JSON de `ProjectionSummary` ;
/// `generated_at_rfc3339` : horodatage du calcul (colonne d'audit).
/// Préserve le snapshot de diagnostic existant (upsert partiel).
pub fn save_projection_summary(
    conn: &Connection,
    session_id: i64,
    json: &str,
    generated_at_rfc3339: &str,
) -> DbResult<()> {
    conn.execute(
        "INSERT INTO session_reports (session_id, org_report_json, projection_summary_json, projection_generated_at, updated_at) \
         VALUES (?1, NULL, ?2, ?3, datetime('now')) \
         ON CONFLICT(session_id) DO UPDATE SET \
             projection_summary_json = excluded.projection_summary_json, \
             projection_generated_at = excluded.projection_generated_at, \
             updated_at = datetime('now')",
        params![session_id, json, generated_at_rfc3339],
    )?;
    Ok(())
}

/// Lit le JSON du dernier résumé de projection d'une session.
/// `Ok(None)` si aucune projection n'a livré de snapshot pour cette session
/// (sessions d'avant la v1.2.4 : le résumé est alors reconstruit depuis les
/// lignes `projected_*` par `projector::rebuild_summary_from_db`).
pub fn load_projection_summary(conn: &Connection, session_id: i64) -> DbResult<Option<String>> {
    let row = conn.query_row(
        "SELECT projection_summary_json FROM session_reports WHERE session_id = ?1",
        params![session_id],
        |row| row.get::<_, Option<String>>(0),
    );
    match row {
        Ok(v) => Ok(v.filter(|s| !s.trim().is_empty())),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// V1.2.7 — Persistance de la pré-analyse structurelle (page « Historique »).
///
/// Avant la v1.2.7, les `PrescanResults` ne vivaient qu'en mémoire frontend :
/// fermés à la réouverture du logiciel, perdus au redémarrage, alors que
/// l'audit, le diagnostic et la projection survivaient (SQLite). La table
/// `prescan_reports` stocke le snapshot JSON du dernier calcul pour une
/// racine donnée, lié à la session de même `source_path` quand elle existe
/// (sinon `session_id = NULL` : la pré-analyse reste indépendante). Le module
/// `db` reste agnostique du type de rapport (JSON brut).
pub fn save_prescan_report(
    conn: &Connection,
    session_id: Option<i64>,
    root_path: &str,
    json: &str,
    generated_at_rfc3339: &str,
) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO prescan_reports (session_id, root_path, results_json, generated_at) VALUES (?1, ?2, ?3, ?4)",
        params![session_id, root_path, json, generated_at_rfc3339],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Dernière pré-analyse calculée : dossier, date, résultats (JSON).
pub fn load_latest_prescan_report(conn: &Connection) -> DbResult<Option<(String, String, String)>> {
    let row = conn.query_row(
        "SELECT root_path, generated_at, results_json FROM prescan_reports
         WHERE trim(results_json) <> '' ORDER BY generated_at DESC, id DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    );
    match row {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Dossiers inventoriés par une analyse, racine comprise.
pub fn list_session_dirs(conn: &Connection, session_id: i64) -> DbResult<Vec<(String, Option<DateTime<Utc>>)>> {
    let mut stmt = conn.prepare(
        "SELECT relative_path, modified_at FROM scanned_files WHERE session_id = ?1 AND attributes = 16 ORDER BY relative_path",
    )?;
    let mut dirs = vec![(String::new(), None)];
    for row in stmt.query_map(params![session_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (path, modified) = row?;
        if !path.is_empty() {
            let date = DateTime::parse_from_rfc3339(&modified).ok().map(|d| d.with_timezone(&Utc));
            dirs.push((path.replace('\\', "/"), date));
        }
    }
    Ok(dirs)
}

/// Fichiers du plan, tous ou d'une seule catégorie, avec leur décision.
pub fn get_target_migration_rows(conn: &Connection, session_id: i64, action: Option<&str>) -> DbResult<Vec<TargetMigrationRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT sf.relative_path, sf.size_bytes, sf.projected_site, sf.projected_library, sf.projected_path,
                sf.projection_action, sf.sensitivity_level, sf.projection_reason, sf.projection_note, {DECISION_COLUMNS}
         FROM scanned_files sf {DECISION_JOIN}
         WHERE sf.session_id = ?1 AND sf.attributes <> 16 AND (?3 IS NULL OR sf.projection_action = ?3)
         ORDER BY sf.relative_path"
    ))?;
    let rows = stmt
        .query_map(params![session_id, source_key(conn, session_id)?, action], |r| {
            Ok(TargetMigrationRow {
                relative_path: r.get(0)?,
                size_bytes: r.get(1)?,
                projected_site: r.get(2)?,
                projected_library: r.get(3)?,
                projected_path: r.get(4)?,
                projection_action: r.get(5)?,
                sensitivity_level: r.get(6)?,
                projection_reason: r.get(7)?,
                projection_note: r.get(8)?,
                decision: read_decision(r, 9)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Ce qu'une personne a décidé pour un fichier. L'application le note et ne
/// l'applique jamais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDecision {
    pub choice: String,
    /// Site ou emplacement retenu.
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub decided_at: String,
    /// Le fichier a changé depuis : la décision est à revoir.
    #[serde(default)]
    pub outdated: bool,
}

pub const DECISION_CHOICES: [&str; 5] = ["migrate", "keep", "archive", "delete", "waiting"];

const DECISION_COLUMNS: &str = "d.choice, d.target, d.owner, d.comment, d.decided_at, d.file_size <> sf.size_bytes OR d.file_modified_at <> sf.modified_at";
/// Le paramètre 2 est la clé du dossier analysé.
const DECISION_JOIN: &str = "LEFT JOIN decisions d ON d.source_key = ?2 AND d.relative_path = sf.relative_path";

fn read_decision(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Option<FileDecision>> {
    let Some(choice) = r.get::<_, Option<String>>(at)? else { return Ok(None) };
    Ok(Some(FileDecision {
        choice,
        target: r.get(at + 1)?,
        owner: r.get(at + 2)?,
        comment: r.get(at + 3)?,
        decided_at: r.get(at + 4)?,
        outdated: r.get(at + 5)?,
    }))
}

/// `C:\\Partage\\`, `c:/partage` : un même dossier, une même clé.
fn normalized_source(path: &str) -> String {
    path.trim().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

fn source_key(conn: &Connection, session_id: i64) -> DbResult<String> {
    let path: String = conn.query_row("SELECT source_path FROM sessions WHERE id = ?1", params![session_id], |r| r.get(0))?;
    Ok(normalized_source(&path))
}

/// Note la même décision pour plusieurs fichiers, ou l'efface (`None`).
pub fn save_decisions(conn: &Connection, session_id: i64, paths: &[String], decision: Option<&FileDecision>) -> DbResult<()> {
    let key = source_key(conn, session_id)?;
    let now = Utc::now().to_rfc3339();
    let tx = conn.unchecked_transaction()?;
    for path in paths {
        match decision {
            None => tx.execute("DELETE FROM decisions WHERE source_key = ?1 AND relative_path = ?2", params![key, path])?,
            Some(d) => tx.execute(
                "INSERT OR REPLACE INTO decisions (source_key, relative_path, choice, target, owner, comment, decided_at, file_size, file_modified_at)
                 SELECT ?1, relative_path, ?3, ?4, ?5, ?6, ?7, size_bytes, modified_at FROM scanned_files WHERE session_id = ?8 AND relative_path = ?2",
                params![key, path, d.choice, d.target, d.owner, d.comment, now, session_id],
            )?,
        };
    }
    tx.commit()?;
    Ok(())
}

/// Avancement des décisions pour une catégorie du plan.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DecisionProgress {
    pub action: String,
    pub files: i64,
    pub decided: i64,
}

/// Une décision « en attente » ou à revoir ne compte pas comme prise.
pub fn decision_progress(conn: &Connection, session_id: i64) -> DbResult<Vec<DecisionProgress>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT sf.projection_action, count(*),
                count(*) FILTER (WHERE d.choice <> 'waiting' AND d.file_size = sf.size_bytes AND d.file_modified_at = sf.modified_at)
         FROM scanned_files sf {DECISION_JOIN}
         WHERE sf.session_id = ?1 AND sf.attributes <> 16 AND sf.projection_action IS NOT NULL
         GROUP BY sf.projection_action"
    ))?;
    let rows = stmt
        .query_map(params![session_id, source_key(conn, session_id)?], |r| Ok(DecisionProgress { action: r.get(0)?, files: r.get(1)?, decided: r.get(2)? }))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

pub fn set_content_status(conn: &Connection, file_id: i64, status: &str) -> DbResult<()> {
    conn.execute("UPDATE scanned_files SET content_status = ?1 WHERE id = ?2", params![status, file_id])?;
    Ok(())
}

/// Condition SQL : fichier dont l'application sait lire le contenu.
fn is_document_sql() -> String {
    let list = crate::doc_text::EXTENSIONS.iter().map(|e| format!("'{e}'")).collect::<Vec<_>>().join(", ");
    format!("attributes <> 16 AND size_bytes > 0 AND lower(COALESCE(extension, '')) IN ({list})")
}

/// Nombre de documents par résultat de lecture (`not_read` : pas tentée).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ContentCount {
    pub status: String,
    pub files: i64,
}

pub fn content_counts(conn: &Connection, session_id: i64) -> DbResult<Vec<ContentCount>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT COALESCE(content_status, 'not_read') AS s, count(*) FROM scanned_files
         WHERE session_id = ?1 AND {} GROUP BY s ORDER BY s",
        is_document_sql()
    ))?;
    let rows = stmt.query_map(params![session_id], |r| Ok(ContentCount { status: r.get(0)?, files: r.get(1)? }))?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Document dont le contenu n'a pas été lu en entier.
#[derive(Debug, Clone, Serialize)]
pub struct ContentGap {
    pub relative_path: String,
    pub status: String,
}

pub fn content_gaps(conn: &Connection, session_id: i64) -> DbResult<Vec<ContentGap>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT relative_path, COALESCE(content_status, 'not_read') FROM scanned_files
         WHERE session_id = ?1 AND content_status IS NOT 'read' AND {} ORDER BY relative_path",
        is_document_sql()
    ))?;
    let rows = stmt.query_map(params![session_id], |r| Ok(ContentGap { relative_path: r.get(0)?, status: r.get(1)? }))?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Fichier sensible, pour l'export.
pub struct SensitiveRow {
    pub relative_path: String,
    pub level: String,
    pub reasons: Option<String>,
    pub size_bytes: i64,
    pub modified_at: String,
    pub content_status: Option<String>,
    pub decision: Option<FileDecision>,
}

pub fn list_sensitive_rows(conn: &Connection, session_id: i64) -> DbResult<Vec<SensitiveRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT sf.relative_path, sf.sensitivity_level, sf.sensitivity_reasons, sf.size_bytes, sf.modified_at, sf.content_status, {DECISION_COLUMNS}
         FROM scanned_files sf {DECISION_JOIN}
         WHERE sf.session_id = ?1 AND sf.sensitivity_level IN ('confidential', 'restricted') AND sf.attributes <> 16
         ORDER BY sf.sensitivity_level DESC, sf.relative_path"
    ))?;
    let rows = stmt
        .query_map(params![session_id, source_key(conn, session_id)?], |r| {
            Ok(SensitiveRow { relative_path: r.get(0)?, level: r.get(1)?, reasons: r.get(2)?, size_bytes: r.get(3)?, modified_at: r.get(4)?, content_status: r.get(5)?, decision: read_decision(r, 6)? })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Années sans modification au-delà desquelles un fichier est dit ancien.
pub const DEFAULT_OBSOLETE_YEARS: i64 = 5;

pub fn obsolete_years(conn: &Connection) -> DbResult<i64> {
    match conn.query_row("SELECT value FROM settings WHERE key = 'obsolete_years'", [], |r| r.get::<_, String>(0)) {
        Ok(value) => Ok(value.parse().unwrap_or(DEFAULT_OBSOLETE_YEARS)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(DEFAULT_OBSOLETE_YEARS),
        Err(e) => Err(e.into()),
    }
}

pub fn set_obsolete_years(conn: &Connection, years: i64) -> DbResult<()> {
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('obsolete_years', ?1)", params![years.to_string()])?;
    Ok(())
}

// API Lot 2 (règles de renommage) : insertion consommée par l'écran de config ultérieur.
#[allow(dead_code)]
pub fn insert_rename_rule(conn: &Connection, rule: &RenameRule) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO rename_rules (session_id, pattern, replacement, is_regex, priority, enabled)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            rule.session_id,
            rule.pattern,
            rule.replacement,
            i32::from(rule.is_regex),
            rule.priority,
            i32::from(rule.enabled)
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Anomalie de nom, telle qu'exportée.
#[derive(Debug, Clone)]
pub struct AuditExportRow {
    pub relative_path: String,
    pub proposed_path: Option<String>,
    pub issue_type: String,
    pub severity: String,
    pub sensitivity_level: String,
    pub sensitivity_reasons: Option<String>,
}

pub fn get_audit_export_rows(conn: &Connection, session_id: i64) -> DbResult<Vec<AuditExportRow>> {
    let mut stmt = conn.prepare(
        "SELECT sf.relative_path, sf.proposed_path, ai.issue_type, ai.severity, sf.sensitivity_level, sf.sensitivity_reasons
         FROM audit_issues ai JOIN scanned_files sf ON sf.id = ai.file_id
         WHERE ai.session_id = ?1 ORDER BY sf.relative_path, ai.id",
    )?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok(AuditExportRow {
                relative_path: row.get(0)?,
                proposed_path: row.get(1)?,
                issue_type: row.get(2)?,
                severity: row.get(3)?,
                sensitivity_level: row.get(4)?,
                sensitivity_reasons: row.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

fn parse_issue_type(s: &str) -> DbResult<AuditIssueType> {
    Ok(match s {
        "path_too_long" => AuditIssueType::PathTooLong,
        "invalid_chars" => AuditIssueType::InvalidChars,
        "reserved_name" => AuditIssueType::ReservedName,
        "leading_trailing_spaces" => AuditIssueType::LeadingTrailingSpaces,
        "trailing_dots" => AuditIssueType::TrailingDots,
        "empty_file" => AuditIssueType::EmptyFile,
        "max_size_exceeded" => AuditIssueType::MaxSizeExceeded,
        "invalid_extension" => AuditIssueType::InvalidExtension,
        "type_database" => AuditIssueType::TypeDatabase,
        "type_mailbox" => AuditIssueType::TypeMailbox,
        "type_shortcut" => AuditIssueType::TypeShortcut,
        "type_notebook" => AuditIssueType::TypeNotebook,
        "type_program" => AuditIssueType::TypeProgram,
        "type_disk_image" => AuditIssueType::TypeDiskImage,
        "type_linked" => AuditIssueType::TypeLinked,
        _ => return Err(DbError::Migration(format!("Invalid issue type: {}", s))),
    })
}

fn parse_severity(s: &str) -> DbResult<IssueSeverity> {
    Ok(match s {
        "info" => IssueSeverity::Info,
        "warning" => IssueSeverity::Warning,
        "error" => IssueSeverity::Error,
        "critical" => IssueSeverity::Critical,
        _ => return Err(DbError::Migration(format!("Invalid severity: {}", s))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_init_db() {
        let tmp = NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(tables.contains(&"sessions".to_string()));
        assert!(tables.contains(&"scanned_files".to_string()));
        assert!(tables.contains(&"audit_issues".to_string()));
        assert!(tables.contains(&"rename_rules".to_string()));
        assert!(tables.contains(&"sharepoint_mappings".to_string()));
        assert!(tables.contains(&"remediation_log".to_string()));
    }

    #[test]
    fn export_des_anomalies() {
        let tmp = NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let session_id = create_session(&conn, "Lot 3", r"C:\src").unwrap();
        let now = Utc::now();
        let file = ScannedFile {
            id: 0,
            session_id,
            relative_path: "Doc#1.pdf".to_string(),
            name: "Doc#1.pdf".to_string(),
            extension: Some("pdf".to_string()),
            size_bytes: 3,
            created_at: now,
            modified_at: now,
            accessed_at: None,
            attributes: FileAttributes::None,
            audit_status: None,
            audit_details: None,
            proposed_name: None,
            proposed_path: None,
            sensitivity_level: SensitivityLevel::Internal,
            sensitivity_reasons: None,
        };
        let file_id = insert_scanned_file(&conn, &file).unwrap();
        update_file_audit_status(
            &conn,
            file_id,
            AuditStatus::InvalidChars,
            None,
            Some("Doc_1.pdf"),
            Some("Doc_1.pdf"),
        )
        .unwrap();
        insert_audit_issue(
            &conn,
            &AuditIssue {
                id: 0,
                file_id,
                relative_path: String::new(),
                sensitivity_level: SensitivityLevel::Internal,
                sensitivity_reasons: None,
                session_id,
                issue_type: AuditIssueType::InvalidChars,
                severity: IssueSeverity::Error,
                message: "Caractère '#' interdit".to_string(),
                suggested_fix: None,
                created_at: now,
            },
        )
        .unwrap();
        let rows = get_audit_export_rows(&conn, session_id).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].proposed_path.as_deref(), Some("Doc_1.pdf"));
        assert_eq!((rows[0].issue_type.as_str(), rows[0].severity.as_str()), ("invalid_chars", "error"));
        assert!(get_audit_export_rows(&conn, 999_999).unwrap().is_empty());
        assert_eq!(get_audit_issues_by_session(&conn, session_id).unwrap()[0].suggested_fix.as_deref(), Some("Doc_1.pdf"));
    }

    #[test]
    fn mise_a_niveau_des_rapports_et_de_la_regle_rh() {
        let conn = init_db(":memory:").unwrap();
        let id = create_session(&conn, "A", "/a").unwrap();
        save_org_report(&conn, id, "{}", "2026-01-01T00:00:00Z").unwrap();
        let required = || -> Option<String> {
            conn.query_row("SELECT required_sensitivity FROM classification_rules WHERE name = 'RH & Paie'", [], |r| r.get(0)).unwrap()
        };
        // Base d'une version antérieure, règle d'origine.
        conn.execute_batch("UPDATE classification_rules SET required_sensitivity = 'restricted' WHERE name = 'RH & Paie'; PRAGMA user_version = 1;").unwrap();
        prepare(&conn).unwrap();
        assert_eq!((required(), load_org_report(&conn, id).unwrap()), (None, None));
        // Règle personnalisée : conservée telle quelle.
        conn.execute_batch("UPDATE classification_rules SET required_sensitivity = 'restricted', keywords = 'paie' WHERE name = 'RH & Paie'; PRAGMA user_version = 1;").unwrap();
        prepare(&conn).unwrap();
        assert_eq!(required().as_deref(), Some("restricted"));
    }

    #[test]
    fn elements_illisibles_enregistres_puis_supprimes() {
        let mut conn = init_db(":memory:").unwrap();
        let id = create_session(&conn, "A", "/a").unwrap();
        assert_eq!(list_sessions(&conn).unwrap()[0].unreadable_count, None);
        let items = [UnreadableItem { relative_path: "RH".into(), reason: "denied".into() }];
        save_scan_gaps(&conn, id, &items, 3).unwrap();
        let session = &list_sessions(&conn).unwrap()[0];
        assert_eq!((session.unreadable_count, session.skipped_count), (Some(1), Some(3)));
        assert_eq!(list_unreadable_items(&conn, id).unwrap(), items);
        delete_session(&mut conn, id).unwrap();
        assert_eq!(count_for_session(&conn, "unreadable_items", id), 0);
    }

    /// `get_session` lève `QueryReturnedNoRows` quand la session a disparu :
    /// on normalise en `Option` pour les assertions des tests de v1.2.0.
    fn session_exists(conn: &Connection, session_id: i64) -> bool {
        matches!(get_session(conn, session_id), Ok(Some(_)))
    }

    fn count_for_session(conn: &Connection, table: &str, session_id: i64) -> i64 {
        conn.query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE session_id = ?1"),
            params![session_id],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// Insère une session avec un statut brut arbitraire + données partielles
    /// (fichier scanné, anomalie d'audit, ligne de journal de remédiation).
    fn seed_session(conn: &Connection, name: &str, status: &str) -> i64 {
        let id = create_session(conn, name, r"C:\seed").unwrap();
        conn.execute(
            "UPDATE sessions SET status = ?1 WHERE id = ?2",
            params![status, id],
        )
        .unwrap();
        let now = Utc::now();
        let file = ScannedFile {
            id: 0,
            session_id: id,
            relative_path: "partiel.txt".to_string(),
            name: "partiel.txt".to_string(),
            extension: Some("txt".to_string()),
            size_bytes: 10,
            created_at: now,
            modified_at: now,
            accessed_at: None,
            attributes: FileAttributes::None,
            audit_status: None,
            audit_details: None,
            proposed_name: None,
            proposed_path: None,
            sensitivity_level: SensitivityLevel::Internal,
            sensitivity_reasons: None,
        };
        let file_id = insert_scanned_file(conn, &file).unwrap();
        insert_audit_issue(
            conn,
            &AuditIssue {
                id: 0,
                file_id,
                relative_path: String::new(),
                sensitivity_level: SensitivityLevel::Internal,
                sensitivity_reasons: None,
                session_id: id,
                issue_type: AuditIssueType::InvalidChars,
                severity: IssueSeverity::Error,
                message: "Caractère invalide".to_string(),
                suggested_fix: None,
                created_at: now,
            },
        )
        .unwrap();
        // Journal d'une version antérieure, qui pouvait appliquer des corrections.
        conn.execute(
            "INSERT INTO remediation_log (session_id, file_id, relative_path, mode, status, created_at) VALUES (?1, ?2, 'partiel.txt', 'copy', 'applied', '2026-01-01T00:00:00Z')",
            params![id, file_id],
        )
        .unwrap();
        id
    }

    #[test]
    fn analyses_interrompues_gardees() {
        let tmp = NamedTempFile::new().unwrap();
        let mut conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let status = |conn: &Connection, id: i64| get_session(conn, id).unwrap().map(|s| (s.status, s.scanned_files));
        let running = seed_session(&conn, "Interrompue", "scanning");
        let legacy = seed_session(&conn, "Ancienne version", "remediating");
        let done = seed_session(&conn, "Terminée", "audited");
        let failed = seed_session(&conn, "Échec", "failed");
        let empty = create_session(&conn, "Rien de lu", "/x").unwrap();
        update_session_status(&conn, empty, SessionStatus::Scanning).unwrap();

        assert_eq!(recover_interrupted_sessions(&mut conn).unwrap(), vec![running, legacy]);
        for id in [running, legacy] {
            assert_eq!(status(&conn, id), Some((SessionStatus::Interrupted, 1)));
            assert_eq!(count_for_session(&conn, "scanned_files", id), 1);
        }
        assert!(!session_exists(&conn, empty));
        assert_eq!(status(&conn, done).unwrap().0, SessionStatus::Audited);
        assert_eq!(status(&conn, failed).unwrap().0, SessionStatus::Failed);
        // Un second démarrage ne change plus rien.
        assert!(recover_interrupted_sessions(&mut conn).unwrap().is_empty());
        assert_eq!(status(&conn, running).unwrap().0, SessionStatus::Interrupted);
    }

    #[test]
    fn decisions_liees_au_dossier() {
        let mut conn = init_db(":memory:").unwrap();
        let session = |conn: &Connection, source: &str, size: i64| {
            let id = create_session(conn, "s", source).unwrap();
            for path in ["a.pdf", "b.pdf"] {
                conn.execute(
                    "INSERT INTO scanned_files (session_id, relative_path, name, size_bytes, created_at, modified_at, attributes, projection_action)
                     VALUES (?1, ?2, ?2, ?3, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0, 'arbitrate')",
                    params![id, path, size],
                )
                .unwrap();
            }
            id
        };
        let decision = |conn: &Connection, id: i64| get_target_migration_rows(conn, id, Some("arbitrate")).unwrap()[0].decision.clone();
        let decided = |conn: &Connection, id: i64| decision_progress(conn, id).unwrap()[0].decided;
        let wanted = FileDecision { choice: "keep".into(), target: String::new(), owner: "Service social".into(), comment: "Dossier actif".into(), decided_at: String::new(), outdated: false };

        let first = session(&conn, r"C:\Partage", 10);
        save_decisions(&conn, first, &["a.pdf".into(), "absent.pdf".into()], Some(&wanted)).unwrap();
        let seen = decision(&conn, first).unwrap();
        assert_eq!((seen.choice.as_str(), seen.owner.as_str(), seen.outdated, decided(&conn, first)), ("keep", "Service social", false, 1));

        // Retrouvée dans une nouvelle analyse, sans se mélanger à un autre dossier.
        let again = session(&conn, "c:/partage/", 10);
        let other = session(&conn, r"C:\Autre", 10);
        assert_eq!((decided(&conn, again), decided(&conn, other)), (1, 0));
        // Fichier modifié depuis : à revoir.
        let changed = session(&conn, r"C:\Partage", 11);
        assert!(decision(&conn, changed).unwrap().outdated);
        assert_eq!(decided(&conn, changed), 0);
        // « En attente » n'est pas une décision prise.
        save_decisions(&conn, again, &["a.pdf".into()], Some(&FileDecision { choice: "waiting".into(), ..wanted })).unwrap();
        assert_eq!(decided(&conn, again), 0);

        // Gardées tant qu'il reste une analyse du dossier.
        let count = |conn: &Connection| conn.query_row("SELECT count(*) FROM decisions", [], |r| r.get::<_, i64>(0)).unwrap();
        delete_session(&mut conn, first).unwrap();
        delete_session(&mut conn, again).unwrap();
        assert_eq!(count(&conn), 1);
        delete_session(&mut conn, changed).unwrap();
        assert_eq!(count(&conn), 0);
        save_decisions(&conn, other, &["a.pdf".into()], None).unwrap();
    }

    #[test]
    fn delete_session_supprime_en_cascade() {
        let tmp = NamedTempFile::new().unwrap();
        let mut conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let id = seed_session(&conn, "À supprimer", "audited");
        let kept = seed_session(&conn, "Conservée", "audited");

        assert!(delete_session(&mut conn, id).unwrap());
        assert!(!session_exists(&conn, id));
        assert_eq!(count_for_session(&conn, "scanned_files", id), 0);
        assert_eq!(count_for_session(&conn, "audit_issues", id), 0);
        assert_eq!(count_for_session(&conn, "remediation_log", id), 0);
        assert!(session_exists(&conn, kept));

        // Session déjà absente : false, sans erreur.
        assert!(!delete_session(&mut conn, id).unwrap());
    }

    #[test]
    fn session_reports_upserts_partiels_preservent_autre_snapshot() {
        let tmp = NamedTempFile::new().unwrap();
        let mut conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let id = create_session(&conn, "Snapshots", r"C:\src").unwrap();
        save_projection_summary(&conn, id, "{\"proj\":1}", "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(load_org_report(&conn, id).unwrap(), None);
        save_org_report(&conn, id, "{\"org\":1}", "2026-01-02T00:00:00Z").unwrap();
        assert_eq!(load_projection_summary(&conn, id).unwrap().as_deref(), Some("{\"proj\":1}"));
        save_projection_summary(&conn, id, "{\"proj\":2}", "2026-01-03T00:00:00Z").unwrap();
        assert_eq!(load_org_report(&conn, id).unwrap().as_deref(), Some("{\"org\":1}"));
        assert_eq!(load_projection_summary(&conn, id).unwrap().as_deref(), Some("{\"proj\":2}"));
        assert!(delete_session(&mut conn, id).unwrap());
        assert_eq!(count_for_session(&conn, "session_reports", id), 0);
    }

    #[test]
    fn chaque_analyse_a_sa_propre_structure() {
        let conn = init_db(":memory:").unwrap();
        let insert = |session: i64, path: &str, attributes: i64| {
            conn.execute(
                "INSERT INTO scanned_files (session_id, relative_path, name, size_bytes, created_at, modified_at, attributes)
                 VALUES (?1, ?2, 'n', 0, '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z', ?3)",
                params![session, path, attributes],
            )
            .unwrap();
        };
        let a = create_session(&conn, "A", "/a").unwrap();
        let b = create_session(&conn, "B", "/b").unwrap();
        let empty = create_session(&conn, "C", "/c").unwrap();
        insert(a, "RH", 16);
        insert(a, "RH/fiche.txt", 0);
        insert(b, "Compta", 16);
        insert(b, "Compta/2020", 16);
        // Une pré-analyse sans rapport ne doit remplacer aucune structure.
        save_prescan_report(&conn, None, "/autre", "{\"x\":1}", "2026-01-01T00:00:00Z").unwrap();
        let paths = |id| list_session_dirs(&conn, id).unwrap().into_iter().map(|d| d.0).collect::<Vec<_>>();
        assert_eq!(paths(a), ["", "RH"]);
        assert_eq!(paths(b), ["", "Compta", "Compta/2020"]);
        assert_eq!(paths(empty), [""]);
        assert!(list_session_dirs(&conn, a).unwrap()[1].1.is_some());
    }

    #[test]
    fn prescan_reports_roundtrip_et_cascade() {
        let tmp = NamedTempFile::new().unwrap();
        let mut conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let id = create_session(&conn, "Prescan", r"C:\\src").unwrap();
        // Sans pré-analyse persistée : None partout.
        assert_eq!(load_latest_prescan_report(&conn).unwrap(), None);
        save_prescan_report(&conn, None, r"C:\\src", "{\"prescan\":0}", "2026-01-01T00:00:00Z").unwrap();
        save_prescan_report(&conn, Some(id), r"C:\\src", "{\"prescan\":1}", "2026-01-02T00:00:00Z").unwrap();
        save_prescan_report(&conn, Some(id), r"C:\\src", "{\"prescan\":2}", "2026-01-03T00:00:00Z").unwrap();
        // Dernière en date : pour la session et globalement.
        assert_eq!(load_latest_prescan_report(&conn).unwrap().map(|r| r.2).as_deref(), Some("{\"prescan\":2}"));
        // Suppression de la session : ses snapshots disparaissent (cascade),
        // le snapshot indépendant (session_id NULL) survit.
        assert!(delete_session(&mut conn, id).unwrap());
        assert_eq!(count_for_session(&conn, "prescan_reports", id), 0);
        assert_eq!(load_latest_prescan_report(&conn).unwrap().map(|r| r.2).as_deref(), Some("{\"prescan\":0}"));
    }

    #[test]
    fn test_create_session() {
        let tmp = NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let id = create_session(&conn, "Test Session", r"\\SERVER\Share\Folder").unwrap();
        assert!(id > 0);
        let session = get_session(&conn, id).unwrap().unwrap();
        assert_eq!(session.name, "Test Session");
        assert_eq!(session.source_path, r"\\SERVER\Share\Folder");
        assert_eq!(session.status, SessionStatus::Pending);
    }
}
