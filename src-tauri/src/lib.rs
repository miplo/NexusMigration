mod audit_export;
#[doc(hidden)]
pub mod content_reader;
mod db;
mod dlp_scanner;
mod doc_text;
mod duplicates;
mod file_types;
mod org_analyzer;
mod projector;
mod remediator;
mod secure_db;
mod sharepoint_audit;
mod smb_scanner;
mod structure_prescan;
mod text_match;

pub use content_reader::{serve as serve_content_reader, READER_ARGUMENT};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::Connection;
use serde::Serialize;
use tauri::{Emitter, Manager, State};
use tokio::sync::mpsc;

use content_reader::ContentReader;
use db::{
    AuditIssue as DbAuditIssue, AuditIssueType as DbAuditIssueType,
    AuditStatus as DbAuditStatus, IssueSeverity as DbIssueSeverity, ScannedFile,
    Session, SessionStatus,
};
use sharepoint_audit::{AuditConfig, ComplianceStatus};
use smb_scanner::{ScanOptions, ScanProgress, ScannedItem, SmbScanner};

/// Journal des versions, embarqué à la compilation. Le README est en anglais.
const RELEASE_NOTES_EN: &str = include_str!("../../README.md");
const RELEASE_NOTES_FR: &str = include_str!("../../NOTES-DE-VERSION.md");

/// Nom du fichier SQLite créé dans `app_data_dir()`.
const DB_FILE_NAME: &str = "nexus_migrate.db";
/// Taille des lots insérés en base (transaction) et capacité des canaux de streaming.
const BATCH_SIZE: usize = 100;
/// Événement Tauri émis vers la fenêtre pendant un scan.
const SCAN_PROGRESS_EVENT: &str = "scan-progress";

/// État applicatif partagé via `tauri::State` :
/// connexion SQLite unique (protégée par `Mutex`, `rusqlite::Connection` n'est pas `Sync`)
/// et drapeau d'annulation du scan en cours.
pub struct AppState {
    db: Arc<Mutex<Connection>>,
    cancel_scan: Mutex<Arc<AtomicBool>>,
    /// Drapeau unique d'exécution lourde : empêche qu'une seule tâche (scan SMB, pré-analyse structurelle, ROT, projection…) tourne en même temps.
    operation_active: Mutex<AtomicBool>,
    /// Sessions interrompues nettoyées au démarrage (v1.2.0, résilience) :
    /// exposé au frontend via `get_recovery_info`.
    recovered_session_ids: Vec<i64>,
}

impl AppState {
    fn new(conn: Connection, recovered_session_ids: Vec<i64>) -> Self {
        Self {
            db: Arc::new(Mutex::new(conn)),
            cancel_scan: Mutex::new(Arc::new(AtomicBool::new(false))),
            operation_active: Mutex::new(AtomicBool::new(false)),
            recovered_session_ids,
        }
    }

    /// Clone du `Arc<Mutex<Connection>>` (à passer à un thread bloquant).
    fn db_arc(&self) -> Arc<Mutex<Connection>> {
        Arc::clone(&self.db)
    }

    /// Clone du `Arc<AtomicBool>` d'annulation (à passer au scanner).
    fn cancel_flag(&self) -> Result<Arc<AtomicBool>, String> {
        self.cancel_scan
            .lock()
            .map(|flag| Arc::clone(&flag))
            .map_err(|e| format!("Verrou d'annulation empoisonné : {e}"))
    }

    /// Verrouille l'exécution d'une opération lourde de façon RAII : si une
    /// opération est déjà en cours, retourne une erreur ; sinon marque
    /// l'opération comme active et retourne une garde qui relâchera le
    /// drapeau automatiquement à la sortie de portée (y compris sur `?`).
    fn acquire_operation(&self) -> Result<OperationGuard<'_>, String> {
        let guard = self
            .operation_active
            .lock()
            .map_err(|e| format!("Verrou d'opération active empoisonné : {e}"))?;
        if guard.load(Ordering::SeqCst) {
            Err("Une opération lourde est déjà en cours. Veuillez l'attendre ou l'annuler.".to_string())
        } else {
            guard.store(true, Ordering::SeqCst);
            Ok(OperationGuard { state: self })
        }
    }

    /// Lecture seule du drapeau d'opération active (sans le modifier).
    fn is_operation_active(&self) -> Result<bool, String> {
        let guard = self
            .operation_active
            .lock()
            .map_err(|e| format!("Verrou d'opération active empoisonné : {e}"))?;
        Ok(guard.load(Ordering::SeqCst))
    }

    /// Relâche le verrou d'opération lourde.
    fn release_operation(&self) -> Result<(), String> {
        let guard = self
            .operation_active
            .lock()
            .map_err(|e| format!("Verrou d'opération active empoisonné : {e}"))?;
        guard.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// Garde RAII du verrou d'opération lourde unique (v1.2.2) : relâche le
/// drapeau `operation_active` à la sortie de portée, quel que soit le chemin
/// de sortie (succès, erreur via `?`, annulation).
struct OperationGuard<'a> {
    state: &'a AppState,
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        let _ = self.state.release_operation();
    }
}

/// Payload de l'événement `"scan-progress"` émis vers le frontend.
#[derive(Debug, Clone, Serialize)]
pub struct ScanProgressPayload {
    pub session_id: i64,
    pub current_path: String,
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub total_size_bytes: u64,
    pub errors: u64,
    pub issues_found: u64,
    pub sensitive_files_found: u64,
    pub finished: bool,
}

fn map_compliance_status(status: ComplianceStatus) -> DbAuditStatus {
    match status {
        ComplianceStatus::Ready => DbAuditStatus::Ready,
        ComplianceStatus::NameCorrected => DbAuditStatus::NameFixed,
        ComplianceStatus::PathTooLong => DbAuditStatus::PathTooLong,
        ComplianceStatus::Blocked => DbAuditStatus::Blocked,
        ComplianceStatus::Excluded => DbAuditStatus::Excluded,
        ComplianceStatus::EmptyFile => DbAuditStatus::EmptyFile,
        ComplianceStatus::ReservedName => DbAuditStatus::ReservedName,
        ComplianceStatus::InvalidChars => DbAuditStatus::InvalidChars,
        ComplianceStatus::MaxSizeExceeded => DbAuditStatus::MaxSizeExceeded,
    }
}

fn map_issue_type(issue_type: sharepoint_audit::AuditIssueType) -> DbAuditIssueType {
    match issue_type {
        sharepoint_audit::AuditIssueType::PathTooLong => DbAuditIssueType::PathTooLong,
        sharepoint_audit::AuditIssueType::InvalidChars => DbAuditIssueType::InvalidChars,
        sharepoint_audit::AuditIssueType::ReservedName => DbAuditIssueType::ReservedName,
        sharepoint_audit::AuditIssueType::LeadingSpaces
        | sharepoint_audit::AuditIssueType::TrailingSpaces => {
            DbAuditIssueType::LeadingTrailingSpaces
        }
        sharepoint_audit::AuditIssueType::TrailingDots => DbAuditIssueType::TrailingDots,
        sharepoint_audit::AuditIssueType::EmptyFile => DbAuditIssueType::EmptyFile,
        sharepoint_audit::AuditIssueType::MaxSizeExceeded => DbAuditIssueType::MaxSizeExceeded,
        sharepoint_audit::AuditIssueType::InvalidExtension => {
            DbAuditIssueType::InvalidExtension
        }
    }
}

fn map_issue_severity(severity: sharepoint_audit::IssueSeverity) -> DbIssueSeverity {
    match severity {
        sharepoint_audit::IssueSeverity::Info => DbIssueSeverity::Info,
        sharepoint_audit::IssueSeverity::Warning => DbIssueSeverity::Warning,
        sharepoint_audit::IssueSeverity::Error => DbIssueSeverity::Error,
        sharepoint_audit::IssueSeverity::Critical => DbIssueSeverity::Critical,
    }
}

/// Attributs simplifiés : `ScannedItem` ne expose que répertoire / caché / lecture seule.
fn file_attributes(item: &ScannedItem) -> db::FileAttributes {
    if item.is_dir {
        db::FileAttributes::Directory
    } else if item.is_readonly {
        db::FileAttributes::ReadOnly
    } else if item.is_hidden {
        db::FileAttributes::Hidden
    } else {
        db::FileAttributes::None
    }
}

fn to_scanned_file(item: &ScannedItem, session_id: i64) -> ScannedFile {
    ScannedFile {
        id: 0,
        session_id,
        relative_path: item.relative_path.clone(),
        name: item.name.clone(),
        extension: item.extension.clone(),
        size_bytes: i64::try_from(item.size_bytes).unwrap_or(i64::MAX),
        created_at: item.created_at.unwrap_or_else(Utc::now),
        modified_at: item.modified_at.unwrap_or_else(Utc::now),
        accessed_at: item.accessed_at,
        attributes: file_attributes(item),
        audit_status: None,
        audit_details: None,
        proposed_name: None,
        proposed_path: None,
        sensitivity_level: db::SensitivityLevel::Internal,
        sensitivity_reasons: None,
    }
}

/// Contrôle le nom et la taille d'un élément, puis enregistre son statut et ses
/// anomalies. Retourne le nombre d'anomalies.
fn audit_item(
    conn: &Connection,
    config: &AuditConfig,
    session_id: i64,
    file_id: i64,
    relative_path: &str,
    size_bytes: Option<u64>,
) -> Result<u64, String> {
    let failed = |e: db::DbError| format!("Enregistrement du contrôle impossible ({relative_path}) : {e}");
    let mut audit = match sharepoint_audit::check_file(std::path::Path::new(relative_path), config) {
        Ok(audit) => audit,
        Err(e) => {
            db::update_file_audit_status(conn, file_id, DbAuditStatus::Blocked, Some(&e.to_string()), None, None).map_err(failed)?;
            return Ok(0);
        }
    };
    if let Some(size) = size_bytes {
        sharepoint_audit::check_size(&mut audit, size, config);
    }
    db::update_file_audit_status(conn, file_id, map_compliance_status(audit.status), None, None, None).map_err(failed)?;
    let found = audit.issues.iter().map(|i| (map_issue_type(i.issue_type), map_issue_severity(i.severity), i.message.clone()));
    let unsuitable = size_bytes.filter(|&size| size > 0).and_then(|_| file_types::unsuitable(&audit.name)).map(|kind| {
        let severity = if file_types::needs_other_handling(kind) { DbIssueSeverity::Warning } else { DbIssueSeverity::Info };
        (kind, severity, sharepoint_audit::describe(kind.as_str(), relative_path))
    });
    let mut count = 0;
    for (issue_type, severity, message) in found.chain(unsuitable) {
        count += 1;
        let row = DbAuditIssue {
            id: 0,
            file_id,
            relative_path: relative_path.to_string(),
            sensitivity_level: db::SensitivityLevel::Internal,
            sensitivity_reasons: None,
            session_id,
            issue_type,
            severity,
            message,
            suggested_fix: None,
            created_at: Utc::now(),
        };
        db::insert_audit_issue(conn, &row).map_err(failed)?;
    }
    Ok(count)
}

/// Calcule les noms conformes proposés pour les éléments en anomalie. Écrit
/// seulement dans la base de l'application, jamais dans les fichiers.
fn propose_names(conn: &Connection, session_id: i64) -> Result<(), String> {
    let failed = |e: db::DbError| format!("Calcul des noms proposés impossible : {e}");
    let rules = db::list_rename_rules(conn, session_id).map_err(failed)?;
    // Toute l'analyse compte : un nom corrigé ne doit pas en rencontrer un autre.
    let (ids, entries): (Vec<i64>, Vec<remediator::PlanEntry>) =
        db::list_plan_entries(conn, session_id).map_err(failed)?.into_iter().unzip();
    let planned = remediator::plan_renames(&entries, &rules);
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    for ((id, entry), proposed) in ids.iter().zip(&entries).zip(&planned) {
        if *proposed != entry.relative_path {
            db::update_proposed_path(&tx, *id, proposed.rsplit('/').next(), Some(proposed)).map_err(failed)?;
        }
    }
    db::set_audit_version(&tx, session_id).map_err(failed)?;
    tx.commit().map_err(|e| e.to_string())
}

/// Reprend, sans relire le disque, les contrôles d'une analyse faite avec
/// d'anciennes règles, ou interrompue avant la fin : noms et sensibilité.
fn ensure_audit_current(conn: &Connection, session_id: i64) -> Result<(), String> {
    let failed = |e: db::DbError| format!("Mise à niveau de l'analyse {session_id} impossible : {e}");
    if db::audit_version(conn, session_id).map_err(failed)? >= db::AUDIT_VERSION {
        return Ok(());
    }
    let config = AuditConfig::default();
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    let items = db::reset_audit(&tx, session_id).map_err(failed)?;
    for item in items {
        let found = dlp_scanner::reassess(&item.relative_path, item.sensitivity_reasons.as_deref(), item.content_read);
        db::update_file_sensitivity(&tx, item.id, found.level, &found.reasons).map_err(failed)?;
        audit_item(&tx, &config, session_id, item.id, &item.relative_path, item.size)?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    propose_names(conn, session_id)
}

/// Bilan d'un lot enregistré.
#[derive(Default)]
struct BatchOutcome {
    issues: u64,
    sensitive: u64,
    /// Fichiers texte dont le contenu n'a pas pu être lu.
    unreadable: Vec<db::UnreadableItem>,
}

/// Enregistre un lot dans une seule transaction : fichiers, sensibilité et
/// anomalies de noms.
fn flush_batch(
    db: &Mutex<Connection>,
    session_id: i64,
    audit_config: &AuditConfig,
    batch: &[ScannedItem],
    reader: Option<&ContentReader>,
    stop: &AtomicBool,
) -> Result<BatchOutcome, String> {
    // Contenus lus avant de réserver la base : un réseau lent ne doit pas figer
    // l'affichage des autres analyses.
    let mut assessments: Vec<(dlp_scanner::SensitivityAssessment, bool, Option<doc_text::ContentStatus>)> = batch
        .iter()
        .map(|item| {
            if item.is_dir {
                return (dlp_scanner::classify_text(&item.relative_path, None), false, None);
            }
            let (found, unreadable) = dlp_scanner::classify_file(&item.path, &item.relative_path, item.size_bytes);
            (found, unreadable, None)
        })
        .collect();
    if let Some(reader) = reader {
        let ranks: Vec<usize> = (0..batch.len())
            .filter(|&i| !batch[i].is_dir && batch[i].size_bytes > 0 && doc_text::is_document(&batch[i].name))
            .collect();
        let documents: Vec<_> = ranks.iter().map(|&i| content_reader::Document { path: &batch[i].path, relative_path: &batch[i].relative_path }).collect();
        for (&i, (found, status)) in ranks.iter().zip(reader.read(&documents, stop)) {
            assessments[i] = (found, false, status);
        }
    }
    let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    let tx = conn.unchecked_transaction().map_err(|e| format!("Échec démarrage transaction : {e}"))?;
    let mut outcome = BatchOutcome::default();
    for (item, (dlp, content_unreadable, content_status)) in batch.iter().zip(assessments) {
        if content_unreadable {
            outcome.unreadable.push(db::UnreadableItem { relative_path: item.relative_path.clone(), reason: "content".to_string() });
        }
        if !item.is_dir && dlp.level.rank() >= db::SensitivityLevel::Confidential.rank() {
            outcome.sensitive += 1;
        }
        let mut file = to_scanned_file(item, session_id);
        file.sensitivity_level = dlp.level;
        file.sensitivity_reasons = if dlp.reasons.is_empty() { None } else { Some(dlp.reasons.join(";")) };
        let file_id = db::insert_scanned_file(&tx, &file)
            .map_err(|e| format!("Échec insertion {} : {e}", item.relative_path))?;
        db::update_file_sensitivity(&tx, file_id, dlp.level, &dlp.reasons)
            .map_err(|e| format!("Échec sensibilité {} : {e}", item.relative_path))?;
        if let Some(status) = content_status {
            db::set_content_status(&tx, file_id, status.as_str()).map_err(|e| format!("Échec lecture {} : {e}", item.relative_path))?;
        }
        let size = (!item.is_dir).then_some(item.size_bytes);
        outcome.issues += audit_item(&tx, audit_config, session_id, file_id, &item.relative_path, size)?;
    }
    tx.commit().map_err(|e| format!("Échec commit transaction : {e}"))?;
    Ok(outcome)
}

/// Lance un scan SMB complet : crée une session en base, parcourt `source_path`
/// via `scan_streaming`, audite chaque élément trouvé (`sharepoint_audit::check_file`),
/// insère les `ScannedFile` et `AuditIssue` par lots transactionnels, émet
/// `"scan-progress"` vers la fenêtre et fixe le statut final
/// (`audited` = terminé avec succès — pas de variante `completed` dans `SessionStatus` —
/// `cancelled` si annulé, `failed` en cas d'erreur).
///
/// Retourne l'`id` de la session créée.
///
/// # Errors
/// Erreur si la session ne peut pas être créée, si le scan échoue, si une
/// insertion en base échoue ou si le verrou DB est empoisonné.
#[tauri::command]
async fn start_scan(
    source_path: String,
    read_contents: bool,
    window: tauri::Window,
    state: State<'_, AppState>,
) -> Result<i64, String> {
    // Verrouillage unique RAII : libéré automatiquement en fin de fonction
    // (tous les chemins de sortie, erreur et annulation inclus).
    let _operation_guard = state.acquire_operation()?;
    // Contrôlé avant d'enregistrer quoi que ce soit : une faute de frappe ne doit
    // pas laisser une analyse en échec. Hors du thread asynchrone, car un partage
    // injoignable peut mettre du temps à répondre.
    let root = std::path::PathBuf::from(&source_path);
    if !tokio::task::spawn_blocking(move || root.is_dir()).await.unwrap_or(false) {
        return Err(format!("Dossier introuvable ou inaccessible : {source_path}"));
    }
    // Réarmement du drapeau d'annulation pour ce nouveau scan.
    let cancel = state.cancel_flag()?;
    cancel.store(false, Ordering::SeqCst);

    let session_id = {
        let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
        let name = format!("Scan {}", Utc::now().format("%Y-%m-%d %H:%M:%S"));
        let id = db::create_session(&conn, &name, &source_path)
            .map_err(|e| format!("Échec création session : {e}"))?;
        db::update_session_status(&conn, id, SessionStatus::Scanning)
            .map_err(|e| format!("Échec statut scanning (session {id}) : {e}"))?;
        id
    };
    let emit = |payload: ScanProgressPayload| {
        let _ = window.emit(SCAN_PROGRESS_EVENT, payload);
    };
    let reader = read_contents.then(|| ContentReader::new(std::env::current_exe().ok()));
    scan_into_session(&state.db, session_id, source_path, cancel, reader.as_ref(), emit).await?;
    Ok(session_id)
}

/// Parcourt le dossier et enregistre ce qu'il contient, jusqu'au statut final.
async fn scan_into_session(
    db: &Mutex<Connection>,
    session_id: i64,
    source_path: String,
    cancel: Arc<AtomicBool>,
    reader: Option<&ContentReader>,
    emit: impl Fn(ScanProgressPayload),
) -> Result<(), String> {
    let scanner = SmbScanner::new(ScanOptions::default());
    let audit_config = AuditConfig::default();
    let (item_tx, mut item_rx) = mpsc::channel::<ScannedItem>(BATCH_SIZE);
    let (progress_tx, mut progress_rx) = mpsc::channel::<ScanProgress>(BATCH_SIZE);
    let scan_task = tokio::spawn({
        let source = std::path::PathBuf::from(&source_path);
        let cancel = Arc::clone(&cancel);
        async move { scanner.scan_streaming(&source, item_tx, progress_tx, cancel).await }
    });

    // `tokio::select!` n'est pas disponible (feature `macros` absente de Cargo.toml) :
    // une tâche relais fusionne progression et items dans un seul canal d'événements.
    // Ordre garanti : tous les items PRODUCT avant la progression finale du scan.
    #[derive(Debug)]
    enum ScanEvent {
        Item(ScannedItem),
        Progress(ScanProgressPayload),
    }
    let (event_tx, mut event_rx) = mpsc::channel::<ScanEvent>(BATCH_SIZE);
    let relay = tokio::spawn(async move {
        let mut items_open = true;
        let mut progress_open = true;
        while items_open || progress_open {
            if items_open {
                match item_rx.recv().await {
                    Some(item) => {
                        if progress_open {
                            while let Ok(progress) = progress_rx.try_recv() {
                                let _ = event_tx
                                    .send(ScanEvent::Progress(ScanProgressPayload {
                                        session_id,
                                        current_path: progress.current_path,
                                        files_scanned: progress.files_scanned,
                                        dirs_scanned: progress.dirs_scanned,
                                        total_size_bytes: progress.total_size_bytes,
                                        errors: progress.errors,
                                        issues_found: 0, sensitive_files_found: 0,
                                        finished: false,
                                    }))
                                    .await;
                            }
                        }
                        if event_tx.send(ScanEvent::Item(item)).await.is_err() {
                            break;
                        }
                    }
                    None => items_open = false,
                }
            } else if progress_open {
                match progress_rx.recv().await {
                    Some(progress) => {
                        let _ = event_tx
                            .send(ScanEvent::Progress(ScanProgressPayload {
                                session_id,
                                current_path: progress.current_path,
                                files_scanned: progress.files_scanned,
                                dirs_scanned: progress.dirs_scanned,
                                total_size_bytes: progress.total_size_bytes,
                                errors: progress.errors,
                                issues_found: 0, sensitive_files_found: 0,
                                finished: false,
                            }))
                            .await;
                    }
                    None => progress_open = false,
                }
            }
        }
    });

    let mut batch: Vec<ScannedItem> = Vec::with_capacity(BATCH_SIZE);
    let mut issues_found: u64 = 0;
    let mut sensitive_found: u64 = 0;
    let mut unreadable: Vec<db::UnreadableItem> = Vec::new();
    let mut outcome: Result<(), String> = Ok(());

    // Boucle de consommation : insertion par lots + émission Tauri de la progression.
    // Le verrou DB n'est jamais tenu pendant un `await`.
    while let Some(event) = event_rx.recv().await {
        match event {
            ScanEvent::Item(item) => {
                batch.push(item);
                if batch.len() >= BATCH_SIZE {
                    match flush_batch(db, session_id, &audit_config, &batch, reader, &cancel) {
                        Ok(done) => {
                            issues_found += done.issues;
                            sensitive_found += done.sensitive;
                            unreadable.extend(done.unreadable);
                            batch.clear();
                        }
                        Err(e) => {
                            outcome = Err(e);
                            cancel.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
            ScanEvent::Progress(mut payload) => {
                payload.issues_found = issues_found;
                payload.sensitive_files_found = sensitive_found;
                emit(payload);
            }
        }
    }
    // Referme la file avant d'attendre le parcours : après un échec
    // d'enregistrement, il resterait sinon bloqué sur une file pleine.
    drop(event_rx);
    drop(relay);

    // Flush final du lot restant (sauf si le scan a déjà échoué en base).
    if outcome.is_ok() && !batch.is_empty() {
        match flush_batch(db, session_id, &audit_config, &batch, reader, &cancel) {
            Ok(done) => {
                issues_found += done.issues;
                sensitive_found += done.sensitive;
                unreadable.extend(done.unreadable);
            }
            Err(e) => outcome = Err(e),
        }
    }

    // Résultat du scanner (validation du chemin, erreurs d'E/S...).
    // Les compteurs réels sont conservés pour le payload final (jamais remis à 0).
    let (scan_stats, scan_result): (Option<smb_scanner::ScanStats>, Result<(), String>) =
        match scan_task.await {
            Ok(Ok(stats)) => {
                let result = Ok(());
                (Some(stats), result)
            }
            Ok(Err(e)) => (None, Err(format!("Échec du scan : {e}"))),
            Err(e) => (None, Err(format!("Tâche de scan terminée anormalement : {e}"))),
        };
    if let Err(e) = scan_result
        && outcome.is_ok()
    {
        outcome = Err(e);
    }
    let cancelled = cancel.load(Ordering::SeqCst);

    let final_status = match &outcome {
        Err(_) => SessionStatus::Failed,
        Ok(()) if cancelled => SessionStatus::Cancelled,
        Ok(()) => SessionStatus::Audited,
    };

    if let Ok(conn) = db.lock() {
        // Compteurs réels de fin de scan : l'historique n'affiche plus 0 / 0 B.
        if let Some(stats) = &scan_stats {
            let _ = db::update_session_totals(
                &conn,
                session_id,
                i64::try_from(stats.total_files).unwrap_or(i64::MAX),
                i64::try_from(stats.total_size_bytes).unwrap_or(i64::MAX),
                i64::try_from(stats.scanned_files).unwrap_or(i64::MAX),
                i64::try_from(stats.scanned_size_bytes).unwrap_or(i64::MAX),
            );
        }
        // Ce que l'analyse n'a pas pu lire doit rester visible : sans cela, elle
        // passerait pour complète.
        if let Some(stats) = &scan_stats {
            unreadable.extend(stats.unreadable.iter().cloned());
            let skipped = i64::try_from(stats.excluded).unwrap_or(i64::MAX);
            if let Err(e) = db::save_scan_gaps(&conn, session_id, &unreadable, skipped)
                && outcome.is_ok()
            {
                outcome = Err(format!("Enregistrement des éléments illisibles impossible : {e}"));
            }
        }
        if let Err(e) = propose_names(&conn, session_id)
            && outcome.is_ok()
        {
            outcome = Err(e);
        }
        let _ = db::update_session_status(&conn, session_id, final_status);
    }

    emit(
        ScanProgressPayload {
            session_id,
            current_path: source_path.clone(),
            files_scanned: scan_stats.as_ref().map_or(0, |s| s.scanned_files),
            dirs_scanned: scan_stats.as_ref().map_or(0, |s| s.scanned_dirs),
            total_size_bytes: scan_stats.as_ref().map_or(0, |s| s.scanned_size_bytes),
            errors: scan_stats.as_ref().map_or(0, |s| s.errors),
            issues_found,
            sensitive_files_found: sensitive_found,
            finished: true,
        },
    );

    outcome
}

/// Annule le scan en cours : passe le drapeau partagé `AtomicBool` à `true`.
/// Le scanner (`scan_streaming`) s'arrête à la prochaine itération et
/// `start_scan` fixe alors le statut de la session à `cancelled`.
///
/// # Errors
/// Erreur si le verrou du drapeau d'annulation est empoisonné.
#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    let cancel = state.cancel_flag()?;
    cancel.store(true, Ordering::SeqCst);
    Ok(())
}

/// Liste toutes les sessions présentes en base (triées par `id`).
///
/// # Errors
/// Erreur si le verrou DB est empoisonné ou si la requête échoue.
#[tauri::command]
fn list_sessions(state: State<'_, AppState>) -> Result<Vec<Session>, String> {
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::list_sessions(&conn).map_err(|e| format!("Échec liste des sessions : {e}"))
}

/// Supprime une session et toutes ses données associées (v1.2.0) :
/// `remediation_log`, `audit_issues`, `scanned_files`, puis la ligne dans
/// `sessions`, dans une seule transaction SQLite.
///
/// `session_id` arrive en `String` (contrat IPC du projet) et est converti
/// en `i64`. Retourne `true` si la session existait et a été supprimée.
///
/// # Errors
/// Erreur si `session_id` n'est pas un entier valide ou si un accès DB échoue.
#[tauri::command]
fn delete_session(session_id: String, state: State<'_, AppState>) -> Result<bool, String> {
    let id: i64 = session_id
        .parse()
        .map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let mut conn = state
        .db
        .lock()
        .map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    // Protection v1.2.2 : jamais supprimer une session en cours d'exécution
    // (statut brut en base — couvre les valeurs héritées `running`,
    // `in_progress`, `remediating` en plus de l'enum `SessionStatus`).
    let status: Option<String> = conn
        .query_row("SELECT status FROM sessions WHERE id = ?1", rusqlite::params![id], |r| {
            r.get(0)
        })
        .ok();
    if let Some(status) = status.as_deref() {
        const ACTIVE_STATUSES: &[&str] = &[
            "running",
            "in_progress",
            "scanning",
            "auditing",
            "remediating",
        ];
        if ACTIVE_STATUSES.contains(&status) {
            return Err(format!(
                "Impossible de supprimer la session {id} : elle est en cours d'exécution (statut « {status} »). Arrêtez d'abord le scan en cours."
            ));
        }
    }
    db::delete_session(&mut conn, id)
        .map_err(|e| format!("Échec suppression session {id} : {e}"))
}

/// V1.2.8 — enregistre un rapport PDF généré côté frontend (capture DOM +
/// jsPDF) dans le dossier de téléchargements de l'utilisateur et retourne le
/// chemin complet du fichier écrit.
///
/// Avant cette commande, le frontend utilisait `doc.save()` (téléchargement
/// navigateur) : dans la WebView2 Tauri, l'emplacement de dépôt est opaque
/// et aucun chemin n'est connaissable par l'interface — l'utilisateur ne
/// savait ni où le PDF avait atterri, ni comment l'ouvrir. Désormais le
/// frontend envoie les octets (base64) et le nom horodaté au backend, qui
/// écrit le fichier dans `download_dir()` (repli `document_dir()` puis
/// `app_data_dir()`) et retourne le chemin absolu, affiché cliquable dans
/// l'interface (bouton d'ouverture + révélation dans l'Explorateur).
///
/// Le nom proposé est assaini (composante de chemin seule, extension `.pdf`
/// forcée) et, en cas de collision, un suffixe `(2)`, `(3)`… est ajouté :
/// un rapport précédemment généré n'est jamais écrasé silencieusement.
///
/// # Errors
/// Erreur si aucun dossier de destination n'est disponible, si le contenu
/// base64 est illisible/vide ou si l'écriture du fichier échoue.
#[tauri::command]
fn save_pdf_report(
    app: tauri::AppHandle,
    file_name: String,
    content_base64: String,
) -> Result<String, String> {
    write_pdf_report(
        app.path()
            .download_dir()
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .as_deref(),
        app.path()
            .document_dir()
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .as_deref(),
        app.path().app_data_dir().ok().as_deref(),
        &file_name,
        &content_base64,
    )
}

/// Cœur testable de `save_pdf_report` : choisit le premier dossier de
/// destination disponible (Téléchargements, sinon Documents, sinon dossier
/// de données de l'application), décode le contenu base64 et écrit le PDF
/// sous un nom unique (suffixe `(n)` en cas de collision).
fn write_pdf_report(
    download_dir: Option<&std::path::Path>,
    document_dir: Option<&std::path::Path>,
    app_data_dir: Option<&std::path::Path>,
    file_name: &str,
    content_base64: &str,
) -> Result<String, String> {
    use base64::Engine as _;

    let dir = [download_dir, document_dir, app_data_dir]
        .into_iter()
        .flatten()
        .next()
        .ok_or_else(|| "Aucun dossier de destination disponible pour le rapport PDF.".to_string())?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(content_base64.as_bytes())
        .map_err(|e| format!("Contenu PDF illisible (base64) : {e}"))?;
    if bytes.is_empty() {
        return Err("Contenu PDF vide : aucun rapport généré.".to_string());
    }
    let name = sanitize_pdf_file_name(file_name);
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Création du dossier de rapports impossible ({}): {e}", dir.display()))?;
    let mut candidate = dir.join(&name);
    let mut counter = 2u32;
    while candidate.exists() {
        let stem = name.strip_suffix(".pdf").unwrap_or(&name);
        candidate = dir.join(format!("{stem} ({counter}).pdf"));
        counter += 1;
    }
    std::fs::write(&candidate, &bytes)
        .map_err(|e| format!("Écriture du rapport PDF impossible ({}): {e}", candidate.display()))?;
    candidate
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("Chemin du rapport PDF invalide : {}", candidate.display()))
}

/// Assainit le nom de fichier proposé par le frontend : ne conserve que la
/// composante finale (jamais de traversal `../`), remplace les caractères
/// interdits sous Windows (`\ / : * ? " < > |`) et les contrôles par `-`,
/// et force l'extension `.pdf`.
fn sanitize_pdf_file_name(file_name: &str) -> String {
    // Les deux séparateurs, quelle que soit la plateforme.
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0')
                || c.is_control()
            {
                '-'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.');
    let stem = cleaned
        .strip_suffix(".pdf")
        .or_else(|| cleaned.strip_suffix(".PDF"))
        .unwrap_or(cleaned);
    let stem = stem.trim().trim_matches('.');
    let stem = if stem.is_empty() { "nexusmigration-rapport" } else { stem };
    format!("{stem}.pdf")
}

/// Retourne les notes de version de l'application (v1.2.0), lues depuis le
/// `README.md` embarqué au build (`include_str!`) : la modale « ? » du
/// frontend les affiche telles quelles.
#[tauri::command]
fn get_release_notes(lang: String) -> &'static str {
    if lang.starts_with("en") { RELEASE_NOTES_EN } else { RELEASE_NOTES_FR }
}

/// Rapport de récupération au démarrage (v1.2.0, résilience) : nombre et
/// identifiants des sessions interrompues nettoyées par
/// `db::recover_interrupted_sessions` dans le `setup`.
#[derive(Debug, Clone, Serialize)]
pub struct RecoveryInfo {
    pub recovered_count: usize,
    pub recovered_session_ids: Vec<i64>,
}

#[tauri::command]
fn get_recovery_info(state: State<'_, AppState>) -> RecoveryInfo {
    RecoveryInfo {
        recovered_count: state.recovered_session_ids.len(),
        recovered_session_ids: state.recovered_session_ids.clone(),
    }
}

/// Retourne `true` si une opération lourde est en cours (scan SMB,
/// pré-analyse de structure, analyse ROT, projection cible ou remédiation).
/// Lecture seule du drapeau : ne modifie jamais l'état du verrou.
#[tauri::command]
fn is_any_task_running(state: State<'_, AppState>) -> Result<bool, String> {
    state.is_operation_active()
}

/// Annule l'opération lourde en cours (scan SMB ou pré-analyse de structure)
/// en passant le drapeau d'annulation partagé à `true`.
#[tauri::command]
fn cancel_active_scan(state: State<'_, AppState>) -> Result<(), String> {
    let cancel = state.cancel_flag()?;
    cancel.store(true, Ordering::SeqCst);
    Ok(())
}

/// Pré-analyse structurelle d'un dossier (dossiers uniquement, sans ouvrir
/// le contenu des fichiers). Exécutée en `spawn_blocking` et retourne
/// directement les `PrescanResults` (v1.2.2, sans événement de progression).
#[tauri::command]
async fn prescan_folder_structure(
    root_path: String,
    state: State<'_, AppState>,
) -> Result<crate::structure_prescan::PrescanResults, String> {
    // Verrouillage unique RAII.
    let _operation_guard = state.acquire_operation()?;
    // Drapeau d'annulation partagé, réarmé pour cette pré-analyse.
    let cancel = state.cancel_flag()?;
    cancel.store(false, Ordering::SeqCst);
    let root = std::path::PathBuf::from(&root_path);
    let results = tokio::task::spawn_blocking(move || {
        if !root.is_dir() {
            return Err(format!("Dossier introuvable ou inaccessible : {}", root.display()));
        }
        crate::structure_prescan::prescan_folder_structure(&root, &cancel)
    })
    .await
    .map_err(|e| format!("Tâche de pré-analyse terminée anormalement : {e}"))??;
    // V1.2.7 — persistance du snapshot (même patron que le diagnostic v1.2.4) :
    // la pré-analyse de la page d'accueil survit à la réouverture du logiciel
    // et suit la sélection d'historique (lien à la session de même racine si
    // elle existe, sinon snapshot indépendant `session_id = NULL`).
    // Un échec de persistance ne doit jamais masquer le résultat du calcul.
    match serde_json::to_string(&results) {
        Ok(json) => {
            let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
            let session_id: Option<i64> = conn
                .query_row(
                    "SELECT id FROM sessions WHERE source_path = ?1 ORDER BY id DESC LIMIT 1",
                    rusqlite::params![root_path],
                    |row| row.get(0),
                )
                .ok();
            if let Err(e) = db::save_prescan_report(
                &conn,
                session_id,
                &root_path,
                &json,
                chrono::Utc::now().to_rfc3339().as_str(),
            ) {
                eprintln!("[NexusMigration] Persistance pré-analyse échouée (racine {root_path}) : {e}");
            }
        }
        Err(e) => {
            eprintln!("[NexusMigration] Sérialisation pré-analyse échouée (racine {root_path}) : {e}");
        }
    }
    Ok(without_entries(results))
}

/// Dernière pré-analyse rapide, avec le dossier et la date auxquels elle se rapporte.
#[derive(Debug, Clone, Serialize)]
pub struct LatestPrescan {
    pub root_path: String,
    pub generated_at: String,
    pub results: crate::structure_prescan::PrescanResults,
}

/// Retire la liste complète des dossiers, inutile à l'affichage et volumineuse.
fn without_entries(mut results: crate::structure_prescan::PrescanResults) -> crate::structure_prescan::PrescanResults {
    results.entries = Vec::new();
    results
}

/// Relit la dernière pré-analyse rapide, sans recalcul.
#[tauri::command]
fn get_latest_prescan(state: State<'_, AppState>) -> Result<Option<LatestPrescan>, String> {
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    let row = db::load_latest_prescan_report(&conn).map_err(|e| format!("Échec lecture pré-analyse : {e}"))?;
    row.map(|(root_path, generated_at, json)| {
        let results = serde_json::from_str(&json).map_err(|e| format!("Pré-analyse persistée corrompue : {e}"))?;
        Ok(LatestPrescan { root_path, generated_at, results: without_entries(results) })
    })
    .transpose()
}

/// Structure des dossiers d'une analyse, tirée de son propre inventaire : elle
/// ne dépend d'aucune autre analyse ni de l'accès au partage.
#[tauri::command(async)]
fn get_session_structure(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<crate::structure_prescan::PrescanResults, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let dirs = {
        let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
        db::list_session_dirs(&conn, id).map_err(|e| format!("Échec lecture des dossiers (session {id}) : {e}"))?
    };
    Ok(without_entries(crate::structure_prescan::analyze_structure(&dirs)))
}

/// Enregistre un diagnostic exporté (Markdown ou JSON) à l'emplacement choisi.
#[tauri::command]
fn save_text_report(output_path: String, content: String) -> Result<(), String> {
    let path = std::path::Path::new(&output_path);
    if !has_extension(path, &["md", "json"]) {
        return Err("Le diagnostic s'exporte en .md ou .json.".to_string());
    }
    std::fs::write(path, content).map_err(|e| format!("Écriture impossible ({output_path}) : {e}"))
}

fn has_extension(path: &std::path::Path, allowed: &[&str]) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| allowed.iter().any(|a| e.eq_ignore_ascii_case(a)))
}

/// Ouvre un rapport exporté avec l'application par défaut. Limité aux formats
/// que NexusMigration produit : l'interface ne peut pas lancer un programme.
#[tauri::command]
fn open_report(path: String, app: tauri::AppHandle) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt as _;
    let file = std::path::Path::new(&path);
    if !has_extension(file, &["pdf", "csv", "md", "json"]) || !file.is_file() {
        return Err(format!("Rapport introuvable : {path}"));
    }
    app.opener().open_path(path, None::<&str>).map_err(|e| format!("Ouverture impossible : {e}"))
}

/// Récupère les anomalies d'audit d'une session.
///
/// `session_id` arrive en `String` (contrat IPC demandé) et est converti en `i64`.
///
/// # Errors
/// Erreur si `session_id` n'est pas un entier valide, si le verrou DB est
/// empoisonné ou si la requête échoue.
/// Liste les fichiers sensibles (DLP) d'une session.
#[tauri::command(async)]
fn list_sensitive_files(session_id: String, state: State<'_, AppState>) -> Result<Vec<ScannedFile>, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    ensure_audit_current(&conn, id)?;
    db::list_sensitive_files(&conn, id).map_err(|e| format!("Échec fichiers sensibles (session {id}) : {e}"))
}

#[tauri::command(async)]
fn get_audit_issues(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<DbAuditIssue>, String> {
    let id: i64 = session_id
        .parse()
        .map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    ensure_audit_current(&conn, id)?;
    db::get_audit_issues_by_session(&conn, id)
        .map_err(|e| format!("Échec anomalies d'audit (session {id}) : {e}"))
}

/// Éléments que l'analyse n'a pas pu lire.
#[tauri::command]
fn list_unreadable_items(session_id: String, state: State<'_, AppState>) -> Result<Vec<db::UnreadableItem>, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::list_unreadable_items(&conn, id).map_err(|e| format!("Lecture des éléments illisibles impossible : {e}"))
}

/// Fichiers du plan relevant d'une catégorie (`arbitrate`, `classify`…).
#[tauri::command(async)]
fn list_plan_files(session_id: String, action: String, state: State<'_, AppState>) -> Result<Vec<db::TargetMigrationRow>, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    if projector::ProjectionAction::parse(&action).is_none() {
        return Err(format!("Catégorie inconnue : {action}"));
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::get_target_migration_rows(&conn, id, Some(&action)).map_err(|e| format!("Lecture du plan impossible : {e}"))
}

/// Exporte les anomalies de noms et les noms proposés (CSV pour Excel).
#[tauri::command(async)]
fn export_audit_csv(
    session_id: String,
    output_path: String,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let id: i64 = session_id
        .parse()
        .map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    if output_path.trim().is_empty() {
        return Err("Chemin de sortie vide.".to_string());
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    ensure_audit_current(&conn, id)?;
    audit_export::export_audit_csv_to_file(&conn, id, std::path::Path::new(&output_path))
}

/// V1.2.1 : matrice de classification éditable (pôles -> sites cibles).
#[tauri::command]
fn list_classification_rules(state: State<'_, AppState>) -> Result<Vec<db::ClassificationRule>, String> {
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::list_classification_rules(&conn).map_err(|e| format!("Échec matrice de classification : {e}"))
}

#[tauri::command]
fn save_classification_rule(rule: db::ClassificationRule, state: State<'_, AppState>) -> Result<i64, String> {
    if rule.name.trim().is_empty() {
        return Err("Le nom de la règle est requis.".to_string());
    }
    if rule.target_site.trim().is_empty() {
        return Err("Le site cible est requis.".to_string());
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::save_classification_rule(&conn, &rule).map_err(|e| format!("Échec enregistrement règle : {e}"))
}

#[tauri::command]
fn delete_classification_rule(rule_id: i64, state: State<'_, AppState>) -> Result<bool, String> {
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::delete_classification_rule(&conn, rule_id).map_err(|e| format!("Échec suppression règle {rule_id} : {e}"))
}

/// Événement Tauri émis vers la fenêtre pendant la projection cible (v1.2.3).
const PROJECTION_PROGRESS_EVENT: &str = "projection-progress";

/// Payload de l'événement `"projection-progress"` (v1.2.3) : étape courante
/// (`classifying` / `deduplicating` / `persisting` / `done`) + pourcentage
/// global + compteur de fichiers traités. Traduit côté frontend via i18n.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectionProgressPayload {
    pub session_id: i64,
    pub step: String,
    pub percent: f64,
    pub files_processed: i64,
    pub total_files: i64,
    pub finished: bool,
}

/// V1.2.1 : calcule la projection cible SharePoint d'une session en
/// `spawn_blocking`. Correctif v1.2.3 (gel / blocage de l'UI) : le verrou DB
/// n'est tenu que brièvement (lecture initiale, chaque lot de persistance,
/// résumé final) et jamais pendant le calcul (classification/dédup/disk SHA)
/// — la matrice des pôles reste donc configurable pendant le calcul (les
/// modifications prises en compte au prochain lancement). La progression est
/// relayée vers le frontend via `projection-progress` (canal mpsc + thread
/// relais, même patron que `analyze_organization`).
#[tauri::command]
async fn run_target_projection(
    session_id: String,
    window: tauri::Window,
    state: State<'_, AppState>,
) -> Result<projector::ProjectionSummary, String> {
    // Verrouillage unique RAII (v1.2.2).
    let _operation_guard = state.acquire_operation()?;
    let stop = state.cancel_flag()?;
    stop.store(false, Ordering::SeqCst);
    let db = state.db_arc();
    tokio::task::spawn_blocking(move || {
        let sid: i64 = session_id
            .parse()
            .map_err(|_| format!("session_id invalide : {session_id:?}"))?;
        let (progress_tx, progress_rx) =
            std::sync::mpsc::sync_channel::<projector::ProjectionProgress>(32);
        let forwarder = std::thread::spawn(move || {
            while let Ok(progress) = progress_rx.recv() {
                let _ = window.emit(
                    PROJECTION_PROGRESS_EVENT,
                    ProjectionProgressPayload {
                        session_id: progress.session_id,
                        step: progress.step.as_str().to_string(),
                        percent: progress.percent,
                        files_processed: progress.files_processed,
                        total_files: progress.total_files,
                        finished: progress.finished,
                    },
                );
            }
        });
        let send = |p: projector::ProjectionProgress| {
            let _ = progress_tx.send(p);
        };

        // Phase 1 : lecture des données sous verrou DB bref.
        let input = {
            let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
            ensure_audit_current(&conn, sid)?;
            projector::load_projection_input(&conn, sid)?
        };

        // Phase 2 : calcul sans verrou DB (classification + dédoublonnage).
        let send_cb: &(dyn Fn(projector::ProjectionProgress) + Send + Sync) = &send;
        let decisions = projector::compute_projection_decisions(&input, sid, &stop, Some(send_cb))?;

        // Phase 3 : persistance par lots transactionnels. Chaque lot prend le
        // verrou DB brièvement (`persist_projection_batch`, aucune émission de
        // progression sous verrou), puis la progression globale 90-100 % —
        // monotone sur l'ensemble des lots — est émise hors verrou.
        let total_files = input.files.len() as i64;
        let mut persisted: i64 = 0;
        let mut result: Result<(), String> = Ok(());
        send(crate::projector::ProjectionProgress {
            session_id: sid,
            step: projector::ProjectionStep::Persisting,
            percent: 90.0,
            files_processed: 0,
            total_files,
            finished: false,
        });
        for chunk_start in (0..input.files.len()).step_by(projector::PERSIST_CHUNK) {
            let chunk_end = (chunk_start + projector::PERSIST_CHUNK).min(input.files.len());
            let step_result = {
                let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
                projector::persist_projection_batch(
                    &conn,
                    &input.files[chunk_start..chunk_end],
                    &decisions[chunk_start..chunk_end],
                )
            };
            match step_result {
                Ok(()) => {
                    persisted += (chunk_end - chunk_start) as i64;
                    let ratio = if total_files > 0 {
                        persisted as f64 / total_files as f64
                    } else {
                        1.0
                    };
                    send(crate::projector::ProjectionProgress {
                        session_id: sid,
                        step: projector::ProjectionStep::Persisting,
                        percent: 90.0 + ratio * 10.0,
                        files_processed: persisted,
                        total_files,
                        finished: false,
                    });
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }

        // V1.2.4 — persistance du snapshot du résumé de projection dans la
        // table `session_reports` AVANT l'émission `Done` : à la réouverture
        // (ou à la resélection de la session dans l'historique), l'onglet
        // « Architecture cible » retrouve son dernier résumé sans recalcul.
        // Échec journalisé uniquement : le résumé reste retourné au frontend.
        if result.is_ok() {
            let summary = projector::build_summary_from(&input, &decisions, sid);
            let persisted_snapshot = (|| -> Result<(), String> {
                let json = serde_json::to_string(&summary).map_err(|e| e.to_string())?;
                let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
                db::save_projection_summary(&conn, sid, &json, &summary.generated_at.to_rfc3339())
                    .map_err(|e| e.to_string())
            })();
            if let Err(msg) = persisted_snapshot {
                eprintln!("[NexusMigration] V1.2.4 : échec sauvegarde résumé projection session {sid} : {msg}");
            }
        }

        if result.is_ok() {
            send(crate::projector::ProjectionProgress {
                session_id: sid,
                step: projector::ProjectionStep::Done,
                percent: 100.0,
                files_processed: total_files,
                total_files,
                finished: true,
            });
        }
        // `send` emprunte `progress_tx` (closure `Copy`) : clore le canal
        // suffit à terminer le thread relais, puis on l'attend.
        drop(progress_tx);
        let _ = forwarder.join();
        result?;
        Ok(projector::build_summary_from(&input, &decisions, sid))
    })
    .await
    .map_err(|e| format!("Tâche de projection terminée anormalement : {e}"))?
}

/// V1.2.4 — relit le dernier résumé de projection cible persisté pour une
/// session, sans recalcul : snapshot JSON de `session_reports` en priorité ;
/// à défaut (sessions projetées avant la v1.2.4, dont seuls les `projected_*`
/// existent en base), reconstruction depuis ces lignes via
/// `projector::rebuild_summary_from_db`, puis mise en cache du snapshot
/// (échec de cache journalisé uniquement). Retourne `Ok(None)` si la
/// session n'a jamais été projetée (onglet « Architecture cible » vide).
#[tauri::command]
fn get_projection_summary(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<Option<projector::ProjectionSummary>, String> {
    let id: i64 = session_id
        .parse()
        .map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    let snapshot = db::load_projection_summary(&conn, id).map_err(|e| format!("Échec lecture du plan (session {id}) : {e}"))?;
    snapshot
        .map(|json| serde_json::from_str(&json).map_err(|e| format!("Plan enregistré illisible (session {id}) : {e}")))
        .transpose()
}

/// V1.2.1 : exporte le plan de migration cible en CSV (BOM UTF-8).
/// Note une décision pour des fichiers du plan, ou l'efface (`decision` absente).
/// Rien n'est exécuté : les fichiers restent à leur place.
#[tauri::command(async)]
fn save_decisions(session_id: String, paths: Vec<String>, decision: Option<db::FileDecision>, state: State<'_, AppState>) -> Result<(), String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let decision = decision.map(|d| {
        let clean = |s: &str| s.trim().chars().take(1000).collect::<String>();
        db::FileDecision { target: clean(&d.target), owner: clean(&d.owner), comment: clean(&d.comment), ..d }
    });
    if let Some(d) = &decision
        && !db::DECISION_CHOICES.contains(&d.choice.as_str())
    {
        return Err(format!("Décision inconnue : {}", d.choice));
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::save_decisions(&conn, id, &paths, decision.as_ref()).map_err(|e| format!("Enregistrement de la décision impossible : {e}"))
}

/// Lecture du contenu des documents : combien, et avec quel résultat.
#[tauri::command(async)]
fn get_content_counts(session_id: String, state: State<'_, AppState>) -> Result<Vec<db::ContentCount>, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::content_counts(&conn, id).map_err(|e| format!("Bilan de lecture impossible : {e}"))
}

#[tauri::command(async)]
fn list_content_gaps(session_id: String, state: State<'_, AppState>) -> Result<Vec<db::ContentGap>, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::content_gaps(&conn, id).map_err(|e| format!("Liste des documents non lus impossible : {e}"))
}

#[tauri::command(async)]
fn get_decision_progress(session_id: String, state: State<'_, AppState>) -> Result<Vec<db::DecisionProgress>, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::decision_progress(&conn, id).map_err(|e| format!("Lecture des décisions impossible : {e}"))
}

#[tauri::command(async)]
fn export_sensitive_csv(session_id: String, output_path: String, state: State<'_, AppState>) -> Result<usize, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    if output_path.trim().is_empty() {
        return Err("Chemin de sortie vide.".to_string());
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    ensure_audit_current(&conn, id)?;
    audit_export::export_sensitive_csv_to_file(&conn, id, std::path::Path::new(&output_path))
}

#[tauri::command]
fn get_obsolete_years(state: State<'_, AppState>) -> Result<i64, String> {
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::obsolete_years(&conn).map_err(|e| format!("Lecture du réglage impossible : {e}"))
}

#[tauri::command]
fn set_obsolete_years(years: i64, state: State<'_, AppState>) -> Result<(), String> {
    if !(1..=50).contains(&years) {
        return Err("Le seuil doit être compris entre 1 et 50 ans.".to_string());
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    db::set_obsolete_years(&conn, years).map_err(|e| format!("Enregistrement du réglage impossible : {e}"))
}

#[tauri::command(async)]
fn export_target_migration_csv(session_id: String, output_path: String, state: State<'_, AppState>) -> Result<usize, String> {
    let id: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    if output_path.trim().is_empty() {
        return Err("Chemin de sortie vide.".to_string());
    }
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    projector::export_target_migration_csv_to_file(&conn, id, &std::path::PathBuf::from(output_path))
}


/// Événement Tauri émis vers la fenêtre pendant l'analyse organisationnelle.
const ORG_PROGRESS_EVENT: &str = "org-analysis-progress";

/// Payload de l'événement `"org-analysis-progress"` (v1.2.0) : étape
/// courante + pourcentage global + compteur de fichiers traités. `step` est
/// un code stable (`metrics` / `duplicates` / `depth` / `recommendations` /
/// `done`) traduit côté frontend via i18n.
#[derive(Debug, Clone, Serialize)]
pub struct OrgAnalysisProgressPayload {
    pub session_id: i64,
    pub step: String,
    pub percent: f64,
    pub files_processed: i64,
    pub total_files: i64,
    pub finished: bool,
}

/// Étape A : diagnostic organisationnel (ROT, profondeur, préconisations).
/// Exécuté en `spawn_blocking` avec verrou DB bref (lecture des agrégats).
/// Émet des événements `"org-analysis-progress"` pendant le calcul (canal
/// fermé → callback ignoré silencieusement) pour alimenter l'indicateur
/// d'activité temps réel du frontend.
#[tauri::command]
async fn analyze_organization(
    session_id: String,
    window: tauri::Window,
    state: State<'_, AppState>,
) -> Result<crate::org_analyzer::OrgDiagnosticReport, String> {
    // Verrouillage unique RAII : libéré automatiquement en sortie de fonction.
    let _operation_guard = state.acquire_operation()?;
    let stop = state.cancel_flag()?;
    stop.store(false, Ordering::SeqCst);
    let db = state.db_arc();
    tokio::task::spawn_blocking(move || {
        let (progress_tx, progress_rx) =
            std::sync::mpsc::sync_channel::<crate::org_analyzer::OrgAnalysisProgress>(32);
        let forwarder = std::thread::spawn(move || {
            while let Ok(progress) = progress_rx.recv() {
                let _ = window.emit(
                    ORG_PROGRESS_EVENT,
                    OrgAnalysisProgressPayload {
                        session_id: progress.session_id,
                        step: progress.step.as_str().to_string(),
                        percent: progress.percent,
                        files_processed: progress.files_processed,
                        total_files: progress.total_files,
                        finished: progress.finished,
                    },
                );
            }
        });
        // V1.2.3 — verrou DB tenu uniquement pendant la lecture initiale ;
        // le calcul (métriques ROT + lectures disque SHA-256) s'exécute hors
        // verrou pour ne jamais bloquer l'UI pendant l'analyse.
        let sid: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
        let input = {
            let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
            ensure_audit_current(&conn, sid).and_then(|()| crate::org_analyzer::load_org_input(&conn, sid))
        };
        let result = match input {
            Ok(input) => crate::org_analyzer::analyze_org_input(&input, sid, &stop, &progress_tx),
            Err(e) => Err(e),
        };
        // V1.2.4 — persistance du snapshot du diagnostic dans la table
        // `session_reports`, afin de le retrouver à la réouverture du
        // logiciel et à chaque sélection de la session dans l'historique
        // (même patron que les anomalies d'audit, déjà persistées).
        // L'échec d'écriture est journalisé mais ne fait pas échouer le
        // calcul : l'utilisateur voit toujours son diagnostic immédiatement.
        if let Ok(report) = &result {
            match serde_json::to_string(report) {
                Ok(json) => {
                    let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"));
                    match conn {
                        Ok(conn) => {
                            if let Err(e) = db::save_org_report(
                                &conn,
                                sid,
                                &json,
                                &report.generated_at.to_rfc3339(),
                            ) {
                                eprintln!("[NexusMigration] V1.2.4 : échec sauvegarde diagnostic session {sid} : {e}");
                            }
                        }
                        Err(msg) => eprintln!("[NexusMigration] V1.2.4 : {msg}"),
                    }
                }
                Err(e) => eprintln!("[NexusMigration] V1.2.4 : sérialisation diagnostic session {sid} échouée : {e}"),
            }
        }
        drop(progress_tx);
        let _ = forwarder.join();
        result
    })
    .await
    .map_err(|e| format!("Tâche d'analyse organisationnelle terminée anormalement : {e}"))?
}

/// V1.2.4 — relit le dernier diagnostic organisationnel persisté pour une
/// session (table `session_reports`), sans recalcul (aucune lecture disque,
/// aucun SHA-256). Retourne `Ok(None)` si aucun diagnostic n'a encore été
/// calculé pour cette session (onglet « Diagnostic & Préconisations » vide).
/// Même patron que `get_audit_issues` pour les anomalies d'audit.
#[tauri::command]
fn get_org_report(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<Option<crate::org_analyzer::OrgDiagnosticReport>, String> {
    let id: i64 = session_id
        .parse()
        .map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let conn = state.db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
    let json = db::load_org_report(&conn, id)
        .map_err(|e| format!("Échec lecture diagnostic (session {id}) : {e}"))?;
    json.map(|j| {
        serde_json::from_str(&j).map_err(|e| format!("Diagnostic corrompu (session {id}) : {e}"))
    })
    .transpose()
}


/// Transmet à la fenêtre la grande icône de l'exécutable. Tauri ne fournit que
/// la petite, celle de la barre de titre : la barre des tâches restait sur une
/// icône générique.
#[cfg(windows)]
fn show_taskbar_icon(window: &tauri::WebviewWindow) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, LoadImageW, SendMessageW, ICON_BIG, IMAGE_ICON, LR_SHARED, SM_CXICON, SM_CYICON, WM_SETICON,
    };
    /// Numéro donné à l'icône par `tauri-build`.
    const APP_ICON: u16 = 32512;
    let Ok(hwnd) = window.hwnd() else { return };
    // SAFETY : la fenêtre existe, l'icône est une ressource de l'exécutable et,
    // partagée (`LR_SHARED`), n'a pas à être libérée.
    unsafe {
        let icon = LoadImageW(
            GetModuleHandleW(std::ptr::null()),
            APP_ICON as usize as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXICON),
            GetSystemMetrics(SM_CYICON),
            LR_SHARED,
        );
        if !icon.is_null() {
            SendMessageW(hwnd.0 as _, WM_SETICON, ICON_BIG as usize, icon as isize);
        }
    }
}

fn open_database(app: &tauri::AppHandle) -> Result<Connection, String> {
    let dir = app.path().app_data_dir().map_err(|e| format!("Dossier de données introuvable : {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("Création du dossier {} impossible : {e}", dir.display()))?;
    let path = dir.join(DB_FILE_NAME);
    secure_db::open(&path).map_err(|e| format!("{e}\n\nFichier concerné : {}", path.display()))
}

/// Explique pourquoi l'application ne peut pas démarrer, puis la ferme. Sans
/// base, aucune page ne fonctionnerait.
fn stop_with_message(app: &tauri::AppHandle, reason: &str) -> ! {
    for window in app.webview_windows().values() {
        let _ = window.hide();
    }
    let text = format!(
        "NexusMigration ne peut pas ouvrir la base de vos analyses. Elle n'a pas été modifiée.\n\n{reason}\n\n\
         Redémarrez l'ordinateur, puis rouvrez l'application. Si ce message revient, déplacez le fichier indiqué \
         dans un autre dossier : l'application en créera un nouveau, sans vos analyses précédentes."
    );
    eprintln!("[NexusMigration] {text}");
    #[cfg(windows)]
    {
        // Dans un autre fil : la boîte de dialogue ne doit pas laisser la page
        // appeler des commandes qui n'ont pas de base.
        let _ = std::thread::spawn(move || {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND};
            let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
            let (text, title) = (wide(&text), wide("NexusMigration"));
            // SAFETY : deux chaînes terminées par zéro, valides pendant l'appel.
            unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR | MB_SETFOREGROUND) }
        })
        .join();
    }
    std::process::exit(1)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    // En premier : une seconde ouverture s'arrête là, avant de toucher à la base,
    // et ramène la fenêtre existante au premier plan.
    #[cfg(windows)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        for window in app.webview_windows().values() {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }));
    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        // V2.0.0 — mise à jour automatique signée (plugin updater, canal
        // GitHub Releases) et redémarrage de l'application après installation
        // (plugin process).
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let mut conn = match open_database(app.handle()) {
                Ok(conn) => conn,
                Err(reason) => stop_with_message(app.handle(), &reason),
            };
            // Un échec ici n'empêche pas d'utiliser l'application.
            let recovered_session_ids = db::recover_interrupted_sessions(&mut conn).unwrap_or_else(|e| {
                eprintln!("[NexusMigration] Reprise des analyses interrompues impossible : {e}");
                Vec::new()
            });
            app.manage(AppState::new(conn, recovered_session_ids));
            #[cfg(windows)]
            for window in app.webview_windows().values() {
                show_taskbar_icon(window);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_scan,
            cancel_scan,
            cancel_active_scan,
            is_any_task_running,
            prescan_folder_structure,
            list_sessions,
            delete_session,
            get_release_notes,
            save_decisions,
            get_decision_progress,
            get_content_counts,
            list_content_gaps,
            export_sensitive_csv,
            get_obsolete_years,
            set_obsolete_years,
            get_recovery_info,
            list_sensitive_files,
            get_audit_issues,
            export_audit_csv,
            list_unreadable_items,
            list_plan_files,
            analyze_organization,
            list_classification_rules,
            save_classification_rule,
            delete_classification_rule,
            run_target_projection,
            export_target_migration_csv,
            // V1.2.4 — relecture des rapports persistés par session.
            get_org_report,
            get_projection_summary,
            // V1.2.7 — persistance de la pré-analyse structurelle (accueil).
            get_latest_prescan,
            get_session_structure,
            save_text_report,
            open_report,
            // V1.2.8 — enregistrement des rapports PDF dans Téléchargements.
            save_pdf_report
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

// V1.2.8 — tests du cœur d'enregistrement des rapports PDF (`write_pdf_report`
// + `sanitize_pdf_file_name`) : dossier de repli, décodage base64, unicité du
// nom (jamais d'écrasement) et assainissement du nom proposé.
#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn b64(payload: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(payload)
    }

    #[test]
    fn seuls_les_formats_de_rapport_sont_acceptes() {
        let ok = |p: &str| has_extension(std::path::Path::new(p), &["pdf", "csv"]);
        assert!(ok("a.PDF") && ok("b.csv"));
        assert!(!ok("a.exe") && !ok("a.pdf.lnk") && !ok("pdf"));
        assert!(save_text_report("x.bat".into(), String::new()).is_err());
    }

    #[test]
    fn sanitize_pdf_file_name_normalizes() {
        assert_eq!(sanitize_pdf_file_name("rapport.pdf"), "rapport.pdf");
        assert_eq!(sanitize_pdf_file_name("Rapport.PDF"), "Rapport.pdf");
        assert_eq!(sanitize_pdf_file_name("sans-extension"), "sans-extension.pdf");
        // Traversal + séparateurs : seule la composante finale survit.
        assert_eq!(sanitize_pdf_file_name("../evil.pdf"), "evil.pdf");
        assert_eq!(sanitize_pdf_file_name("a/b\\c:d.pdf"), "c-d.pdf");
        assert_eq!(sanitize_pdf_file_name(""), "nexusmigration-rapport.pdf");
        assert_eq!(sanitize_pdf_file_name("..."), "nexusmigration-rapport.pdf");
    }

    #[test]
    fn write_pdf_report_prefers_download_dir_and_never_overwrites() {
        let tmp = tempfile::tempdir().unwrap();
        let downloads = tmp.path().join("Downloads");
        let documents = tmp.path().join("Documents");
        let app_data = tmp.path().join("AppData");
        let payload = b"%PDF-1.4 test";

        let first = write_pdf_report(
            Some(&downloads),
            Some(&documents),
            Some(&app_data),
            "nexusmigration-historique-2026-12-14_15-04-05.pdf",
            &b64(payload),
        )
        .unwrap();
        assert!(first.starts_with(downloads.to_str().unwrap()), "chemin : {first}");
        assert_eq!(std::fs::read(&first).unwrap(), payload);

        // Même nom proposé (même seconde) : suffixe (2), jamais d'écrasement.
        let second = write_pdf_report(
            Some(&downloads),
            Some(&documents),
            Some(&app_data),
            "nexusmigration-historique-2026-12-14_15-04-05.pdf",
            &b64(payload),
        )
        .unwrap();
        assert_ne!(first, second);
        assert!(second.ends_with(" (2).pdf"), "chemin : {second}");
        assert!(std::path::Path::new(&first).exists());
    }

    #[test]
    fn write_pdf_report_falls_back_when_no_download_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let documents = tmp.path().join("Documents");
        let app_data = tmp.path().join("AppData");

        let path = write_pdf_report(None, Some(&documents), Some(&app_data), "rapport.pdf", &b64(b"%PDF-x"))
            .unwrap();
        assert!(path.starts_with(documents.to_str().unwrap()), "chemin : {path}");
    }

    #[test]
    fn write_pdf_report_rejects_invalid_or_empty_content() {
        let tmp = tempfile::tempdir().unwrap();
        let downloads = tmp.path().join("Downloads");
        assert!(write_pdf_report(Some(&downloads), None, None, "r.pdf", "!!! pas du base64 !!!").is_err());
        assert!(write_pdf_report(Some(&downloads), None, None, "r.pdf", "").is_err());
        assert!(write_pdf_report(None, None, None, "r.pdf", &b64(b"%PDF-x")).is_err());
    }

    #[test]
    fn analyse_anterieure_reprise_sans_relire_le_disque() {
        let conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "s", "/disparu").unwrap();
        for (path, attributes) in [("Projet: A", 16), ("Projet: A/ok.txt", 0), ("Projet: A/fin .txt ", 0)] {
            conn.execute(
                "INSERT INTO scanned_files (session_id, relative_path, name, size_bytes, created_at, modified_at, attributes) VALUES (?1, ?2, 'n', 5, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', ?3)",
                rusqlite::params![sid, path, attributes],
            )
            .unwrap();
        }
        // Ancien contrôle : l'erreur du dossier était répétée sur chaque fichier.
        conn.execute("INSERT INTO audit_issues (session_id, file_id, issue_type, severity, message) SELECT ?1, id, 'invalid_chars', 'error', 'Character' FROM scanned_files", [sid]).unwrap();
        for _ in 0..2 {
            ensure_audit_current(&conn, sid).unwrap();
            let issues = db::get_audit_issues_by_session(&conn, sid).unwrap();
            let seen: Vec<_> = issues.iter().map(|i| (i.relative_path.as_str(), i.suggested_fix.as_deref().unwrap())).collect();
            assert_eq!(seen, [("Projet: A", "Projet_ A"), ("Projet: A/fin .txt ", "Projet_ A/fin .txt")]);
        }
    }

    /// Fichier plein, base supprimée… : l'analyse échoue, elle ne se bloque pas.
    #[test]
    fn echec_d_enregistrement_sans_blocage() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..1500 {
            std::fs::write(dir.path().join(format!("f{i}.pdf")), b"x").unwrap();
        }
        let source = dir.path().to_str().unwrap().to_string();
        let conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "s", &source).unwrap();
        conn.execute_batch("CREATE TRIGGER plein BEFORE INSERT ON scanned_files WHEN (SELECT count(*) FROM scanned_files) >= 150 BEGIN SELECT RAISE(ABORT, 'disque plein'); END;").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let db = Mutex::new(conn);
            let runtime = tokio::runtime::Builder::new_multi_thread().build().unwrap();
            let result = runtime.block_on(scan_into_session(&db, sid, source, Arc::new(AtomicBool::new(false)), None, |_| {}));
            let status = db::get_session(&db.lock().unwrap(), sid).unwrap().unwrap().status;
            let _ = tx.send((result, status));
        });
        let (result, status) = rx.recv_timeout(std::time::Duration::from_secs(60)).expect("analyse bloquée");
        assert!(result.unwrap_err().contains("disque plein"));
        assert_eq!(status, SessionStatus::Failed);
    }

    #[test]
    fn sensibilite_reevaluee_et_interruption_completee() {
        let mut conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "s", "/disparu").unwrap();
        db::update_session_status(&conn, sid, SessionStatus::Scanning).unwrap();
        for (path, level, reasons) in [("Social/Certificat MDPH.pdf", "internal", None), ("Marchés/Avenant 1 .pdf ", "confidential", Some("rh:avenant"))] {
            conn.execute(
                "INSERT INTO scanned_files (session_id, relative_path, name, size_bytes, created_at, modified_at, attributes, sensitivity_level, sensitivity_reasons) VALUES (?1, ?2, 'n', 5, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 0, ?3, ?4)",
                rusqlite::params![sid, path, level, reasons],
            )
            .unwrap();
        }
        assert_eq!(db::recover_interrupted_sessions(&mut conn).unwrap(), [sid]);
        ensure_audit_current(&conn, sid).unwrap();
        let sensitive: Vec<_> = db::list_sensitive_files(&conn, sid).unwrap().into_iter().map(|f| f.relative_path).collect();
        assert_eq!(sensitive, ["Social/Certificat MDPH.pdf"]);
        assert_eq!(db::get_audit_issues_by_session(&conn, sid).unwrap()[0].suggested_fix.as_deref(), Some("Marchés/Avenant 1 .pdf"));
        projector::project_session_to_target(&conn, &sid.to_string()).unwrap();
        let plan = db::get_target_migration_rows(&conn, sid, Some("arbitrate")).unwrap();
        assert_eq!((plan.len(), plan[0].projected_site.as_deref()), (1, None));
    }

    /// Le moteur lit et propose ; seuls ses exports et sa base sont écrits.
    #[test]
    fn aucune_commande_ne_modifie_les_fichiers_analyses() {
        let sources = [include_str!("lib.rs"), include_str!("audit_export.rs"), include_str!("projector.rs"), include_str!("remediator.rs"), include_str!("smb_scanner.rs"), include_str!("duplicates.rs"), include_str!("file_types.rs"), include_str!("doc_text.rs"), include_str!("content_reader.rs")];
        for source in sources {
            let code = source.split("#[cfg(test)]").next().unwrap();
            for call in ["fs::rename", "fs::copy", "fs::remove", "set_times"] {
                assert!(!code.contains(call), "{call}");
            }
        }
    }

    #[test]
    fn lot_audite_sur_le_chemin_relatif() {
        let dir = tempfile::tempdir().unwrap();
        // Racine au nom non conforme et contenu conforme.
        let root = dir.path().join(" partage_vti_");
        std::fs::create_dir_all(root.join("A")).unwrap();
        std::fs::write(root.join("A/ok.txt"), b"x").unwrap();
        std::fs::write(root.join("A/vide.txt"), b"").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let items = runtime.block_on(SmbScanner::new(ScanOptions::default()).scan(&root)).unwrap();
        let conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "s", root.to_str().unwrap()).unwrap();
        let conn = Mutex::new(conn);
        flush_batch(&conn, sid, &AuditConfig::default(), &items, None, &AtomicBool::new(false)).unwrap();
        let conn = conn.into_inner().unwrap();
        let status = |p: &str| -> String {
            conn.query_row("SELECT audit_status FROM scanned_files WHERE relative_path = ?1", [p], |r| r.get(0)).unwrap()
        };
        assert_eq!((status("A").as_str(), status("A/ok.txt").as_str(), status("A/vide.txt").as_str()), ("ready", "ready", "empty_file"));
        // Trois éléments en base, mais deux fichiers seulement dans le diagnostic.
        let (tx, _rx) = std::sync::mpsc::sync_channel(1000);
        let report = org_analyzer::analyze_session_organization(&conn, &sid.to_string(), &tx).unwrap();
        assert_eq!((report.total_files, report.rot.trivial_files), (2, 1));
    }
}
