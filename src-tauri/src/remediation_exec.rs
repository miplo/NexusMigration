//! Exécution des corrections (Lot 3, CDC §3 Module 3) et export CSV du
//! rapport d'audit / du plan de remédiation.
//!
//! Deux modes d'exécution, sans écrasement silencieux :
//! - `Copy` : copie chaque fichier à corriger vers un répertoire cible
//!   assaini (`target_dir` obligatoire) sous son `proposed_path`.
//! - `RenameInPlace` : renomme chaque fichier sur place sous son
//!   `proposed_path` (répertoires parents créés au besoin).
//!
//! Chaque fichier est traité indépendamment : un échec (source absente,
//! destination déjà existante, erreur d'E/S) est journalisé en base et
//! n'interrompt pas le traitement des fichiers suivants. Les fichiers
//! déjà conformes (`ready`), sans proposition ou dont le chemin proposé
//! est identique au chemin source sont ignorés (`Skipped`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension};

use crate::db::{
    AuditExportRow, RemediationLogEntry, RemediationMode, RemediationStatus, ScannedFile,
};

/// En-tête CSV du rapport d'audit (Lot 3).
pub const CSV_HEADER: &str =
    "relative_path,proposed_path,audit_status,issue_type,severity,message,sensitivity_level,sensitivity_reasons";

/// Échappe un champ CSV (RFC 4180) : guillemets doublés, champ entouré de
/// guillemets si présence de `,`, `"`, CR ou LF.
fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Sérialise des lignes d'export en CSV : BOM UTF-8 (`\u{FEFF}`, compat
/// Excel) + en-tête + une ligne par fichier/anomalie, fins de ligne CRLF.
pub fn build_audit_csv(rows: &[AuditExportRow]) -> String {
    let mut out = String::from("\u{FEFF}");
    out.push_str(CSV_HEADER);
    out.push_str("\r\n");
    for row in rows {
        let fields = [
            row.relative_path.as_str(),
            row.proposed_path.as_deref().unwrap_or(""),
            row.audit_status.as_deref().unwrap_or(""),
            row.issue_type.as_deref().unwrap_or(""),
            row.severity.as_deref().unwrap_or(""),
            row.message.as_deref().unwrap_or(""),
            row.sensitivity_level.as_str(),
            row.sensitivity_reasons.as_deref().unwrap_or(""),
        ];
        out.push_str(
            &fields
                .iter()
                .map(|f| csv_escape(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

/// Construit le CSV depuis les lignes en base et l'écrit dans `output_path`
/// (UTF-8 avec BOM). Retourne le nombre de lignes de données écrites.
pub fn export_audit_csv_to_file(
    conn: &Connection,
    session_id: i64,
    output_path: &Path,
) -> Result<usize, String> {
    let rows = crate::db::get_audit_export_rows(conn, session_id)
        .map_err(|e| format!("Échec rapport d'audit (session {session_id}) : {e}"))?;
    let csv = build_audit_csv(&rows);
    let mut file = fs::File::create(output_path)
        .map_err(|e| format!("Échec création export {} : {e}", output_path.display()))?;
    file.write_all(csv.as_bytes())
        .map_err(|e| format!("Échec écriture export {} : {e}", output_path.display()))?;
    Ok(rows.len())
}

/// Bilan d'exécution d'un fichier (une entrée du journal renvoyée au frontend).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RemediationOutcome {
    pub file_id: i64,
    pub relative_path: String,
    pub proposed_path: Option<String>,
    pub destination_path: Option<String>,
    pub status: RemediationStatus,
    pub message: Option<String>,
}

/// Bilan complet d'un `apply_remediation`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ApplyRemediationReport {
    pub outcomes: Vec<RemediationOutcome>,
    pub applied_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
}
/// Joint `base` + chemin relatif assaini (`a/b.pdf`) en rejetant tout
/// segment `..` / racine / préfixe (anti-traversée de répertoire).
fn join_safe(base: &Path, relative: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for seg in crate::remediator::split_segments(relative) {
        if seg == ".." || seg == "." {
            return None;
        }
        out.push(seg);
    }
    // Chemin construit uniquement à partir de segments sains : strip_prefix
    // doit réussir (garde-fou supplémentaire).
    out.strip_prefix(base).ok()?;
    Some(out)
}

/// Copie sans écrasement : `create_new(true)` échoue si la destination existe
/// déjà. Les dates d'origine sont conservées ; une copie interrompue est
/// retirée plutôt que laissée incomplète.
fn copy_without_overwrite(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = fs::File::open(src)?;
    let metadata = reader.metadata()?;
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)?;
    let result = (|| {
        io::copy(&mut reader, &mut writer)?;
        let mut times = fs::FileTimes::new().set_modified(metadata.modified()?);
        if let Ok(accessed) = metadata.accessed() {
            times = times.set_accessed(accessed);
        }
        #[cfg(windows)]
        if let Ok(created) = metadata.created() {
            use std::os::windows::fs::FileTimesExt as _;
            times = times.set_created(created);
        }
        writer.set_times(times)?;
        writer.sync_all()
    })();
    drop(writer);
    if result.is_err() {
        let _ = fs::remove_file(dst);
    }
    result
}

/// Copie un élément sous son nouveau chemin (un dossier est simplement créé).
fn copy_one(src: &Path, dst: &Path) -> (RemediationStatus, Option<String>) {
    let folder = if src.is_dir() { Some(dst) } else { dst.parent() };
    if let Some(folder) = folder
        && let Err(e) = fs::create_dir_all(folder)
    {
        return (RemediationStatus::Failed, Some(format!("Création du dossier impossible : {e}")));
    }
    if src.is_dir() {
        return (RemediationStatus::Applied, None);
    }
    match copy_without_overwrite(src, dst) {
        Ok(()) => (RemediationStatus::Applied, None),
        Err(e) => (RemediationStatus::Failed, Some(format!("Copie impossible : {e}"))),
    }
}

/// Parent d'un chemin relatif normalisé (`a/b.pdf` → `a`, `b.pdf` → vide).
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn skipped_outcome(file: &ScannedFile, message: &str) -> RemediationOutcome {
    RemediationOutcome {
        file_id: file.id,
        relative_path: file.relative_path.clone(),
        proposed_path: file.proposed_path.clone(),
        destination_path: None,
        status: RemediationStatus::Skipped,
        message: Some(message.to_string()),
    }
}

fn failed_outcome(
    file: &ScannedFile,
    destination_path: Option<String>,
    message: String,
) -> RemediationOutcome {
    RemediationOutcome {
        file_id: file.id,
        relative_path: file.relative_path.clone(),
        proposed_path: file.proposed_path.clone(),
        destination_path,
        status: RemediationStatus::Failed,
        message: Some(message),
    }
}

/// Journalise une entrée : en production, verrou DB bref par fichier
/// (jamais tenu pendant les copies disque) ; en test, accès direct à la
/// `Connection`. `conn` et `db` sont exclusifs (`db` prioritaire s'il est là).
fn log_entry(
    conn: Option<&Connection>,
    db: Option<&Arc<Mutex<Connection>>>,
    entry: &RemediationLogEntry,
) {
    let result = if let Some(db) = db {
        match db.lock() {
            Ok(c) => crate::db::insert_remediation_log(&c, entry),
            Err(e) => Err(crate::db::DbError::Migration(format!(
                "Verrou DB empoisonné : {e}"
            ))),
        }
    } else if let Some(conn) = conn {
        crate::db::insert_remediation_log(conn, entry)
    } else {
        return;
    };
    if let Err(e) = result {
        eprintln!(
            "Échec journalisation remédiation (fichier {:?}) : {e}",
            entry.file_id
        );
    }
}

/// Applique les corrections d'une session selon `mode`, journalise chaque
/// fichier traité et retourne le bilan.
///
/// En renommage sur place, chaque élément ne change que son propre nom, des
/// plus profonds vers la racine : un dossier n'est renommé qu'après son
/// contenu, dont le chemin reste ainsi valable jusqu'au bout.
///
/// Règle anti-écrasement : toute destination déjà existante sur disque — ou
/// déjà planifiée dans ce lot (comparaison insensible à la casse, Windows) —
/// est refusée explicitement ; `fs::rename` ne peut donc jamais écraser un
/// fichier existant (comportement d'Unix contourné par le contrôle préalable),
/// et le mode copie s'appuie en plus sur `create_new(true)`.
///
/// Le verrou DB n'est jamais tenu pendant les opérations disque : en
/// production (`db` fourni), il n'est pris que brièvement par fichier pour
/// la journalisation ; en test, `conn` est utilisé directement.
#[allow(clippy::too_many_lines)]
pub fn apply_remediation_plan(
    conn: Option<&Connection>,
    db: Option<&Arc<Mutex<Connection>>>,
    session_id: i64,
    source_root: &Path,
    mode: RemediationMode,
    target_dir: Option<&Path>,
    files: &[ScannedFile],
) -> Result<ApplyRemediationReport, String> {
    if mode == RemediationMode::Copy && target_dir.is_none() {
        return Err("Un répertoire cible est requis en mode copie.".to_string());
    }
    if mode == RemediationMode::RenameInPlace && target_dir.is_some() {
        return Err("Le mode rename_in_place ne prend pas de répertoire cible.".to_string());
    }

    let mut report = ApplyRemediationReport::default();
    let mut seen_destinations: HashSet<String> = HashSet::new();

    let normalize = crate::remediator::normalize_path;
    let renamed: HashMap<String, String> = files
        .iter()
        .filter_map(|f| Some((normalize(&f.relative_path), normalize(f.proposed_path.as_deref()?))))
        .collect();
    let mut ordered: Vec<&ScannedFile> = files.iter().collect();
    if mode == RemediationMode::RenameInPlace {
        ordered.sort_by_key(|f| std::cmp::Reverse(normalize(&f.relative_path).matches('/').count()));
    }

    for file in ordered {
        let outcome: RemediationOutcome = 'outcome: {
            if file.audit_status == Some(crate::db::AuditStatus::Ready) {
                break 'outcome skipped_outcome(file, "Fichier déjà conforme (ready).");
            }
            let Some(proposed) = file.proposed_path.as_deref() else {
                break 'outcome skipped_outcome(
                    file,
                    "Aucune correction proposée (relancer la simulation).",
                );
            };
            if proposed.is_empty()
                || crate::remediator::normalize_path(&file.relative_path)
                    == crate::remediator::normalize_path(proposed)
            {
                break 'outcome skipped_outcome(
                    file,
                    "Chemin proposé identique au chemin source.",
                );
            }

            let source = normalize(&file.relative_path);
            let proposed = normalize(proposed);
            // Emplacement écrit pendant cette étape, puis emplacement définitif.
            let (dst_base, step_path) = match mode {
                RemediationMode::Copy => (target_dir.expect("validé ci-dessus"), proposed.clone()),
                RemediationMode::RenameInPlace => {
                    let old_parent = parent_of(&source);
                    let new_parent = renamed.get(old_parent).map_or(old_parent, String::as_str);
                    if parent_of(&proposed) != new_parent {
                        break 'outcome failed_outcome(
                            file,
                            None,
                            "Raccourcissement des dossiers impossible sur place : utiliser le mode copie.".to_string(),
                        );
                    }
                    let name = proposed.rsplit('/').next().unwrap_or(&proposed);
                    if source.rsplit('/').next() == Some(name) {
                        break 'outcome skipped_outcome(file, "Nom conforme : seul son dossier parent est renommé.");
                    }
                    let step = if old_parent.is_empty() { name.to_string() } else { format!("{old_parent}/{name}") };
                    (source_root, step)
                }
            };
            let (Some(src), Some(dst), Some(final_dst)) = (
                join_safe(source_root, &source),
                join_safe(dst_base, &step_path),
                join_safe(dst_base, &proposed),
            ) else {
                break 'outcome failed_outcome(
                    file,
                    None,
                    "Chemin source ou cible invalide (segment '..' ?).".to_string(),
                );
            };

            let dst_key = dst.to_string_lossy().to_lowercase();
            if !seen_destinations.insert(dst_key) {
                break 'outcome failed_outcome(
                    file,
                    Some(dst.display().to_string()),
                    "Destination déjà planifiée dans ce lot (anti-collision).".to_string(),
                );
            }
            if dst.exists() && !(mode == RemediationMode::Copy && src.is_dir() && dst.is_dir()) {
                break 'outcome failed_outcome(
                    file,
                    Some(dst.display().to_string()),
                    format!(
                        "Destination déjà existante, écrasement refusé : {}",
                        dst.display()
                    ),
                );
            }
            if !src.exists() {
                break 'outcome failed_outcome(
                    file,
                    Some(dst.display().to_string()),
                    format!("Fichier source introuvable : {}", src.display()),
                );
            }

            let (status, message) = match mode {
                RemediationMode::Copy => copy_one(&src, &dst),
                RemediationMode::RenameInPlace => match fs::rename(&src, &dst) {
                    Ok(()) => (RemediationStatus::Applied, None),
                    Err(e) => (RemediationStatus::Failed, Some(format!("Renommage impossible : {e}"))),
                },
            };
            RemediationOutcome {
                file_id: file.id,
                relative_path: file.relative_path.clone(),
                proposed_path: file.proposed_path.clone(),
                destination_path: Some(final_dst.display().to_string()),
                status,
                message,
            }
        };

        // Journalisation par fichier (succès comme échec) : verrou DB bref
        // en production, jamais tenu pendant les copies ci-dessus.
        let entry = RemediationLogEntry {
            id: 0,
            session_id,
            file_id: Some(outcome.file_id),
            relative_path: outcome.relative_path.clone(),
            proposed_path: outcome.proposed_path.clone(),
            destination_path: outcome.destination_path.clone(),
            mode,
            status: outcome.status,
            message: outcome.message.clone(),
            created_at: chrono::Utc::now(),
        };
        log_entry(conn, db, &entry);

        match outcome.status {
            RemediationStatus::Applied => report.applied_count += 1,
            RemediationStatus::Skipped => report.skipped_count += 1,
            RemediationStatus::Failed => report.failed_count += 1,
        }
        report.outcomes.push(outcome);
    }
    Ok(report)
}

/// Charge la session + ses fichiers à corriger depuis la base (verrou DB
/// bref), puis délègue à [`apply_remediation_plan`] hors verrou — seul le
/// `Arc<Mutex<Connection>>` est conservé pour la journalisation par fichier.
/// Utilisé par la commande IPC (`spawn_blocking` côté `lib.rs`).
pub fn apply_remediation_for_session(
    db: &Arc<Mutex<Connection>>,
    session_id: i64,
    mode: RemediationMode,
    target_dir: Option<&Path>,
) -> Result<ApplyRemediationReport, String> {
    let (source_path, files) = {
        let conn = db.lock().map_err(|e| format!("Verrou DB empoisonné : {e}"))?;
        let source_path: Option<String> = conn
            .query_row(
                "SELECT source_path FROM sessions WHERE id = ?1",
                rusqlite::params![session_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("Échec lecture session {session_id} : {e}"))?;
        let Some(source_path) = source_path else {
            return Err(format!("Session introuvable : {session_id}"));
        };
        if source_path.trim().is_empty() {
            return Err("La session ne définit aucun chemin source.".to_string());
        }
        let files = crate::db::list_files_to_remediate(&conn, session_id)
            .map_err(|e| format!("Échec fichiers à corriger (session {session_id}) : {e}"))?;
        (source_path, files)
    };
    apply_remediation_plan(
        None,
        Some(db),
        session_id,
        Path::new(&source_path),
        mode,
        target_dir,
        &files,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        create_session, init_db, insert_scanned_file, update_file_audit_status, AuditStatus,
        FileAttributes, ScannedFile, SensitivityLevel,
    };
    use chrono::Utc;
    use std::fs as stdfs;
    use std::path::Component;

    fn scanned_file(session_id: i64, relative_path: &str, proposed: Option<&str>) -> ScannedFile {
        ScannedFile {
            id: 0,
            session_id,
            relative_path: relative_path.to_string(),
            name: relative_path
                .rsplit('/')
                .next()
                .unwrap_or(relative_path)
                .to_string(),
            extension: None,
            size_bytes: 0,
            created_at: Utc::now(),
            modified_at: Utc::now(),
            accessed_at: None,
            attributes: FileAttributes::None,
            audit_status: Some(AuditStatus::InvalidChars),
            audit_details: None,
            proposed_name: proposed.map(|p| p.rsplit('/').next().unwrap_or(p).to_string()),
            proposed_path: proposed.map(str::to_string),
            sensitivity_level: SensitivityLevel::Internal,
            sensitivity_reasons: None,
        }
    }

    fn seed(conn: &Connection, session_id: i64, rel: &str, proposed: Option<&str>) -> i64 {
        let f = scanned_file(session_id, rel, proposed);
        let id = insert_scanned_file(conn, &f).unwrap();
        update_file_audit_status(
            conn,
            id,
            AuditStatus::InvalidChars,
            None,
            f.proposed_name.as_deref(),
            f.proposed_path.as_deref(),
        )
        .unwrap();
        id
    }

    #[test]
    fn export_csv_bom_entete_et_echappement_quotes() {
        let rows = vec![
            AuditExportRow {
                relative_path: "Rapport #2026, final.pdf".to_string(),
                proposed_path: Some("Rapport_2026_final.pdf".to_string()),
                audit_status: Some("invalid_chars".to_string()),
                issue_type: Some("invalid_chars".to_string()),
                severity: Some("error".to_string()),
                message: Some("Caractère '#' interdit, à corriger \"vite\"".to_string()),
                sensitivity_level: "confidential".to_string(),
                sensitivity_reasons: Some("iban".to_string()),
            },
            AuditExportRow {
                relative_path: "propre.txt".to_string(),
                proposed_path: None,
                audit_status: Some("ready".to_string()),
                issue_type: None,
                severity: None,
                message: None,
                sensitivity_level: "internal".to_string(),
                sensitivity_reasons: None,
            },
        ];
        let csv = build_audit_csv(&rows);
        assert!(csv.starts_with('\u{FEFF}'), "BOM UTF-8 manquant");
        assert!(
            csv.starts_with("\u{FEFF}relative_path,proposed_path,audit_status,issue_type,severity,message,sensitivity_level,sensitivity_reasons\r\n")
        );
        assert!(
            csv.contains("\"Caractère '#' interdit, à corriger \"\"vite\"\"\""),
            "échappement RFC4180 incorrect : {csv}"
        );
        assert!(csv.contains("propre.txt,,ready,,,,internal,"));
        assert_eq!(csv.matches("\r\n").count(), 3);
    }


    #[test]
    fn apply_rename_en_place_et_erreur_par_fichier() {
        let dir = tempfile::tempdir().unwrap();
        let src_root = dir.path().to_path_buf();
        stdfs::write(src_root.join("CON.txt"), b"x").unwrap();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let session_id = create_session(&conn, "Lot 3", src_root.to_str().unwrap()).unwrap();
        let id_ok = seed(&conn, session_id, "CON.txt", Some("_CON.txt"));
        // Ligne fantôme en base (le fichier n'existe pas sur disque) :
        // journalisable (FK respectée), échec « source introuvable » attendu.
        let id_bad = seed(&conn, session_id, "absent.txt", Some("absent_.txt"));
        let bad = ScannedFile {
            id: id_bad,
            ..scanned_file(session_id, "absent.txt", Some("absent_.txt"))
        };

        let report = apply_remediation_plan(
            Some(&conn),
            None,
            session_id,
            &src_root,
            RemediationMode::RenameInPlace,
            None,
            &[
                ScannedFile {
                    id: id_ok,
                    ..scanned_file(session_id, "CON.txt", Some("_CON.txt"))
                },
                bad,
            ],
        )
        .unwrap();

        assert_eq!(report.applied_count, 1);
        assert_eq!(report.failed_count, 1);
        assert!(!src_root.join("CON.txt").exists());
        assert_eq!(stdfs::read(src_root.join("_CON.txt")).unwrap(), b"x");

        let log = crate::db::list_remediation_log(&conn, session_id).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].status, RemediationStatus::Applied);
        assert_eq!(log[1].status, RemediationStatus::Failed);
        assert!(log[1]
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("introuvable"));
    }

    #[test]
    fn apply_modes_invalides_rejetes() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        assert!(apply_remediation_plan(
            Some(&conn),
            None,
            1,
            dir.path(),
            RemediationMode::Copy,
            None,
            &[]
        )
        .is_err());
        assert!(apply_remediation_plan(
            Some(&conn),
            None,
            1,
            dir.path(),
            RemediationMode::RenameInPlace,
            Some(dir.path()),
            &[]
        )
        .is_err());
    }

    #[test]
    fn join_safe_rejette_traversee() {
        let base = Path::new("C:\\racine");
        assert!(join_safe(base, "../hors.pdf").is_none());
        assert!(join_safe(base, "a/../../b.pdf").is_none());
        assert!(join_safe(base, "SousDossier/fichier.pdf").is_some());
        let joined = join_safe(base, "a/b.pdf").unwrap();
        assert!(joined.starts_with(base));
        assert!(joined.components().all(|c| matches!(
            c,
            Component::Normal(_) | Component::RootDir | Component::Prefix(_)
        )));
    }

    #[test]
    fn export_csv_fichier_session_vide_erreurs() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let session_id = create_session(&conn, "Lot 3", r"C:\src").unwrap();
        seed(&conn, session_id, "Doc#1.pdf", Some("Doc_1.pdf"));

        let out = tempfile::NamedTempFile::new().unwrap();
        let n = export_audit_csv_to_file(&conn, session_id, out.path()).unwrap();
        assert_eq!(n, 1);
        let bytes = stdfs::read(out.path()).unwrap();
        assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]), "BOM bytes manquant");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("Doc#1.pdf,Doc_1.pdf,invalid_chars"));

        // Session inconnue et écriture impossible (répertoire inexistant).
        assert!(export_audit_csv_to_file(&conn, 999_999, out.path()).is_err());
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("inexistant").join("rapport.csv");
        assert!(export_audit_csv_to_file(&conn, session_id, &bad).is_err());
    }

    #[test]
    fn apply_copy_sans_ecrasement_journalise() {
        let dir = tempfile::tempdir().unwrap();
        let src_root = dir.path().join("src");
        let dst_root = dir.path().join("dst");
        stdfs::create_dir_all(src_root.join("SousDossier")).unwrap();
        stdfs::create_dir_all(&dst_root).unwrap();
        stdfs::write(src_root.join("Doc#1.pdf"), b"contenu-1").unwrap();
        // `#` est valide sous Windows (mais interdit par SharePoint) ;
        // `?` serait rejeté par le système de fichiers lui-même.
        stdfs::write(
            src_root.join("SousDossier").join("Rapport#2.pdf"),
            b"contenu-2",
        )
        .unwrap();
        // Destination déjà existante : doit échouer sans écrasement.
        stdfs::write(dst_root.join("Doc_1.pdf"), b"NE PAS ECRASER").unwrap();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
        let session_id = create_session(&conn, "Lot 3", src_root.to_str().unwrap()).unwrap();
        let id1 = seed(&conn, session_id, "Doc#1.pdf", Some("Doc_1.pdf"));
        let id2 = seed(
            &conn,
            session_id,
            "SousDossier/Rapport#2.pdf",
            Some("SousDossier/Rapport_2.pdf"),
        );

        let report = apply_remediation_plan(
            Some(&conn),
            None,
            session_id,
            &src_root,
            RemediationMode::Copy,
            Some(&dst_root),
            &[
                ScannedFile {
                    id: id1,
                    ..scanned_file(session_id, "Doc#1.pdf", Some("Doc_1.pdf"))
                },
                ScannedFile {
                    id: id2,
                    ..scanned_file(
                        session_id,
                        "SousDossier/Rapport#2.pdf",
                        Some("SousDossier/Rapport_2.pdf"),
                    )
                },
            ],
        )
        .unwrap();

        assert_eq!(report.applied_count, 1);
        assert_eq!(report.failed_count, 1);
        assert_eq!(report.skipped_count, 0);
        assert_eq!(
            stdfs::read(dst_root.join("Doc_1.pdf")).unwrap(),
            b"NE PAS ECRASER"
        );
        assert_eq!(
            stdfs::read(dst_root.join("SousDossier").join("Rapport_2.pdf")).unwrap(),
            b"contenu-2"
        );
        assert!(src_root.join("Doc#1.pdf").exists());

        let log = crate::db::list_remediation_log(&conn, session_id).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].status, RemediationStatus::Failed);
        assert_eq!(log[1].status, RemediationStatus::Applied);
    }

    #[test]
    fn dossier_et_contenu_renommes_ensemble() {
        for mode in [RemediationMode::RenameInPlace, RemediationMode::Copy] {
            let dir = tempfile::tempdir().unwrap();
            let src = dir.path().join("src");
            let dst = dir.path().join("dst");
            stdfs::create_dir_all(src.join("Vieux/Sous")).unwrap();
            stdfs::write(src.join("Vieux/a.txt"), b"a").unwrap();
            stdfs::write(src.join("Vieux/Sous/b_.txt"), b"b").unwrap();
            let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
            stdfs::File::options().write(true).open(src.join("Vieux/a.txt")).unwrap().set_modified(old).unwrap();

            let tmp = tempfile::NamedTempFile::new().unwrap();
            let conn = init_db(tmp.path().to_str().unwrap()).unwrap();
            let sid = create_session(&conn, "s", src.to_str().unwrap()).unwrap();
            let files: Vec<ScannedFile> = [
                ("Vieux", "Neuf"),
                ("Vieux/Sous", "Neuf/Sous"),
                ("Vieux/a.txt", "Neuf/a.txt"),
                ("Vieux/Sous/b_.txt", "Neuf/Sous/b.txt"),
            ]
            .iter()
            .map(|(from, to)| ScannedFile { id: seed(&conn, sid, from, Some(to)), ..scanned_file(sid, from, Some(to)) })
            .collect();
            let target = (mode == RemediationMode::Copy).then_some(dst.as_path());
            let report = apply_remediation_plan(Some(&conn), None, sid, &src, mode, target, &files).unwrap();
            assert_eq!(report.failed_count, 0, "{mode:?} : {:?}", report.outcomes);
            let root = target.unwrap_or(&src);
            assert_eq!(stdfs::read(root.join("Neuf/Sous/b.txt")).unwrap(), b"b");
            assert_eq!(stdfs::metadata(root.join("Neuf/a.txt")).unwrap().modified().unwrap(), old);
            assert_eq!(src.join("Vieux").exists(), mode == RemediationMode::Copy);
        }
    }
}
