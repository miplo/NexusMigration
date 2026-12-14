//! V1.2.1 — Moteur de projection vers l'architecture cible SharePoint.
//!
//! À partir des fichiers scannés et de la matrice `classification_rules`,
//! calcule site cible, bibliothèque, chemin projeté et action préconisée
//! (`migrate`, `migrate_restricted`, `deduplicate`, `archive_rot`,
//! `review`). 100 % local ; SHA-256 et critères ROT réutilisés d'`org_analyzer`.

use std::collections::HashMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::Serialize;

use crate::db::{self, ClassificationRule, ProjectionFileRow, SensitivityLevel};
use crate::org_analyzer::{hash_file, is_trivial_name, DEFAULT_OBSOLETE_DAYS, HASH_MAX_BYTES};
use crate::remediator::split_segments;

/// Repli non classé : `SITE-DIRECTION/A_CLASSER`, action `review`.
pub const UNCLASSIFIED_SITE: &str = "SITE-DIRECTION";
pub const UNCLASSIFIED_BUCKET: &str = "A_CLASSER";
pub const RH_SITE: &str = "SITE-RH";
pub const COMPTA_SITE: &str = "SITE-COMPTA";

const COMPTA_FALLBACK_KEYWORDS: &[&str] = &[
    "compta", "comptabilite", "budget", "facture", "mandat", "titre", "rib", "iban",
    "tresorerie", "finance",
];

const SITE_ORDER: &[&str] = &[
    RH_SITE, COMPTA_SITE, "SITE-SERVICES-PERSONNE", "SITE-POLE-TECHNIQUE",
    "SITE-COMMUNICATION", "SITE-ENFANCE-JEUNESSE-CULTURE",
    "SITE-PLANIFICATION-TRANSITION", "SITE-TOURISME", "SITE-URBANISME",
    UNCLASSIFIED_SITE, UNCLASSIFIED_BUCKET,
];

/// Minuscules + suppression des accents (`Médiathèque` -> `mediatheque`).
pub(crate) fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            'æ' | 'Æ' => out.push_str("ae"),
            'œ' | 'Œ' => out.push_str("oe"),
            _ => {
                for lc in c.to_lowercase() {
                    out.push(match lc {
                        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
                        'ç' => 'c',
                        'é' | 'è' | 'ê' | 'ë' => 'e',
                        'î' | 'ï' => 'i',
                        'ô' | 'ö' => 'o',
                        'ù' | 'û' | 'ü' => 'u',
                        'ÿ' => 'y',
                        'ñ' => 'n',
                        other => other,
                    });
                }
            }
        }
    }
    out
}

/// Bloc d'origine d'un chemin scanné (premier segment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceBlock {
    Work,
    Toolbox,
    Other,
}

impl SourceBlock {
    pub fn label(&self) -> &'static str {
        match self {
            SourceBlock::Work => "DOSSIERS DE TRAVAIL",
            SourceBlock::Toolbox => "BOITE A OUTILS",
            SourceBlock::Other => "03_Autres_dossiers",
        }
    }
    fn keep_rank(&self) -> u8 {
        match self {
            SourceBlock::Work => 0,
            SourceBlock::Toolbox => 1,
            SourceBlock::Other => 2,
        }
    }
}

/// Détecte le bloc d'origine depuis le premier segment du chemin relatif.
pub fn detect_source_block(relative_path: &str) -> SourceBlock {
    let segments = split_segments(relative_path);
    let Some(first) = segments.first() else {
        return SourceBlock::Other;
    };
    let folded = fold(first);
    if folded.starts_with("01") || folded.contains("dossiers de travail") {
        SourceBlock::Work
    } else if folded.starts_with("02") || folded.contains("boite a outils") {
        SourceBlock::Toolbox
    } else {
        SourceBlock::Other
    }
}

/// Action préconisée dans le plan de migration cible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionAction {
    Migrate,
    MigrateRestricted,
    Deduplicate,
    ArchiveRot,
    Review,
}

impl ProjectionAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProjectionAction::Migrate => "migrate",
            ProjectionAction::MigrateRestricted => "migrate_restricted",
            ProjectionAction::Deduplicate => "deduplicate",
            ProjectionAction::ArchiveRot => "archive_rot",
            ProjectionAction::Review => "review",
        }
    }
}

/// Agrégat par site cible.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProjectionSiteSummary {
    pub target_site: String,
    pub total_files: i64,
    pub total_bytes: i64,
    pub work_files_count: i64,
    pub toolbox_files_count: i64,
    pub other_files_count: i64,
    pub deduplicated_count: i64,
    pub rot_archived_count: i64,
    pub restricted_count: i64,
    pub unclassified_count: i64,
}

/// Résumé global d'une projection (frontend).
#[derive(Debug, Clone, Serialize)]
pub struct ProjectionSummary {
    pub session_id: i64,
    pub generated_at: DateTime<Utc>,
    pub sites: Vec<ProjectionSiteSummary>,
    pub total_files: i64,
    pub total_bytes: i64,
    pub deduplicated_count: i64,
    pub deduplicated_bytes: i64,
    pub rot_archived_count: i64,
    pub rot_bytes: i64,
    pub restricted_count: i64,
    pub unclassified_count: i64,
}

/// Décision calculée pour un fichier (avant écriture en base).
#[derive(Debug, Clone)]
struct Decision {
    site: Option<String>,
    library: Option<String>,
    projected_path: Option<String>,
    action: ProjectionAction,
    reason: String,
    bucket: String,
}

fn is_rot(file: &ProjectionFileRow, cutoff: DateTime<Utc>) -> Option<&'static str> {
    if file.size_bytes == 0 || is_trivial_name(&file.name) {
        return Some("trivial");
    }
    if file.modified_at < cutoff {
        return Some("obsolete");
    }
    None
}

/// Score lexical d'une règle : segment de dossier exact (10) > mot-clé dans
/// le nom de fichier (4), pondéré par le nombre de mots-clés distincts.
fn score_rule(rule: &ClassificationRule, folded_path: &str, folded_name: &str, segments: &[String]) -> Option<(i64, Vec<String>)> {
    let keywords: Vec<String> = rule.keywords.split(';').map(|k| fold(k.trim())).filter(|k| !k.is_empty()).collect();
    if keywords.is_empty() {
        return None;
    }
    let mut score: i64 = 0;
    let mut hits: Vec<String> = Vec::new();
    for kw in &keywords {
        if fold(&segments.join("/")).contains(kw.as_str()) {
            if segments.iter().any(|s| s == kw || s.contains(kw.as_str())) {
                score += 10;
            } else {
                score += 6;
            }
            hits.push(kw.clone());
        } else if folded_name.contains(kw.as_str()) {
            score += 4;
            hits.push(kw.clone());
        }
    }
    let _ = folded_path;
    if hits.is_empty() {
        None
    } else {
        Some((score, hits))
    }
}

/// Résultat du matching matrice pour un fichier.
struct RuleMatch {
    rule_idx: usize,
    score: i64,
    hits: Vec<String>,
    matched_segment: Option<String>,
}

fn best_rule_match(rules: &[ClassificationRule], folded_path: &str, folded_name: &str, level: &SensitivityLevel) -> Option<RuleMatch> {
    let segments: Vec<String> = split_segments(folded_path).iter().map(|s| fold(s)).collect();
    let mut best: Option<RuleMatch> = None;
    for (idx, rule) in rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if let Some(req) = rule.required_sensitivity.as_deref().filter(|s| !s.trim().is_empty())
            && fold(req) != level.as_str()
        {
                continue;
        }
        let Some((score, hits)) = score_rule(rule, folded_path, folded_name, &segments) else {
            continue;
        };
        let segment = segments.iter().position(|seg| hits.iter().any(|h| seg == h || seg.contains(h.as_str()))).map(|i| segments[i].clone());
        let candidate = RuleMatch { rule_idx: idx, score, hits, matched_segment: segment };
        match &best {
            None => best = Some(candidate),
            Some(current) => {
                let (new_prio, cur_prio) = (rules[candidate.rule_idx].priority, rules[current.rule_idx].priority);
                let better = candidate.score > current.score
                    || (candidate.score == current.score && new_prio < cur_prio)
                    || (candidate.score == current.score && new_prio == cur_prio && candidate.rule_idx < current.rule_idx);
                if better {
                    best = Some(candidate);
                }
            }
        }
    }
    best
}

fn has_compta_keyword(folded_path: &str) -> bool {
    COMPTA_FALLBACK_KEYWORDS.iter().any(|kw| folded_path.contains(kw))
}

fn build_projected_path(rule: &ClassificationRule, file: &ProjectionFileRow, matched_segment: Option<&str>) -> String {
    let subfolder: Option<String> = match rule.target_subfolder.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some("{sub_pole}") => matched_segment.filter(|s| !s.is_empty()).map(str::to_string),
        Some(other) => Some(other.to_string()),
        None => None,
    };
    let mut parts: Vec<String> = vec![rule.target_site.clone()];
    if let Some(sub) = subfolder {
        parts.push(sub);
    }
    let segments = split_segments(&file.relative_path);
    let tail: Vec<String> = if segments.len() > 1 {
        segments[1..].to_vec()
    } else {
        segments.clone()
    };
    parts.extend(tail);
    parts.join("/")
}

fn decide(file: &ProjectionFileRow, rules: &[ClassificationRule], cutoff: DateTime<Utc>) -> Decision {
    let block = detect_source_block(&file.relative_path);
    let folded_path = fold(&file.relative_path);
    let folded_name = fold(&file.name);

    // 1. Règle de sécurité DLP prioritaire.
    if file.sensitivity_level == SensitivityLevel::Restricted {
        let site = if has_compta_keyword(&folded_path) { COMPTA_SITE } else { RH_SITE };
        let reason = format!(
            "DLP Restricted : routage obligatoire vers {site} (bloc d'origine {})",
            block.label()
        );
        return Decision {
            site: Some(site.to_string()),
            library: Some("Documents".to_string()),
            projected_path: Some(format!("{site}/{}", file.name)),
            action: ProjectionAction::MigrateRestricted,
            reason,
            bucket: site.to_string(),
        };
    }

    // 2. ROT trivial / obsolète (non sensible au sens strict).
    if let Some(kind) = is_rot(file, cutoff) {
        let reason = if kind == "trivial" {
            format!("ROT trivial (0 octet ou fichier temporaire) — bloc {}", block.label())
        } else {
            format!("ROT obsolète (> {} jours, non sensible) — bloc {}", DEFAULT_OBSOLETE_DAYS, block.label())
        };
        return Decision {
            site: None,
            library: None,
            projected_path: None,
            action: ProjectionAction::ArchiveRot,
            reason,
            bucket: UNCLASSIFIED_BUCKET.to_string(),
        };
    }

    // 3. Matching matrice par priorité + scoring lexical.
    if let Some(m) = best_rule_match(rules, &folded_path, &folded_name, &file.sensitivity_level) {
        let rule = &rules[m.rule_idx];
        let projected = build_projected_path(rule, file, m.matched_segment.as_deref());
        let where_hit = m.matched_segment.as_deref().unwrap_or("nom de fichier");
        let reason = format!(
            "Règle « {} » (priorité {}, score {}) — mot(s)-clé(s) : {} — segment « {} » — bloc {}",
            rule.name, rule.priority, m.score, m.hits.join(", "), where_hit, block.label()
        );
        return Decision {
            site: Some(rule.target_site.clone()),
            library: Some(rule.target_library.clone()),
            projected_path: Some(projected),
            action: ProjectionAction::Migrate,
            reason,
            bucket: rule.target_site.clone(),
        };
    }

    // 4. Aucune règle : repli Direction / A_CLASSER.
    Decision {
        site: Some(UNCLASSIFIED_SITE.to_string()),
        library: Some("Documents".to_string()),
        projected_path: Some(format!("{UNCLASSIFIED_SITE}/{UNCLASSIFIED_BUCKET}/{}", file.name)),
        action: ProjectionAction::Review,
        reason: format!("Aucune règle de classification ne correspond — à classer (bloc {})", block.label()),
        bucket: UNCLASSIFIED_BUCKET.to_string(),
    }
}

/// Session -> source_path et règles matrice, pour décider puis persister.
fn load_session_and_rules(conn: &Connection, session_id: i64) -> Result<(String, Vec<ClassificationRule>), String> {
    let source_path: String = conn
        .query_row("SELECT source_path FROM sessions WHERE id = ?1", rusqlite::params![session_id], |r| r.get(0))
        .map_err(|_| format!("Session introuvable : {session_id}"))?;
    let rules = db::list_classification_rules(conn).map_err(|e| format!("Échec matrice de classification : {e}"))?;
    Ok((source_path, rules))
}

/// Dédoublonnage inter-blocs : regroupement par empreinte SHA-256
/// (fichiers <= 100 Mo existant sur disque) sinon par couple
/// (nom normalisé, taille). Le gardien est l'occurrence `DOSSIERS DE
/// TRAVAIL` d'abord, puis le chemin le plus court, puis l'`id` minimal.
fn apply_deduplication(
    files: &[ProjectionFileRow],
    decisions: &mut [Decision],
    source_path: &str,
) {
    let root = PathBuf::from(source_path);
    let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, file) in files.iter().enumerate() {
        if file.size_bytes <= 0 {
            continue;
        }
        if matches!(decisions[idx].action, ProjectionAction::ArchiveRot | ProjectionAction::Deduplicate) {
            continue;
        }
        let key = if file.size_bytes <= HASH_MAX_BYTES {
            let full = root.join(file.relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            match hash_file(&full) {
                Some(h) => format!("sha:{h}"),
                None => format!("sz:{}:{}", file.size_bytes, fold(&file.name)),
            }
        } else {
            format!("sz:{}:{}", file.size_bytes, fold(&file.name))
        };
        by_key.entry(key).or_default().push(idx);
    }

    for indices in by_key.values() {
        if indices.len() < 2 {
            continue;
        }
        let mut sorted = indices.clone();
        sorted.sort_by(|&a, &b| {
            let (fa, fb) = (&files[a], &files[b]);
            detect_source_block(&fa.relative_path)
                .keep_rank()
                .cmp(&detect_source_block(&fb.relative_path).keep_rank())
                .then(fa.relative_path.chars().count().cmp(&fb.relative_path.chars().count()))
                .then(fa.relative_path.cmp(&fb.relative_path))
                .then(fa.id.cmp(&fb.id))
        });
        let keeper = sorted[0];
        let keeper_path = files[keeper].relative_path.clone();
        let keeper_block = detect_source_block(&keeper_path).label();
        for &dup in &sorted[1..] {
            let already = matches!(decisions[dup].action, ProjectionAction::Deduplicate | ProjectionAction::ArchiveRot);
            if already {
                continue;
            }
            decisions[dup].action = ProjectionAction::Deduplicate;
            decisions[dup].reason = format!(
                "Doublon inter-blocs : copie conservée en « {keeper_path} » ({keeper_block})"
            );
        }
    }
}

/// Projette une session vers l'architecture cible SharePoint : pour chaque
/// fichier, décide site/bibliothèque/chemin/action/motif, dédoublonne les
/// copies inter-blocs, persiste en base et retourne le résumé agrégé.
pub fn project_session_to_target(conn: &Connection, session_id: &str) -> Result<ProjectionSummary, String> {
    let sid: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let now = Utc::now();
    let cutoff = now - chrono::Duration::days(DEFAULT_OBSOLETE_DAYS);
    let (source_path, rules) = load_session_and_rules(conn, sid)?;
    let files = db::list_files_for_projection(conn, sid).map_err(|e| format!("Échec lecture fichiers (session {sid}) : {e}"))?;

    let mut decisions: Vec<Decision> = files.iter().map(|f| decide(f, &rules, cutoff)).collect();
    apply_deduplication(&files, &mut decisions, &source_path);

    for (file, decision) in files.iter().zip(decisions.iter()) {
        db::update_file_projection(
            conn,
            file.id,
            decision.site.as_deref(),
            decision.library.as_deref(),
            decision.projected_path.as_deref(),
            Some(decision.action.as_str()),
            Some(&decision.reason),
        )
        .map_err(|e| format!("Échec projection {} : {e}", file.relative_path))?;
    }

    Ok(build_summary(sid, &files, &decisions, now))
}

fn build_summary(session_id: i64, files: &[ProjectionFileRow], decisions: &[Decision], now: DateTime<Utc>) -> ProjectionSummary {
    let mut by_site: HashMap<String, ProjectionSiteSummary> = HashMap::new();
    let mut total_files: i64 = 0;
    let mut total_bytes: i64 = 0;
    let mut deduplicated_count: i64 = 0;
    let mut deduplicated_bytes: i64 = 0;
    let mut rot_archived_count: i64 = 0;
    let mut rot_bytes: i64 = 0;
    let mut restricted_count: i64 = 0;
    let mut unclassified_count: i64 = 0;

    for (file, decision) in files.iter().zip(decisions.iter()) {
        let entry = by_site.entry(decision.bucket.clone()).or_insert_with(|| ProjectionSiteSummary {
            target_site: decision.bucket.clone(),
            ..Default::default()
        });
        match decision.action {
            ProjectionAction::Migrate | ProjectionAction::MigrateRestricted | ProjectionAction::Review => {
                entry.total_files += 1;
                entry.total_bytes += file.size_bytes;
                match detect_source_block(&file.relative_path) {
                    SourceBlock::Work => entry.work_files_count += 1,
                    SourceBlock::Toolbox => entry.toolbox_files_count += 1,
                    SourceBlock::Other => entry.other_files_count += 1,
                }
                total_files += 1;
                total_bytes += file.size_bytes;
            }
            ProjectionAction::Deduplicate => {
                entry.deduplicated_count += 1;
                deduplicated_count += 1;
                deduplicated_bytes += file.size_bytes;
            }
            ProjectionAction::ArchiveRot => {
                entry.rot_archived_count += 1;
                rot_archived_count += 1;
                rot_bytes += file.size_bytes;
            }
        }
        if file.sensitivity_level == SensitivityLevel::Restricted {
            entry.restricted_count += 1;
            restricted_count += 1;
        }
        if decision.action == ProjectionAction::Review {
            entry.unclassified_count += 1;
            unclassified_count += 1;
        }
    }

    let mut sites: Vec<ProjectionSiteSummary> = SITE_ORDER
        .iter()
        .filter_map(|site| by_site.remove(*site))
        .collect();
    let mut extras: Vec<ProjectionSiteSummary> = by_site.into_values().collect();
    extras.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.target_site.cmp(&b.target_site)));
    sites.extend(extras);

    ProjectionSummary {
        session_id,
        generated_at: now,
        sites,
        total_files,
        total_bytes,
        deduplicated_count,
        deduplicated_bytes,
        rot_archived_count,
        rot_bytes,
        restricted_count,
        unclassified_count,
    }
}

/// Sérialise les lignes du plan de migration cible en CSV (UTF-8 + BOM,
/// CRLF) : `chemin_source,bloc_origine,site_sharepoint_cible,chemin_cible_projete,action_preconisee,sensibilite,justification`.
pub fn build_target_migration_csv(rows: &[db::TargetMigrationRow]) -> String {
    fn csv_escape(field: &str) -> String {
        if field.contains([',', '"', '\r', '\n']) {
            format!("\"{}\"", field.replace('"', "\"\""))
        } else {
            field.to_string()
        }
    }
    let mut out = String::from("\u{FEFF}");
    out.push_str("chemin_source,bloc_origine,site_sharepoint_cible,chemin_cible_projete,action_preconisee,sensibilite,justification\r\n");
    for row in rows {
        let fields = [
            row.relative_path.clone(),
            detect_source_block(&row.relative_path).label().to_string(),
            row.projected_site.clone().unwrap_or_default(),
            row.projected_path.clone().unwrap_or_default(),
            row.projection_action.clone().unwrap_or_default(),
            row.sensitivity_level.clone(),
            row.projection_reason.clone().unwrap_or_default(),
        ];
        out.push_str(&fields.iter().map(|f| csv_escape(f)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

/// Écrit le plan de migration cible d'une session en CSV (BOM UTF-8).
/// Retourne le nombre de lignes de données écrites.
pub fn export_target_migration_csv_to_file(conn: &Connection, session_id: i64, output_path: &PathBuf) -> Result<usize, String> {
    let rows = db::get_target_migration_rows(conn, session_id).map_err(|e| format!("Échec lignes du plan cible (session {session_id}) : {e}"))?;
    let csv = build_target_migration_csv(&rows);
    std::fs::write(output_path, csv).map_err(|e| format!("Échec écriture {} : {e}", output_path.display()))?;
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn test_conn() -> (NamedTempFile, Connection, i64) {
        let tmp = NamedTempFile::new().unwrap();
        let conn = db::init_db(tmp.path().to_str().unwrap()).unwrap();
        let sid = db::create_session(&conn, "Projection", r"C:\src_test").unwrap();
        (tmp, conn, sid)
    }

    fn insert_file(conn: &Connection, sid: i64, rel: &str, size: i64, days_ago: i64, level: SensitivityLevel) {
        let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
        let ext = name.rsplit('.').next().filter(|e| *e != name).map(|e| e.to_string());
        let modified = Utc::now() - chrono::Duration::days(days_ago);
        conn.execute(
            "INSERT INTO scanned_files (session_id, relative_path, name, extension, size_bytes, created_at, modified_at, attributes, sensitivity_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            rusqlite::params![sid, rel, name, ext, size, modified.to_rfc3339(), modified.to_rfc3339(), level.as_str()],
        )
        .unwrap();
    }

    fn projection_of(conn: &Connection, rel: &str) -> (Option<String>, Option<String>, Option<String>) {
        conn.query_row(
            "SELECT projected_site, projection_action, projection_reason FROM scanned_files WHERE relative_path = ?1",
            rusqlite::params![rel],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    #[test]
    fn mediatheque_et_fablab_vers_enfance_jeunesse_culture() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Médiathèque/Programmation.pdf", 1000, 10, SensitivityLevel::Internal);
        insert_file(&conn, sid, "02_Boite_a_outils/Fablab/Mode_Emploi.pdf", 2000, 10, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _reason) = projection_of(&conn, "01_Dossiers_de_travail/Médiathèque/Programmation.pdf");
        assert_eq!(site.as_deref(), Some("SITE-ENFANCE-JEUNESSE-CULTURE"));
        assert_eq!(action.as_deref(), Some("migrate"));
        let (site2, action2, _) = projection_of(&conn, "02_Boite_a_outils/Fablab/Mode_Emploi.pdf");
        assert_eq!(site2.as_deref(), Some("SITE-ENFANCE-JEUNESSE-CULTURE"));
        assert_eq!(action2.as_deref(), Some("migrate"));
        assert!(summary.sites.iter().any(|s| s.target_site == "SITE-ENFANCE-JEUNESSE-CULTURE" && s.total_files == 2));
    }

    #[test]
    fn agriculture_vers_planification_transition() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Agriculture/PAT_2026.pdf", 500, 5, SensitivityLevel::Internal);
        project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _) = projection_of(&conn, "01_Dossiers_de_travail/Agriculture/PAT_2026.pdf");
        assert_eq!(site.as_deref(), Some("SITE-PLANIFICATION-TRANSITION"));
        assert_eq!(action.as_deref(), Some("migrate"));
    }

    #[test]
    fn separation_dossiers_travail_vs_boite_a_outils() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Urbanisme/PLUi_approuve.pdf", 3000, 20, SensitivityLevel::Internal);
        insert_file(&conn, sid, "02_Boite_a_outils/Urbanisme/Gabarit_PLUi.docx", 1500, 20, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let urb = summary.sites.iter().find(|s| s.target_site == "SITE-URBANISME").unwrap();
        assert_eq!(urb.work_files_count, 1);
        assert_eq!(urb.toolbox_files_count, 1);
        assert_eq!(urb.total_files, 2);
    }

    #[test]
    fn dedoublonnage_inter_blocs_conserve_dossiers_de_travail() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Communication/Rapport_annuel.pdf", 4096, 30, SensitivityLevel::Internal);
        insert_file(&conn, sid, "02_Boite_a_outils/Communication/Rapport_annuel.pdf", 4096, 30, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _) = projection_of(&conn, "01_Dossiers_de_travail/Communication/Rapport_annuel.pdf");
        assert_eq!(site.as_deref(), Some("SITE-COMMUNICATION"));
        assert_eq!(action.as_deref(), Some("migrate"));
        let (_site2, action2, reason2) = projection_of(&conn, "02_Boite_a_outils/Communication/Rapport_annuel.pdf");
        assert_eq!(action2.as_deref(), Some("deduplicate"));
        assert!(reason2.unwrap_or_default().contains("01_Dossiers_de_travail"));
        assert_eq!(summary.deduplicated_count, 1);
        assert_eq!(summary.deduplicated_bytes, 4096);
    }

    #[test]
    fn ddlp_restricted_intercepte_vers_site_rh() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "02_Boite_a_outils/Technique/Dossier_agent.pdf", 800, 3, SensitivityLevel::Restricted);
        insert_file(&conn, sid, "01_Dossiers_de_travail/Technique/Facture_rib.pdf", 900, 3, SensitivityLevel::Restricted);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _) = projection_of(&conn, "02_Boite_a_outils/Technique/Dossier_agent.pdf");
        assert_eq!(site.as_deref(), Some("SITE-RH"));
        assert_eq!(action.as_deref(), Some("migrate_restricted"));
        let (site2, action2, _) = projection_of(&conn, "01_Dossiers_de_travail/Technique/Facture_rib.pdf");
        assert_eq!(site2.as_deref(), Some("SITE-COMPTA"));
        assert_eq!(action2.as_deref(), Some("migrate_restricted"));
        assert_eq!(summary.restricted_count, 2);
    }

    #[test]
    fn rot_trivial_et_obsolete_archive() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Divers/vide.txt", 0, 10, SensitivityLevel::Internal);
        insert_file(&conn, sid, "01_Dossiers_de_travail/Divers/~$temp.doc", 120, 10, SensitivityLevel::Internal);
        insert_file(&conn, sid, "01_Dossiers_de_travail/Divers/ancien.bin", 700, 3000, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        for rel in [
            "01_Dossiers_de_travail/Divers/vide.txt",
            "01_Dossiers_de_travail/Divers/~$temp.doc",
            "01_Dossiers_de_travail/Divers/ancien.bin",
        ] {
            let (_site, action, _reason) = projection_of(&conn, rel);
            assert_eq!(action.as_deref(), Some("archive_rot"), "pour {rel}");
        }
        assert_eq!(summary.rot_archived_count, 3);
    }
}

